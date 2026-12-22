// summon joins a tailnet as its own embedded node and carries Rex
// connections between machines, so each Rex server only listens locally.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"runtime/pprof"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"opensummon.com/summon/internal/mesh"
)

const daemonFlagsNote = `

The node keeps its sign-in in the state directory, so it rejoins the tailnet
by itself after a restart. Only devices owned by the account that signed this
node in may connect, unless --allow-login names someone else.`

var commands = []command{
	{
		name: "install", group: "Setup", args: "[flags]",
		short: "Start the daemon now and at every boot, and sign in",
		long: `Set up the Summon daemon as a service, start it, and add this machine to
your mesh.

The service starts at boot on Linux and at login on macOS, and restarts if it
stops. If this machine isn't signed in to Tailscale yet, install prints a
sign-in link and waits for you to open it. Then it lists the commands that
add your other machines to Rex.

The service runs the summon program from where it is now, so move it to its
permanent place first. The flags are saved with the service. Running install
again replaces them.` + daemonFlagsNote,
		flags: upFlagSet, run: cmdInstall,
	},
	{
		name: "uninstall", group: "Setup",
		short: "Stop the daemon and stop starting it at boot",
		long: `Stop the Summon service and remove it.

This machine's Tailscale sign-in stays in the state directory, so a later
install needs no new sign-in. Delete that directory to forget it.`,
		run: cmdUninstall,
	},
	{
		name: "status", group: "Daemon", args: "[flags]",
		short: "Show this machine, its peers, and their sockets",
		long: `Show how this machine appears on the mesh, who may connect to it, and the
local socket that reaches each of your other machines.

Give a peer's socket to Rex as a host, as in
"rex hosts add NAME unix://SOCKET".`,
		flags: statusFlagSet, run: cmdStatus,
	},
	{
		name: "up", group: "Daemon", args: "[flags]",
		short: "Run the daemon in the foreground",
		long: `Run the Summon daemon until it is stopped with Ctrl+C or SIGTERM.

The daemon joins your tailnet as its own device, separate from any Tailscale
app on this machine. It forwards connections from your other machines to the
local Rex server, and keeps one local socket per machine that leads to that
machine's Rex server.

Most people run "summon install" instead, which keeps the daemon running.` + daemonFlagsNote,
		flags: upFlagSet, run: cmdUp,
	},
	{
		name: "version", group: "Other",
		short: "Print version information",
		long:  "Print the version of summon, the commit it was built from, and when.",
		run:   cmdVersion,
	},
	{
		name: "help", group: "Other", args: "[command]",
		short: "Help about any command",
		long:  "Show help for summon or for one of its commands.",
	},
}

func main() { os.Exit(dispatch(os.Args[1:])) }

func defaultStateDir() string {
	if d := os.Getenv("SUMMON_STATE_DIR"); d != "" {
		return d
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "summon")
}

func defaultHostname(suffix string) string {
	h, _ := os.Hostname()
	name, _, _ := strings.Cut(h, ".")
	return strings.ToLower(name) + suffix
}

// rexSocketFinder returns the local Rex server's socket path: the explicit
// value, else the usual Linux path, else whatever the rex CLI reports.
func rexSocketFinder(explicit string) func() string {
	var mu sync.Mutex
	found := explicit
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		if found != "" {
			return found
		}
		if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
			found = filepath.Join(rt, "rex", "server.sock")
			return found
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "rex", "--autostart=false", "whoami", "--json").Output()
		var who struct{ Endpoint string }
		if err == nil && json.Unmarshal(out, &who) == nil {
			found = socketFromEndpoint(who.Endpoint)
		}
		return found
	}
}

// upFlags are the daemon's settings. "summon install" accepts the same flags
// and passes them on to the service it sets up.
type upFlags struct {
	stateDir, suffix, hostname, rexSock, allow, controlURL string
	port                                                   int
	verbose, sendLogs                                      bool
}

var (
	up     upFlags
	status struct {
		stateDir string
		json     bool
	}
)

func upFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	f := &up
	fs.StringVar(&f.stateDir, "state-dir", defaultStateDir(), "keep node keys and sockets in `DIR`")
	fs.StringVar(&f.hostname, "hostname", "", "join the tailnet as `NAME` (default: this machine's name plus the suffix)")
	fs.StringVar(&f.rexSock, "rex-socket", os.Getenv("SUMMON_REX_SOCKET"), "forward inbound connections to the Rex server socket at `PATH` (default: found automatically)")
	fs.StringVar(&f.allow, "allow-login", "", "admit `LOGIN` instead of this node's owner")
	fs.StringVar(&f.suffix, "suffix", "-summon", "treat tailnet devices named *`SUFFIX` as peers")
	fs.IntVar(&f.port, "port", 80, "listen on tailnet `PORT`, and reach peers on it")
	fs.StringVar(&f.controlURL, "control-url", "", "use the control server at `URL`, such as Headscale")
	fs.BoolVar(&f.sendLogs, "send-tailscale-logs", false, "upload Tailscale's diagnostic logs to Tailscale, which some tailnets require")
	fs.BoolVar(&f.verbose, "v", false, "also log Tailscale's own messages")
	return fs
}

func statusFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.StringVar(&status.stateDir, "state-dir", defaultStateDir(), "ask the daemon that uses `DIR`")
	fs.BoolVar(&status.json, "json", false, "output the status as JSON")
	return fs
}

// socketFromEndpoint returns the socket path in a unix:// endpoint as rex
// reports it, or "" for any other endpoint. The path is percent-encoded, so
// a folder such as "Application Support" arrives as "Application%20Support".
func socketFromEndpoint(endpoint string) string {
	p, ok := strings.CutPrefix(endpoint, "unix://")
	if !ok {
		return ""
	}
	if decoded, err := url.PathUnescape(p); err == nil {
		return decoded
	}
	return p
}

func cmdUp(*flag.FlagSet) error {
	f := &up
	syscall.Umask(0o077)
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if f.hostname == "" {
		f.hostname = defaultHostname(f.suffix)
	}
	if !strings.HasSuffix(f.hostname, f.suffix) {
		log.Warn("hostname doesn't end with the suffix, so other daemons won't find this node", "hostname", f.hostname, "suffix", f.suffix)
	}
	if err := os.MkdirAll(filepath.Join(f.stateDir, "tsnet"), 0o700); err != nil {
		return err
	}

	// If anything in the process panics, say what every goroutine was doing.
	debug.SetTraceback("all")
	logPath := filepath.Join(f.stateDir, "summon.log")
	rotateStderr(logPath, maxLogSize)

	opts := mesh.TailnetOptions{
		Dir:        filepath.Join(f.stateDir, "tsnet"),
		Hostname:   f.hostname,
		ControlURL: f.controlURL,
		SendLogs:   f.sendLogs,
		Verbose:    f.verbose,
		// Without -v only the lines that explain a failure get through.
		// They can run to many lines, so they go to stderr as they are.
		Logf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, "tailscale: "+format+"\n", a...) },
	}
	network, err := mesh.NewTailnet(opts)
	if err != nil {
		return err
	}
	defer network.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d := mesh.NewDaemon(mesh.Config{
		StateDir:   f.stateDir,
		RexSocket:  rexSocketFinder(f.rexSock),
		Port:       f.port,
		Suffix:     f.suffix,
		AllowLogin: f.allow,
		Version:    shortVersion(),
		Log:        log,
	}, network)
	go func() {
		for range time.Tick(time.Hour) {
			rotateStderr(logPath, maxLogSize)
		}
	}()
	err = d.Run(ctx)
	if errors.Is(err, mesh.ErrStuck) {
		// Closing a node in this state can block forever, so leave at once
		// and let the service manager start a fresh daemon.
		log.Error("exiting so that the service restarts", "reason", err)
		fmt.Fprintln(os.Stderr, "goroutines when the node stopped responding:")
		pprof.Lookup("goroutine").WriteTo(os.Stderr, 2)
		os.Exit(1)
	}
	if err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// fetchStatus asks the daemon that uses stateDir for its status.
func fetchStatus(stateDir string) (mesh.Status, error) {
	var st mesh.Status
	sock := filepath.Join(stateDir, "control.sock")
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}},
	}
	resp, err := client.Get("http://summon/status")
	if err != nil {
		return st, fmt.Errorf("daemon isn't running (no answer on %s)", sock)
	}
	defer resp.Body.Close()
	return st, json.NewDecoder(resp.Body).Decode(&st)
}

func cmdStatus(*flag.FlagSet) error {
	st, err := fetchStatus(status.stateDir)
	if err != nil {
		return err
	}
	if status.json {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	fmt.Printf("Node:     %s (%s)\n", orDash(st.Self.Name), st.Self.State)
	fmt.Print(versionLines(st.Version, shortVersion()))
	if st.Unhealthy {
		fmt.Println("Health:   the Tailscale node isn't answering; the daemon restarts itself if this lasts a minute")
	}
	if st.Self.AuthURL != "" && st.Self.State != "Running" {
		fmt.Printf("Sign in:  %s\n", st.Self.AuthURL)
	}
	if st.Problem != "" {
		fmt.Printf("Admits:   nobody\nProblem:  %s\n", st.Problem)
	} else {
		fmt.Printf("Admits:   %s\n", orDash(st.Allowed))
	}
	fmt.Printf("Rex:      %s\n", orDash(st.RexSocket))
	fmt.Printf("Inbound:  %d accepted, %d rejected\n", st.Accepted, st.Rejected)
	fmt.Printf("Outbound: %d connections\n", st.Outbound)
	if len(st.Peers) == 0 {
		fmt.Println("\nNo peers found yet.")
		return nil
	}
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PEER\tSTATE\tSOCKET")
	for _, p := range st.Peers {
		state := "offline"
		if p.Online {
			state = "online"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, state, p.Socket)
	}
	return w.Flush()
}

// versionLines describes the running daemon's version, and says when it is
// not the version of this command.
func versionLines(daemon, command string) string {
	switch {
	case daemon == "":
		// Daemons before 0.1.0 don't report a version.
		return fmt.Sprintf("Version:  older than 0.1.0\n          this summon command is %s; run \"summon install\" to restart the daemon on it\n", command)
	case daemon != command:
		return fmt.Sprintf("Version:  %s\n          this summon command is %s; run \"summon install\" to restart the daemon on it\n", daemon, command)
	}
	return fmt.Sprintf("Version:  %s\n", daemon)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
