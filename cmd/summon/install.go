package main

import (
	"context"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"opensummon.com/summon/internal/mesh"
)

const (
	systemdUnitName = "summon.service"
	launchdLabel    = "com.opensummon.summon"
)

// systemdUnit returns a user unit that runs "exe up args...".
func systemdUnit(exe string, args []string) string {
	quote := func(s string) string {
		s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`).Replace(s)
		return `"` + s + `"`
	}
	cmd := []string{quote(exe), "up"}
	for _, a := range args {
		cmd = append(cmd, quote(a))
	}
	return `# Written by "summon install". Remove it with "summon uninstall".
[Unit]
Description=Summon mesh daemon
After=network-online.target

[Service]
ExecStart=` + strings.Join(cmd, " ") + `
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
`
}

// launchdPlist returns a launch agent that runs "exe up args...".
func launchdPlist(exe string, args []string, logPath string) string {
	esc := func(s string) string {
		var b strings.Builder
		xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	var argv strings.Builder
	for _, a := range append([]string{exe, "up"}, args...) {
		fmt.Fprintf(&argv, "    <string>%s</string>\n", esc(a))
	}
	return `<?xml version="1.0" encoding="UTF-8"?>
<!-- Written by "summon install". Remove it with "summon uninstall". -->
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>` + launchdLabel + `</string>
  <key>ProgramArguments</key>
  <array>
` + argv.String() + `  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>` + esc(logPath) + `</string>
</dict>
</plist>
`
}

var cellarRE = regexp.MustCompile(`^(.*)/Cellar/([^/]+)/[^/]+/bin/([^/]+)$`)

// stableExecutable returns the path a service should run. Homebrew keeps each
// version in its own folder and deletes it on upgrade, so a service that
// named that folder would stop working. Homebrew's "opt" path always leads to
// the installed version.
func stableExecutable(exe string, exists func(string) bool) string {
	m := cellarRE.FindStringSubmatch(exe)
	if m == nil {
		return exe
	}
	if opt := filepath.Join(m[1], "opt", m[2], "bin", m[3]); exists(opt) {
		return opt
	}
	return exe
}

func servicePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch runtime.GOOS {
	case "linux":
		return filepath.Join(home, ".config", "systemd", "user", systemdUnitName), nil
	case "darwin":
		return filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist"), nil
	}
	return "", fmt.Errorf("install isn't supported on %s; run \"summon up\" under your own service manager", runtime.GOOS)
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cmdInstall(fs *flag.FlagSet) error {
	f := &up
	path, err := servicePath()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return err
	}
	exe = stableExecutable(exe, func(p string) bool { _, err := os.Stat(p); return err == nil })
	stateDir, err := filepath.Abs(f.stateDir)
	if err != nil {
		return err
	}
	// The service gets exactly the flags given here, with the state
	// directory spelled out so that install and the service agree on it.
	upArgs := []string{"--state-dir", stateDir}
	fs.Visit(func(fl *flag.Flag) {
		if fl.Name != "state-dir" {
			upArgs = append(upArgs, "--"+fl.Name+"="+fl.Value.String())
		}
	})
	if runtime.GOOS == "darwin" && f.rexSock == "" {
		// Find the Rex socket now, with the PATH of the person installing,
		// so that the service never has to search a PATH for rex.
		if sock := rexSocketFinder("")(); sock != "" {
			upArgs = append(upArgs, "--rex-socket="+sock)
		} else {
			fmt.Println("Note: couldn't find the Rex server's socket. If other machines can't reach this one, run install again with --rex-socket PATH.")
		}
	}
	for _, a := range upArgs {
		if strings.ContainsFunc(a, unicode.IsControl) {
			return fmt.Errorf("flag value contains a control character: %q", a)
		}
	}
	for _, dir := range []string{stateDir, filepath.Dir(path)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}

	switch runtime.GOOS {
	case "linux":
		if err := os.WriteFile(path, []byte(systemdUnit(exe, upArgs)), 0o644); err != nil {
			return err
		}
		for _, a := range [][]string{{"daemon-reload"}, {"enable", systemdUnitName}, {"restart", systemdUnitName}} {
			if err := run("systemctl", append([]string{"--user"}, a...)...); err != nil {
				return err
			}
		}
		fmt.Println("Installed the Summon service. It starts now and whenever this machine boots.")
		if err := run("loginctl", "enable-linger"); err != nil {
			fmt.Println("Note: couldn't turn on lingering, so the service runs only while you are logged in.")
		}
	case "darwin":
		plist := launchdPlist(exe, upArgs, filepath.Join(stateDir, "summon.log"))
		if err := os.WriteFile(path, []byte(plist), 0o644); err != nil {
			return err
		}
		domain := fmt.Sprintf("gui/%d", os.Getuid())
		run("launchctl", "bootout", domain+"/"+launchdLabel) // not loaded on a first install
		// bootout returns before the old service is gone, and bootstrap
		// fails with an input/output error until it is.
		err := run("launchctl", "bootstrap", domain, path)
		for deadline := time.Now().Add(15 * time.Second); err != nil && time.Now().Before(deadline); {
			time.Sleep(500 * time.Millisecond)
			err = run("launchctl", "bootstrap", domain, path)
		}
		if err != nil {
			return err
		}
		fmt.Println("Installed the Summon service. It starts now and whenever you log in.")
	}
	return onboard(stateDir)
}

// onboard follows the freshly started daemon until this machine is on the
// mesh, showing the sign-in link if one is needed.
func onboard(stateDir string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	var st mesh.Status
	shown := ""
	for {
		var err error
		st, err = fetchStatus(stateDir)
		if err == nil && st.Self.State == "Running" {
			break
		}
		if err == nil && st.Self.AuthURL != "" && st.Self.AuthURL != shown {
			shown = st.Self.AuthURL
			fmt.Printf("\nSign in to Tailscale to add this machine to your mesh:\n\n  %s\n\nWaiting for you to sign in...\n", shown)
		}
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return errors.New("this machine hasn't joined the tailnet yet; the service keeps trying, and \"summon status\" shows where it is")
			}
			fmt.Println("\nStopped waiting. The service keeps running; \"summon status\" shows the sign-in link.")
			return nil
		case <-time.After(500 * time.Millisecond):
		}
	}
	fmt.Printf("\nThis machine is on your mesh as %s (%s).\n", st.Self.Name, orDash(st.Allowed))

	// The daemon looks for peers every few seconds; give it one round.
	for deadline := time.Now().Add(12 * time.Second); len(st.Peers) == 0 && time.Now().Before(deadline) && ctx.Err() == nil; {
		time.Sleep(500 * time.Millisecond)
		if next, err := fetchStatus(stateDir); err == nil {
			st = next
		}
	}
	if len(st.Peers) == 0 {
		fmt.Println("No other Summon machines found yet. Run \"summon install\" on another machine, signed in with the same account.")
		return nil
	}
	fmt.Println("\nTo reach your other machines from Rex on this one:")
	for _, p := range st.Peers {
		fmt.Printf("  rex hosts add %s unix://%s\n", p.Name, p.Socket)
	}
	return nil
}

func cmdUninstall(*flag.FlagSet) error {
	path, err := servicePath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		fmt.Println("The Summon service isn't installed.")
		return nil
	}
	switch runtime.GOOS {
	case "linux":
		if err := run("systemctl", "--user", "disable", "--now", systemdUnitName); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		run("systemctl", "--user", "daemon-reload")
	case "darwin":
		run("launchctl", "bootout", fmt.Sprintf("gui/%d/%s", os.Getuid(), launchdLabel))
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	fmt.Printf("Removed the Summon service. This machine's sign-in is kept in %s; delete that folder to forget it.\n", defaultStateDir())
	return nil
}
