package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

// These tests run real embedded Tailscale nodes against a control server and
// relay that live inside the test, so they need no account and no sign-in.

func startTailnet(t *testing.T, sameUser bool) (controlURL string) {
	t.Helper()
	netns.SetEnabled(false)
	t.Cleanup(func() { netns.SetEnabled(true) })
	control := &testcontrol.Server{
		DERPMap:          integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		DNSConfig:        &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain:   "tail-scale.ts.net",
		AllNodesSameUser: sameUser,
		Logf:             logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL
}

func joinTailnet(t *testing.T, controlURL, hostname string) *Tailnet {
	t.Helper()
	m, err := NewTailnet(TailnetOptions{Dir: t.TempDir(), Hostname: hostname, ControlURL: controlURL, Ephemeral: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func TestTailnetSameOwner(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Tailscale nodes")
	}
	url := startTailnet(t, true)
	rexA, _ := echoRex(t)
	rexB, _ := echoRex(t)
	a := startDaemon(t, joinTailnet(t, url, "alpha-summon"), rexA, nil)
	b := startDaemon(t, joinTailnet(t, url, "beta-summon"), rexB, nil)

	toB := filepath.Join(a.peersDir(), "beta.sock")
	toA := filepath.Join(b.peersDir(), "alpha.sock")
	waitFor(t, "peer sockets", func() bool { return exists(toA) && exists(toB) })
	roundTrip(t, toB, "alpha to beta over wireguard")
	roundTrip(t, toA, "beta to alpha over wireguard")

	st := b.Status()
	if st.Accepted != 1 || st.Rejected != 0 || st.Self.Name != "beta-summon" || st.Self.Login == "" {
		t.Errorf("status = %+v", st)
	}
}

func TestTailnetOtherUserIsRejected(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Tailscale nodes")
	}
	url := startTailnet(t, false) // each node gets its own user
	rex, conns := echoRex(t)
	mine := startDaemon(t, joinTailnet(t, url, "beta-summon"), rex, nil)
	other := joinTailnet(t, url, "gamma-summon")
	otherDaemon := startDaemon(t, other, rex, nil)

	// Find my node's address the way the other user's node sees it.
	var addr string
	waitFor(t, "peer visibility", func() bool {
		_, peers, _ := other.Status(context.Background())
		for _, p := range peers {
			if p.Name == "beta-summon" {
				addr = p.Addr
			}
		}
		return addr != "" && mine.Status().Self.State == "Running"
	})
	time.Sleep(300 * time.Millisecond) // several discovery rounds
	if exists(filepath.Join(mine.peersDir(), "gamma.sock")) || exists(filepath.Join(otherDaemon.peersDir(), "beta.sock")) {
		t.Fatal("another user's node became a peer")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := other.Dial(ctx, addr, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "let me in")
	c.SetDeadline(time.Now().Add(20 * time.Second))
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Errorf("other user got %q back", got)
	}
	if conns() != 0 {
		t.Errorf("rex saw %d connections from another user", conns())
	}
	if st := mine.Status(); st.Rejected != 1 || st.Accepted != 0 {
		t.Errorf("status = %+v", st)
	}
}

// TestRexThroughTailnet drives a real, throwaway Rex server from the rex CLI
// through two daemons. It never touches the user's own Rex server.
func TestRexThroughTailnet(t *testing.T) {
	if testing.Short() {
		t.Skip("starts real Tailscale nodes")
	}
	if _, err := exec.LookPath("rex"); err != nil {
		t.Skip("rex isn't installed")
	}
	env := []string{}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "REX_") {
			env = append(env, kv)
		}
	}

	dir := t.TempDir()
	sock := filepath.Join(dir, "rex.sock")
	server := exec.Command("rex", "server", "run", "--listen", "unix://"+sock,
		"--state-dir", filepath.Join(dir, "state"), "--restore=false", "--config", os.DevNull)
	server.Env = env
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Process.Signal(os.Interrupt); server.Wait() })
	waitFor(t, "throwaway rex server", func() bool { return exists(sock) })

	url := startTailnet(t, true)
	noRex := filepath.Join(dir, "none.sock")
	startDaemon(t, joinTailnet(t, url, "beta-summon"), sock, nil)
	client := startDaemon(t, joinTailnet(t, url, "alpha-summon"), noRex, nil)
	peer := filepath.Join(client.peersDir(), "beta.sock")
	waitFor(t, "peer socket", func() bool { return exists(peer) })

	rex := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("rex", append([]string{"-S", "unix://" + peer, "--autostart=false", "--timeout", "30s"}, args...)...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("rex %v: %v\n%s", args, err, out)
		}
		return string(out)
	}

	// Control channel: the reply must come from the throwaway server.
	var who struct{ PID int }
	json.Unmarshal([]byte(rex("whoami", "--json")), &who)
	if who.PID != server.Process.Pid {
		t.Fatalf("reached server pid %d, want the throwaway server, pid %d", who.PID, server.Process.Pid)
	}

	// Create a session, run a command in it, and read the terminal back,
	// which also exercises the data channel.
	var created struct {
		SessionID      string `json:"session_id"`
		InitialWindows []struct {
			BlockIDs []string `json:"block_ids"`
		} `json:"initial_windows"`
	}
	json.Unmarshal([]byte(rex("new", "summon-test", "--json", "--", "sh", "-c", "echo mesh-$((6*7)); exec sleep 60")), &created)
	if created.SessionID == "" || len(created.InitialWindows) == 0 {
		t.Fatalf("session not created: %+v", created)
	}
	block := created.InitialWindows[0].BlockIDs[0]
	waitFor(t, "terminal output", func() bool {
		return strings.Contains(rex("capture", "-s", created.SessionID, "-b", block, "--trim"), "mesh-42")
	})
	if out := rex("ls"); !strings.Contains(out, "summon-test") {
		t.Errorf("session missing from ls:\n%s", out)
	}
}
