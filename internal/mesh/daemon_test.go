package mesh

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuthorize(t *testing.T) {
	owner := Self{UserID: 7, Login: "owner@example.com"}
	me := Identity{UserID: 7, Login: "owner@example.com", Node: "node"}
	tests := []struct {
		name  string
		self  Self
		allow string
		id    Identity
		ok    bool
	}{
		{"owner", owner, "", me, true},
		{"other tailnet member", owner, "", Identity{UserID: 8, Login: "other@example.com"}, false},
		{"tagged caller", owner, "", Identity{UserID: 7, Login: "owner@example.com", Tagged: true}, false},
		{"shared-in caller", owner, "", Identity{UserID: 7, Login: "owner@example.com", Shared: true}, false},
		{"no identity", owner, "", Identity{}, false},
		{"same login, no user id", owner, "", Identity{Login: "owner@example.com"}, false},
		{"tagged self, no allow-login", Self{UserID: 7, Tagged: true}, "", me, false},
		{"self not signed in", Self{}, "", me, false},
		{"allow-login matches", Self{UserID: 9, Tagged: true}, "OWNER@example.com", me, true},
		{"allow-login differs", owner, "third@example.com", me, false},
		{"allow-login, tagged caller", owner, "owner@example.com", Identity{UserID: 7, Login: "owner@example.com", Tagged: true}, false},
	}
	for _, tt := range tests {
		err := authorize(tt.self, tt.allow, tt.id)
		if (err == nil) != tt.ok {
			t.Errorf("%s: authorize = %v, want ok=%v", tt.name, err, tt.ok)
		}
	}
}

// fakeNet stands in for a tailnet: nodes listen on loopback TCP and the net
// remembers which node dialed each connection.
type fakeNet struct {
	mu      sync.Mutex
	nodes   map[string]*fakeNode // by addr
	callers map[string]Identity  // by the dialer's local address
}

type fakeNode struct {
	net  *fakeNet
	self Self
	id   Identity
	addr string // fake tailnet IP
	ln   net.Listener
	gone bool
}

func newFakeNet() *fakeNet {
	return &fakeNet{nodes: map[string]*fakeNode{}, callers: map[string]Identity{}}
}

func (n *fakeNet) join(name string, userID int64, login string) *fakeNode {
	n.mu.Lock()
	defer n.mu.Unlock()
	m := &fakeNode{
		net:  n,
		self: Self{Name: name, DNSName: name + ".test.ts.net", Login: login, UserID: userID, State: "Running"},
		id:   Identity{UserID: userID, Login: login, Node: name},
		addr: fmt.Sprintf("100.64.0.%d", len(n.nodes)+1),
	}
	n.nodes[m.addr] = m
	return m
}

func (m *fakeNode) Listen(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	m.net.mu.Lock()
	m.ln = ln
	m.net.mu.Unlock()
	return ln, err
}

func (m *fakeNode) Dial(ctx context.Context, addr string, port int) (net.Conn, error) {
	// Hold the lock across the dial so WhoIs can't run before the caller is
	// recorded.
	m.net.mu.Lock()
	defer m.net.mu.Unlock()
	peer := m.net.nodes[addr]
	if peer == nil || peer.ln == nil {
		return nil, fmt.Errorf("no node at %s", addr)
	}
	c, err := net.Dial("tcp", peer.ln.Addr().String())
	if err == nil {
		m.net.callers[c.LocalAddr().String()] = m.id
	}
	return c, err
}

func (m *fakeNode) WhoIs(ctx context.Context, remote string) (Identity, error) {
	m.net.mu.Lock()
	defer m.net.mu.Unlock()
	id, ok := m.net.callers[remote]
	if !ok {
		return Identity{}, fmt.Errorf("unknown caller %s", remote)
	}
	return id, nil
}

func (m *fakeNode) Status(ctx context.Context) (Self, []Peer, error) {
	m.net.mu.Lock()
	defer m.net.mu.Unlock()
	var peers []Peer
	for _, p := range m.net.nodes {
		if p != m && !p.gone {
			peers = append(peers, Peer{Name: p.self.Name, DNSName: p.self.DNSName, Addr: p.addr,
				Online: true, UserID: p.self.UserID, Login: p.self.Login, Tagged: p.id.Tagged, Shared: p.id.Shared})
		}
	}
	return m.self, peers, nil
}

func (m *fakeNode) Close() error { return nil }

// echoRex is a stand-in Rex server: it echoes bytes and counts connections.
func echoRex(t *testing.T) (path string, conns func() int) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "rex.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	n := 0
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			n++
			mu.Unlock()
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return path, func() int { mu.Lock(); defer mu.Unlock(); return n }
}

func startDaemon(t *testing.T, mesh Network, rexSocket string, mod func(*Config)) *Daemon {
	t.Helper()
	cfg := Config{
		StateDir:  t.TempDir(),
		RexSocket: func() string { return rexSocket },
		Port:      80,
		Suffix:    "-summon",
		Poll:      50 * time.Millisecond,
		Log:       slog.New(slog.NewTextHandler(testLogWriter{t}, nil)),
	}
	if mod != nil {
		mod(&cfg)
	}
	d := NewDaemon(cfg, mesh)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil && err != context.Canceled {
			t.Errorf("daemon: %v", err)
		}
	})
	return d
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

// roundTrip sends msg through sock and expects it echoed back.
func roundTrip(t *testing.T, sock, msg string) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(c, msg)
	c.(*net.UnixConn).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != msg {
		t.Fatalf("round trip through %s = %q, %v; want %q", sock, got, err, msg)
	}
}

func TestMeshBothDirections(t *testing.T) {
	tn := newFakeNet()
	rexA, connsA := echoRex(t)
	rexB, connsB := echoRex(t)
	a := startDaemon(t, tn.join("alpha-summon", 1, "owner@example.com"), rexA, nil)
	b := startDaemon(t, tn.join("beta-summon", 1, "owner@example.com"), rexB, nil)

	toB := filepath.Join(a.peersDir(), "beta.sock")
	toA := filepath.Join(b.peersDir(), "alpha.sock")
	waitFor(t, "peer sockets", func() bool { return exists(toA) && exists(toB) })

	roundTrip(t, toB, "from alpha to beta")
	roundTrip(t, toA, "from beta to alpha")
	if connsA() != 1 || connsB() != 1 {
		t.Errorf("rex connections: a=%d b=%d, want 1 each", connsA(), connsB())
	}

	for _, p := range []string{toA, toB, a.controlPath()} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, err %v; want 0600", p, fi.Mode().Perm(), err)
		}
	}
	if st := a.Status(); len(st.Peers) != 1 || st.Peers[0].Name != "beta" || st.Outbound != 1 || st.Accepted != 1 || st.Allowed != "owner@example.com" {
		t.Errorf("status = %+v", st)
	}
}

func TestStrangerIsRejected(t *testing.T) {
	tn := newFakeNet()
	rex, conns := echoRex(t)
	mine := startDaemon(t, tn.join("beta-summon", 1, "owner@example.com"), rex, nil)
	strangerMesh := tn.join("gamma-summon", 2, "other@example.com")
	stranger := startDaemon(t, strangerMesh, rex, nil)

	// Neither side offers a socket for the other.
	time.Sleep(200 * time.Millisecond)
	if exists(filepath.Join(mine.peersDir(), "gamma.sock")) || exists(filepath.Join(stranger.peersDir(), "beta.sock")) {
		t.Fatal("a stranger's node became a peer")
	}

	// A stranger who dials directly is cut off before reaching Rex.
	waitFor(t, "listener", func() bool { tn.mu.Lock(); defer tn.mu.Unlock(); return tn.nodes["100.64.0.1"].ln != nil })
	c, err := strangerMesh.Dial(context.Background(), "100.64.0.1", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "let me in")
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if got, _ := io.ReadAll(c); len(got) != 0 {
		t.Errorf("stranger got %q back", got)
	}
	if conns() != 0 {
		t.Errorf("rex saw %d connections from a stranger", conns())
	}
	if st := mine.Status(); st.Rejected != 1 || st.Accepted != 0 {
		t.Errorf("status = %+v", st)
	}
}

func TestPeerLeavesAndIgnoredNames(t *testing.T) {
	tn := newFakeNet()
	rex, _ := echoRex(t)
	am := tn.join("alpha-summon", 1, "owner@example.com")
	b := tn.join("beta-summon", 1, "owner@example.com")
	tn.join("plain", 1, "owner@example.com")                  // no suffix
	tn.join("..-summon", 1, "owner@example.com")              // unsafe name
	tagged := tn.join("delta-summon", 1, "owner@example.com") // tagged
	tn.mu.Lock()
	tagged.id.Tagged = true
	tn.mu.Unlock()
	a := startDaemon(t, am, rex, nil)

	sock := filepath.Join(a.peersDir(), "beta.sock")
	waitFor(t, "peer socket", func() bool { return exists(sock) })
	entries, _ := os.ReadDir(a.peersDir())
	if len(entries) != 1 {
		t.Errorf("peers dir has %d entries, want only beta.sock", len(entries))
	}

	tn.mu.Lock()
	b.gone = true
	tn.mu.Unlock()
	waitFor(t, "socket removal", func() bool { return !exists(sock) })
}

func TestRestartCleansUpAndLocks(t *testing.T) {
	tn := newFakeNet()
	rex, _ := echoRex(t)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "peers"), 0o700)
	stale := filepath.Join(dir, "peers", "ghost.sock")
	os.WriteFile(stale, nil, 0o600)

	a := startDaemon(t, tn.join("alpha-summon", 1, "owner@example.com"), rex, func(c *Config) { c.StateDir = dir })
	waitFor(t, "control socket", func() bool { return exists(a.controlPath()) })
	if exists(stale) {
		t.Error("stale socket survived a restart")
	}

	second := NewDaemon(a.cfg, tn.join("dup-summon", 1, "owner@example.com"))
	if err := second.Run(context.Background()); err == nil {
		t.Error("a second daemon ran in the same state dir")
	}
	if !exists(a.controlPath()) {
		t.Error("the failed second daemon removed the first one's control socket")
	}
}

// testLogWriter sends daemon logs to the test log, shown with -v or on failure.
type testLogWriter struct{ t *testing.T }

func (w testLogWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimSpace(string(p)))
	return len(p), nil
}
