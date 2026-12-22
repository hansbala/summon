package mesh

import (
	"context"
	"errors"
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
	net       *fakeNet
	self      Self
	id        Identity
	addr      string // fake tailnet IP
	ln        net.Listener
	gone      bool
	statusErr error // what Status fails with, as a stuck node would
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
	if m.statusErr != nil {
		return Self{}, nil, m.statusErr
	}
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
	path = filepath.Join(tempDir(t), "rex.sock")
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
		StateDir:  tempDir(t),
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
	msg = "GET /api/control HTTP/1.1\r\nHost: rex\r\n\r\n" + msg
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
	dir := tempDir(t)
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

// dialNode connects from one fake node to another's tailnet listener.
func dialNode(t *testing.T, tn *fakeNet, from, to *fakeNode) net.Conn {
	t.Helper()
	waitFor(t, "listener", func() bool { tn.mu.Lock(); defer tn.mu.Unlock(); return to.ln != nil })
	c, err := from.Dial(context.Background(), to.addr, 80)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

// exchange sends req and returns everything the other side sends back.
func exchange(c net.Conn, req string) string {
	io.WriteString(c, req)
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	got, _ := io.ReadAll(c)
	return string(got)
}

const plainRequest = "GET /api/control HTTP/1.1\r\nHost: rex\r\nUpgrade: websocket\r\n\r\n"

func TestOwnerDoesNotFollowASecondSignIn(t *testing.T) {
	tn := newFakeNet()
	rex, conns := echoRex(t)
	dir := tempDir(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	mine := tn.join("beta-summon", 1, "owner@example.com")
	other := tn.join("gamma-summon", 2, "other@example.com")
	d := startDaemon(t, node, rex, func(c *Config) { c.StateDir = dir })

	if got := exchange(dialNode(t, tn, mine, node), plainRequest); got != plainRequest {
		t.Fatalf("owner before the change got %q", got)
	}
	if fi, err := os.Stat(d.ownerPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("owner file: %v, %v", fi, err)
	}

	// Someone else uses a later sign-in link: the node now belongs to them.
	tn.mu.Lock()
	node.self.UserID, node.self.Login = 2, "other@example.com"
	tn.mu.Unlock()
	waitFor(t, "owner check", func() bool { return d.Status().Problem != "" })

	before := conns()
	for name, from := range map[string]*fakeNode{"new owner": other, "old owner": mine} {
		if got := exchange(dialNode(t, tn, from, node), plainRequest); got != "" {
			t.Errorf("%s got %q after the owner changed", name, got)
		}
	}
	if conns() != before {
		t.Error("a caller reached Rex after the owner changed")
	}
	if st := d.Status(); st.Allowed != "" || len(st.Peers) != 0 {
		t.Errorf("status after the change = %+v", st)
	}
	if exists(filepath.Join(d.peersDir(), "gamma.sock")) || exists(filepath.Join(d.peersDir(), "beta.sock")) {
		t.Error("peer sockets remain after the owner changed")
	}

	// Signing back in as the recorded owner restores service.
	tn.mu.Lock()
	node.self.UserID, node.self.Login = 1, "owner@example.com"
	tn.mu.Unlock()
	waitFor(t, "recovery", func() bool { return d.Status().Problem == "" })
	if got := exchange(dialNode(t, tn, mine, node), plainRequest); got != plainRequest {
		t.Errorf("owner after recovery got %q", got)
	}
}

func TestRecordedOwnerSurvivesRestartAndDamage(t *testing.T) {
	tn := newFakeNet()
	rex, conns := echoRex(t)
	dir := tempDir(t)
	os.WriteFile(filepath.Join(dir, "owner"), []byte(`{"user_id":1,"login":"owner@example.com"}`), 0o600)

	// The node comes up signed in as someone other than the recorded owner.
	node := tn.join("alpha-summon", 2, "other@example.com")
	other := tn.join("gamma-summon", 2, "other@example.com")
	d := startDaemon(t, node, rex, func(c *Config) { c.StateDir = dir })
	if got := exchange(dialNode(t, tn, other, node), plainRequest); got != "" || conns() != 0 {
		t.Errorf("a new account got %q past a recorded owner", got)
	}
	if !strings.Contains(d.Status().Problem, "owner@example.com") {
		t.Errorf("problem = %q", d.Status().Problem)
	}

	// A damaged owner file admits nobody, not everybody.
	dir2 := tempDir(t)
	os.WriteFile(filepath.Join(dir2, "owner"), []byte("{"), 0o600)
	node2 := tn.join("delta-summon", 2, "other@example.com")
	d2 := startDaemon(t, node2, rex, func(c *Config) { c.StateDir = dir2 })
	if got := exchange(dialNode(t, tn, other, node2), plainRequest); got != "" || conns() != 0 {
		t.Errorf("a caller got %q past a damaged owner file", got)
	}
	if !strings.Contains(d2.Status().Problem, "damaged") {
		t.Errorf("problem = %q", d2.Status().Problem)
	}
}

func TestBrowserRequestsAreRefused(t *testing.T) {
	tn := newFakeNet()
	rex, conns := echoRex(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	mine := tn.join("beta-summon", 1, "owner@example.com")
	d := startDaemon(t, node, rex, nil)

	refused := map[string]string{
		"websocket from a page": "GET /api/control HTTP/1.1\r\nHost: alpha-summon.test.ts.net\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\n\r\n",
		"dns rebinding":         "GET /api/control HTTP/1.1\r\nHost: evil.example\r\nORIGIN : http://evil.example\r\n\r\n",
		"bare line feeds":       "GET /api/control HTTP/1.1\nHost: x\norigin: null\n\n",
		"fetch metadata only":   "POST /api/control HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: cross-site\r\n\r\n{}",
		"not http":              "\x16\x03\x01 a TLS hello or anything else",
		"headers never end":     "GET / HTTP/1.1\r\n" + strings.Repeat("X-Pad: "+strings.Repeat("a", 1000)+"\r\n", 80),
	}
	for name, req := range refused {
		got := exchange(dialNode(t, tn, mine, node), req)
		if strings.Contains(got, "Host:") || strings.Contains(got, "X-Pad") || strings.Contains(got, "TLS") {
			t.Errorf("%s: the request reached Rex: %q", name, got)
		}
	}
	if conns() != 0 {
		t.Errorf("Rex saw %d connections from refused requests", conns())
	}
	if got := exchange(dialNode(t, tn, mine, node), refused["websocket from a page"]); !strings.HasPrefix(got, "HTTP/1.1 403 ") {
		t.Errorf("a page's request got %q, want a 403", got)
	}

	// A normal client is forwarded byte for byte, including what follows the
	// headers and a header that merely mentions an origin.
	for _, req := range []string{
		plainRequest + "frame bytes \x00\x01 sent right after the handshake",
		"GET /api/data HTTP/1.1\nHost: rex\nX-Origin-Note: Origin: x\n\nbody",
	} {
		if got := exchange(dialNode(t, tn, mine, node), req); got != req {
			t.Errorf("client request came back as %q, want %q", got, req)
		}
	}
	if st := d.Status(); st.Accepted != 2 || st.Rejected != int64(len(refused))+1 {
		t.Errorf("status = %+v", st)
	}
}

func TestRedactLinks(t *testing.T) {
	got := redactLinks(`To start, go to: https://login.example.com/a/1234abcd and "http://x/y?z=1" done`)
	if strings.Contains(got, "1234abcd") || strings.Contains(got, "http") || !strings.HasSuffix(got, " done") {
		t.Errorf("redactLinks = %q", got)
	}
}

// logBuffer collects a daemon's log for a test to read.
type logBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestStuckNodeFailsFastThenExits(t *testing.T) {
	tn := newFakeNet()
	rex, _ := echoRex(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	startDaemon(t, tn.join("beta-summon", 1, "owner@example.com"), rex, nil)
	var logs logBuffer
	d := NewDaemon(Config{
		StateDir: tempDir(t), RexSocket: func() string { return rex }, Port: 80, Suffix: "-summon",
		Poll: 20 * time.Millisecond, StuckAfter: 300 * time.Millisecond,
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
	}, node)
	done := make(chan error, 1)
	go func() { done <- d.Run(context.Background()) }()
	sock := filepath.Join(d.peersDir(), "beta.sock")
	waitFor(t, "peer socket", func() bool { return exists(sock) })
	roundTrip(t, sock, "while healthy")

	// The node stops answering, as a deadlocked one does.
	tn.mu.Lock()
	node.statusErr = context.DeadlineExceeded
	tn.mu.Unlock()
	waitFor(t, "unhealthy", func() bool { return d.Status().Unhealthy })

	// Local connections are refused at once instead of left hanging.
	start := time.Now()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if got, _ := io.ReadAll(c); len(got) != 0 || time.Since(start) > time.Second {
		t.Errorf("connection to a stuck daemon returned %q after %v, want a quick close", got, time.Since(start))
	}
	c.Close()

	select {
	case err := <-done:
		if !errors.Is(err, ErrStuck) {
			t.Fatalf("Run returned %v, want ErrStuck", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the daemon kept running with a node that never answers")
	}
	if exists(sock) || exists(d.controlPath()) {
		t.Error("sockets were left behind")
	}
	if !strings.Contains(logs.String(), "refusing local connections") {
		t.Errorf("log doesn't say connections were refused:\n%s", logs.String())
	}
}

func TestOneSlowAnswerIsNotStuck(t *testing.T) {
	tn := newFakeNet()
	rex, _ := echoRex(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	startDaemon(t, tn.join("beta-summon", 1, "owner@example.com"), rex, nil)
	d := startDaemon(t, node, rex, func(c *Config) { c.StuckAfter = 150 * time.Millisecond })
	sock := filepath.Join(d.peersDir(), "beta.sock")
	waitFor(t, "peer socket", func() bool { return exists(sock) })

	for i := 0; i < 3; i++ {
		tn.mu.Lock()
		node.statusErr = context.DeadlineExceeded
		tn.mu.Unlock()
		waitFor(t, "unhealthy", func() bool { return d.Status().Unhealthy })
		tn.mu.Lock()
		node.statusErr = nil
		tn.mu.Unlock()
		waitFor(t, "healthy", func() bool { return !d.Status().Unhealthy })
	}
	time.Sleep(300 * time.Millisecond) // well past StuckAfter since the first failure
	roundTrip(t, sock, "after recovering")
}

func TestInboundConnectionsAreCapped(t *testing.T) {
	tn := newFakeNet()
	rex, conns := echoRex(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	mine := tn.join("beta-summon", 1, "owner@example.com")
	d := startDaemon(t, node, rex, func(c *Config) { c.MaxInbound = 2 })

	// Two callers that never finish their request hold both slots.
	a, b := dialNode(t, tn, mine, node), dialNode(t, tn, mine, node)
	io.WriteString(a, "GET / HTTP/1.1\r\n")
	io.WriteString(b, "GET / HTTP/1.1\r\n")
	time.Sleep(100 * time.Millisecond)

	if got := exchange(dialNode(t, tn, mine, node), plainRequest); got != "" {
		t.Errorf("a third connection got %q, want to be turned away", got)
	}
	if st := d.Status(); st.Rejected != 1 || conns() != 0 {
		t.Errorf("rejected=%d rex conns=%d", st.Rejected, conns())
	}

	// A slot frees up when a caller goes away.
	a.Close()
	waitFor(t, "free slot", func() bool { return len(d.inbound) == 1 })
	if got := exchange(dialNode(t, tn, mine, node), plainRequest); got != plainRequest {
		t.Errorf("after a slot freed, got %q", got)
	}
}

func TestConnectionEndIsLogged(t *testing.T) {
	tn := newFakeNet()
	rex, _ := echoRex(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	mine := tn.join("beta-summon", 1, "owner@example.com")
	var logs logBuffer
	d := startDaemon(t, node, rex, func(c *Config) { c.Log = slog.New(slog.NewTextHandler(&logs, nil)) })

	req := plainRequest + "12345"
	if got := exchange(dialNode(t, tn, mine, node), req); got != req {
		t.Fatalf("got %q", got)
	}
	waitFor(t, "closed line", func() bool { return strings.Contains(logs.String(), "msg=closed") })
	var line string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "msg=closed") {
			line = l
		}
	}
	for _, want := range []string{"conn=1", "node=beta-summon", "ended_by=caller", fmt.Sprintf("bytes_in=%d", len(req)), fmt.Sprintf("bytes_out=%d", len(req))} {
		if !strings.Contains(line, want) {
			t.Errorf("closed line lacks %s: %s", want, line)
		}
	}
	_ = d
}

func TestRejectionsDontFloodTheLog(t *testing.T) {
	tn := newFakeNet()
	rex, _ := echoRex(t)
	node := tn.join("alpha-summon", 1, "owner@example.com")
	other := tn.join("gamma", 2, "other@example.com")
	var logs logBuffer
	d := startDaemon(t, node, rex, func(c *Config) { c.Log = slog.New(slog.NewTextHandler(&logs, nil)) })
	for i := 0; i < 30; i++ {
		exchange(dialNode(t, tn, other, node), plainRequest)
	}
	waitFor(t, "rejections", func() bool { return d.Status().Rejected == 30 })
	if n := strings.Count(logs.String(), "msg=rejected"); n < 1 || n > 5 {
		t.Errorf("30 rejections wrote %d log lines, want a few", n)
	}
}

func TestImportantLine(t *testing.T) {
	if !importantLine("ipnlocal watchdog goroutine stacks:\ngoroutine 1 [running]:") {
		t.Error("the deadlock report would be dropped")
	}
	if importantLine("magicsock: disco: node [abc] now using 1.2.3.4:41641") {
		t.Error("routine lines would be kept")
	}
}

// tempDir returns a new directory with a short path. Unix socket paths are
// limited to about 100 bytes, and the default temporary directory on macOS
// uses most of that before a test adds anything.
func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}
