package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Config is what a daemon needs to run.
type Config struct {
	StateDir   string        // holds peers/, control.sock and the lock
	RexSocket  func() string // path of the local Rex server socket
	Port       int           // tailnet port daemons listen on
	Suffix     string        // nodes named *Suffix are peers
	AllowLogin string        // admit this login instead of the node's owner
	Poll       time.Duration // how often to look for peers
	StuckAfter time.Duration // give up once the node hasn't answered for this long
	MaxInbound int           // most inbound connections at once
	Version    string        // reported by Status
	Log        *slog.Logger
}

// Daemon carries connections between local sockets and other daemons.
type Daemon struct {
	cfg     Config
	network Network
	log     *slog.Logger

	mu       sync.Mutex
	self     Self
	owner    *owner               // who this machine was set up for; nil until first sign-in
	ownerErr error                // why nobody is admitted, if the owner check failed
	peers    map[string]*peerSock // by name without the suffix

	failures     int       // consecutive failed status lookups
	firstFailure time.Time // when the current run of failures began
	unhealthy    atomic.Bool

	inbound      chan struct{} // one slot per inbound connection in progress
	rejectLog    throttle
	unhealthyLog throttle

	accepted, rejected, outbound atomic.Int64
}

// ErrStuck is returned by Run when the embedded Tailscale node has stopped
// answering. The process should exit so that its service manager starts a
// fresh one: a node in this state does not recover by itself.
var ErrStuck = errors.New("the embedded Tailscale node stopped responding")

// throttle limits how often one kind of line is logged, so that a caller who
// is refused over and over can't fill the log.
type throttle struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

// allow reports whether to log now, and how many lines were skipped since
// the last one that was logged.
func (t *throttle) allow(every time.Duration) (ok bool, skipped int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if now := time.Now(); t.last.IsZero() || now.Sub(t.last) >= every {
		skipped, t.suppressed, t.last = t.suppressed, 0, now
		return true, skipped
	}
	t.suppressed++
	return false, 0
}

type peerSock struct {
	name string
	path string
	ln   net.Listener
	peer atomic.Pointer[Peer]
}

// NewDaemon returns a daemon that uses network to reach other daemons.
func NewDaemon(cfg Config, network Network) *Daemon {
	if cfg.Poll == 0 {
		cfg.Poll = 10 * time.Second
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.StuckAfter == 0 {
		cfg.StuckAfter = time.Minute
	}
	if cfg.MaxInbound == 0 {
		cfg.MaxInbound = 256
	}
	return &Daemon{cfg: cfg, network: network, log: cfg.Log, peers: map[string]*peerSock{},
		inbound: make(chan struct{}, cfg.MaxInbound)}
}

// PeersDir is where the daemon keeps one socket per peer.
func (d *Daemon) PeersDir() string { return d.peersDir() }

func (d *Daemon) peersDir() string    { return filepath.Join(d.cfg.StateDir, "peers") }
func (d *Daemon) controlPath() string { return filepath.Join(d.cfg.StateDir, "control.sock") }
func (d *Daemon) ownerPath() string   { return filepath.Join(d.cfg.StateDir, "owner") }

// owner is the account a machine was set up for. It is recorded at the first
// sign-in and never follows the node to another account: someone who gets
// hold of a later sign-in link must not gain access by using it.
type owner struct {
	UserID int64  `json:"user_id"`
	Login  string `json:"login"`
}

// setSelfLocked records the node's current state and checks it against the
// recorded owner. The caller holds d.mu.
func (d *Daemon) setSelfLocked(self Self) {
	d.self = self
	if d.cfg.AllowLogin != "" || self.State != "Running" || self.Tagged || self.UserID == 0 {
		return // authorize refuses these cases, or --allow-login decides
	}
	if d.owner == nil && d.ownerErr == nil {
		d.owner, d.ownerErr = loadOrRecordOwner(d.ownerPath(), owner{self.UserID, self.Login})
		if d.ownerErr != nil {
			d.log.Error("owner check failed; admitting nobody", "err", d.ownerErr)
			return
		}
	}
	if d.owner == nil {
		return
	}
	var err error
	if d.owner.UserID != self.UserID {
		err = fmt.Errorf("this machine was set up for %s, but its node is now signed in as %s; "+
			"if that is intended, delete %s and restart summon", d.owner.Login, self.Login, d.ownerPath())
	}
	if err != nil && (d.ownerErr == nil || d.ownerErr.Error() != err.Error()) {
		d.log.Error("owner changed; admitting nobody", "err", err)
	}
	d.ownerErr = err
}

// loadOrRecordOwner reads the recorded owner, or records current as the owner
// if there is none yet.
func loadOrRecordOwner(path string, current owner) (*owner, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var o owner
		if err := json.Unmarshal(data, &o); err != nil || o.UserID == 0 {
			return nil, fmt.Errorf("owner file %s is damaged; delete it and restart summon to record the owner again", path)
		}
		return &o, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read owner file: %w", err)
	}
	data, _ = json.Marshal(current)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("record owner: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return nil, fmt.Errorf("record owner: %w", err)
	}
	return &current, nil
}

// admit decides whether id may use this daemon, as a caller or as a peer.
// The caller holds d.mu.
func (d *Daemon) admitLocked(id Identity) error {
	if d.ownerErr != nil {
		return d.ownerErr
	}
	return authorize(d.self, d.cfg.AllowLogin, id)
}

// Run serves until ctx ends. It returns an error if another daemon already
// uses the state directory, and ErrStuck if the node stops answering.
func (d *Daemon) Run(ctx context.Context) error {
	if err := os.MkdirAll(d.peersDir(), 0o700); err != nil {
		return err
	}
	for _, dir := range []string{d.cfg.StateDir, d.peersDir()} {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	lock, err := lockDir(d.cfg.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	// Sockets left by a daemon that didn't exit cleanly.
	stale, _ := filepath.Glob(filepath.Join(d.peersDir(), "*.sock"))
	for _, p := range append(stale, d.controlPath()) {
		os.Remove(p)
	}

	ctl, err := listenUnix(d.controlPath())
	if err != nil {
		return err
	}
	httpSrv := &http.Server{Handler: http.HandlerFunc(d.serveStatus)}
	go httpSrv.Serve(ctl)
	defer httpSrv.Close()
	defer os.Remove(d.controlPath())
	defer d.closePeers()

	if err := d.waitRunning(ctx); err != nil {
		return err
	}

	ln, err := d.network.Listen(d.cfg.Port)
	if err != nil {
		return fmt.Errorf("listen on tailnet: %w", err)
	}
	go func() { <-ctx.Done(); ln.Close() }()
	go d.acceptInbound(ctx, ln)

	t := time.NewTicker(d.cfg.Poll)
	defer t.Stop()
	for {
		if err := d.discover(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// waitRunning blocks until the node is signed in, logging the sign-in link.
func (d *Daemon) waitRunning(ctx context.Context) error {
	shown := ""
	for {
		self, _, err := d.network.Status(ctx)
		if err == nil {
			d.mu.Lock()
			d.setSelfLocked(self)
			d.mu.Unlock()
			if self.State == "Running" {
				d.log.Info("joined tailnet", "node", self.Name, "login", self.Login)
				return nil
			}
			if self.AuthURL != "" && self.AuthURL != shown {
				// The link itself stays out of the log: whoever opens it
				// decides which account owns this node.
				shown = self.AuthURL
				d.log.Warn("sign-in needed: run \"summon status\" to see the link")
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// authorize decides whether a caller may reach the local Rex server. Anything
// that isn't clearly the owner is refused.
func authorize(self Self, allowLogin string, id Identity) error {
	switch {
	case id.Tagged:
		return errors.New("caller is a tagged device")
	case id.Shared:
		return errors.New("caller is shared in from another tailnet")
	case id.Login == "" || id.UserID == 0:
		return errors.New("caller has no user identity")
	}
	if allowLogin != "" {
		if !strings.EqualFold(id.Login, allowLogin) {
			return fmt.Errorf("caller %s is not %s", id.Login, allowLogin)
		}
		return nil
	}
	if self.Tagged || self.UserID == 0 {
		return errors.New("this node has no owner; set --allow-login")
	}
	if id.UserID != self.UserID {
		return fmt.Errorf("caller %s is not this node's owner", id.Login)
	}
	return nil
}

func (d *Daemon) acceptInbound(ctx context.Context, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				d.log.Error("tailnet listener stopped", "err", err)
			}
			return
		}
		select {
		case d.inbound <- struct{}{}:
			go func() {
				defer func() { <-d.inbound }()
				d.handleInbound(ctx, c)
			}()
		default:
			// Nobody has been identified yet, so this limit also bounds
			// what a device that will be refused can cost.
			d.reject(c, Identity{}, fmt.Errorf("already serving %d connections", d.cfg.MaxInbound))
		}
	}
}

// reject closes c, counts it, and logs why, at most once a second.
func (d *Daemon) reject(c net.Conn, id Identity, reason error) {
	d.rejected.Add(1)
	if ok, skipped := d.rejectLog.allow(time.Second); ok {
		d.log.Warn("rejected", "remote", c.RemoteAddr().String(), "node", id.Node, "login", id.Login,
			"reason", reason, "not_logged", skipped)
	}
	c.Close()
}

func (d *Daemon) handleInbound(ctx context.Context, c net.Conn) {
	remote := c.RemoteAddr().String()
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	id, err := d.network.WhoIs(wctx, remote)
	cancel()
	if err == nil {
		d.mu.Lock()
		err = d.admitLocked(id)
		d.mu.Unlock()
	}
	var head []byte
	if err == nil {
		// A web page open on one of the owner's devices connects from an
		// admitted device too. Browsers can't hide that a request is theirs.
		if head, err = readRequestHead(c); err == nil && fromBrowser(head) {
			err = errors.New("request comes from a web page")
			io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
	}
	if err != nil {
		d.reject(c, id, err)
		return
	}
	path := d.cfg.RexSocket()
	rex, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		d.log.Error("local Rex server not reachable", "socket", path, "err", err)
		c.Close()
		return
	}
	if _, err := rex.Write(head); err != nil {
		d.log.Error("local Rex server closed the connection", "err", err)
		c.Close()
		rex.Close()
		return
	}
	n := d.accepted.Add(1)
	d.log.Info("accepted", "conn", n, "node", id.Node, "login", id.Login)
	start := time.Now()
	st := proxy(c, rex)
	d.log.Info("closed", "conn", n, "node", id.Node, "after", time.Since(start).Round(time.Millisecond),
		"ended_by", st.endedBy("caller", "rex"), "bytes_in", st.aToB+int64(len(head)), "bytes_out", st.bToA, "err", st.errString())
}

const (
	maxRequestHead     = 64 << 10
	requestHeadTimeout = 15 * time.Second
)

// readRequestHead reads the first HTTP request's line and headers from c,
// along with any bytes that arrived after them. Rex speaks HTTP, so a caller
// that sends anything else is turned away.
func readRequestHead(c net.Conn) ([]byte, error) {
	c.SetReadDeadline(time.Now().Add(requestHeadTimeout))
	defer c.SetReadDeadline(time.Time{})
	var head []byte
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		head = append(head, buf[:n]...)
		if headEnd(head) >= 0 {
			return head, nil
		}
		if err != nil {
			return nil, fmt.Errorf("no HTTP request: %w", err)
		}
		if len(head) > maxRequestHead {
			return nil, errors.New("HTTP request headers are too large")
		}
	}
}

// headEnd returns the index just past the blank line that ends the request
// headers, or -1. Lines may end in CRLF or a bare LF.
func headEnd(b []byte) int {
	for i := 0; i < len(b); i++ {
		if b[i] != '\n' {
			continue
		}
		rest := b[i+1:]
		if len(rest) >= 1 && rest[0] == '\n' {
			return i + 2
		}
		if len(rest) >= 2 && rest[0] == '\r' && rest[1] == '\n' {
			return i + 3
		}
	}
	return -1
}

// fromBrowser reports whether a request's headers say a web page sent it.
// Browsers add Origin to every WebSocket handshake and every cross-site
// request that can change anything, and pages cannot remove it. Rex's own
// clients never send it.
func fromBrowser(head []byte) bool {
	lines := strings.Split(string(head[:headEnd(head)]), "\n")
	for _, line := range lines[1:] {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest":
			return true
		}
	}
	return false
}

var peerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// discover makes the peer sockets match the tailnet's current peers. An
// offline peer keeps its socket; a peer that left the tailnet loses it.
//
// It returns ErrStuck once the node has not answered for cfg.StuckAfter.
func (d *Daemon) discover(ctx context.Context) error {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	self, peers, err := d.network.Status(sctx)
	cancel()
	d.mu.Lock()
	defer d.mu.Unlock()
	if err != nil {
		if ctx.Err() != nil {
			return nil // shutting down
		}
		if d.failures++; d.failures == 1 {
			d.firstFailure = time.Now()
		}
		// One slow answer is not a stuck node. Two in a row is enough to
		// stop handing it new connections, which would only hang.
		d.unhealthy.Store(d.failures >= 2)
		d.log.Warn("peer lookup failed", "err", err, "failures", d.failures)
		if d.failures >= 4 && time.Since(d.firstFailure) >= d.cfg.StuckAfter {
			return ErrStuck
		}
		return nil
	}
	if d.failures > 0 {
		d.log.Info("peer lookup works again", "after_failures", d.failures)
	}
	d.failures = 0
	d.unhealthy.Store(false)
	d.setSelfLocked(self)

	seen := map[string]bool{}
	for _, p := range peers {
		name, ok := strings.CutSuffix(p.Name, d.cfg.Suffix)
		if !ok || !peerNameRE.MatchString(name) || p.Tagged || p.Shared {
			continue
		}
		// Only the owner's devices become peers, by the same rule as inbound.
		if d.admitLocked(Identity{UserID: p.UserID, Login: p.Login}) != nil {
			continue
		}
		seen[name] = true
		p := p
		if ps := d.peers[name]; ps != nil {
			ps.peer.Store(&p)
			continue
		}
		path := filepath.Join(d.peersDir(), name+".sock")
		ln, err := listenUnix(path)
		if err != nil {
			d.log.Error("can't create peer socket", "peer", name, "err", err)
			continue
		}
		ps := &peerSock{name: name, path: path, ln: ln}
		ps.peer.Store(&p)
		d.peers[name] = ps
		d.log.Info("peer found", "peer", name, "socket", path)
		go d.acceptOutbound(ctx, ps)
	}
	for name, ps := range d.peers {
		if !seen[name] {
			ps.ln.Close()
			os.Remove(ps.path)
			delete(d.peers, name)
			d.log.Info("peer left the tailnet", "peer", name)
		}
	}
	return nil
}

func (d *Daemon) acceptOutbound(ctx context.Context, ps *peerSock) {
	for {
		c, err := ps.ln.Accept()
		if err != nil {
			return
		}
		if d.unhealthy.Load() {
			// Fail at once so that Rex can report it and try again,
			// instead of waiting on a node that isn't answering.
			if ok, skipped := d.unhealthyLog.allow(10 * time.Second); ok {
				d.log.Warn("refusing local connections while the node isn't answering", "peer", ps.name, "not_logged", skipped)
			}
			c.Close()
			continue
		}
		go func() {
			remote, err := d.dial(ctx, ps.peer.Load().Addr)
			if err != nil {
				d.log.Warn("peer not reachable", "peer", ps.name, "err", err)
				c.Close()
				return
			}
			n := d.outbound.Add(1)
			start := time.Now()
			st := proxy(c, remote)
			d.log.Info("closed", "out", n, "peer", ps.name, "after", time.Since(start).Round(time.Millisecond),
				"ended_by", st.endedBy("local", "peer"), "bytes_out", st.aToB, "bytes_in", st.bToA, "err", st.errString())
		}()
	}
}

// dial connects to a peer's daemon, giving up after ten seconds even if the
// node ignores the deadline.
func (d *Daemon) dial(ctx context.Context, addr string) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	type result struct {
		c   net.Conn
		err error
	}
	ch := make(chan result, 1)
	go func() {
		c, err := d.network.Dial(dctx, addr, d.cfg.Port)
		ch <- result{c, err}
	}()
	select {
	case r := <-ch:
		return r.c, r.err
	case <-dctx.Done():
		go func() {
			if r := <-ch; r.c != nil {
				r.c.Close()
			}
		}()
		return nil, dctx.Err()
	}
}

func (d *Daemon) closePeers() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for name, ps := range d.peers {
		ps.ln.Close()
		os.Remove(ps.path)
		delete(d.peers, name)
	}
}

// Status is what "summon status" reports.
type Status struct {
	Version   string       `json:"version,omitempty"` // the running daemon's version
	Self      Self         `json:"self"`
	Allowed   string       `json:"allowed"`           // who may connect inbound
	Problem   string       `json:"problem,omitempty"` // why nobody may connect
	RexSocket string       `json:"rex_socket"`
	Port      int          `json:"port"`
	Peers     []PeerStatus `json:"peers"`
	Unhealthy bool         `json:"unhealthy,omitempty"` // the node isn't answering
	Accepted  int64        `json:"inbound_accepted"`
	Rejected  int64        `json:"inbound_rejected"`
	Outbound  int64        `json:"outbound_connections"`
}

// PeerStatus is one discovered peer and the local socket that reaches it.
type PeerStatus struct {
	Name    string `json:"name"`
	DNSName string `json:"dns_name"`
	Addr    string `json:"addr"`
	Online  bool   `json:"online"`
	Socket  string `json:"socket"`
}

// Status reports the daemon's current state.
func (d *Daemon) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := Status{
		Version:   d.cfg.Version,
		Self:      d.self,
		Allowed:   d.cfg.AllowLogin,
		RexSocket: d.cfg.RexSocket(),
		Port:      d.cfg.Port,
		Peers:     []PeerStatus{},
		Unhealthy: d.unhealthy.Load(),
		Accepted:  d.accepted.Load(),
		Rejected:  d.rejected.Load(),
		Outbound:  d.outbound.Load(),
	}
	if st.Allowed == "" && d.owner != nil {
		st.Allowed = d.owner.Login
	}
	if st.Allowed == "" {
		st.Allowed = d.self.Login
	}
	if d.ownerErr != nil && d.cfg.AllowLogin == "" {
		st.Allowed, st.Problem = "", d.ownerErr.Error()
	}
	for _, ps := range d.peers {
		p := ps.peer.Load()
		st.Peers = append(st.Peers, PeerStatus{ps.name, p.DNSName, p.Addr, p.Online, ps.path})
	}
	sort.Slice(st.Peers, func(i, j int) bool { return st.Peers[i].Name < st.Peers[j].Name })
	return st
}

func (d *Daemon) serveStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(d.Status())
}

// listenUnix creates an owner-only Unix socket.
func listenUnix(path string) (net.Listener, error) {
	// macOS caps socket paths at 104 bytes including the terminator.
	if len(path) > 103 {
		return nil, fmt.Errorf("socket path is too long (%d bytes, limit 103): %s", len(path), path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// lockDir makes sure only one daemon uses a state directory.
func lockDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("another summon is already using %s", dir)
	}
	return f, nil
}
