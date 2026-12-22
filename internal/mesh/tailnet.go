// Package mesh carries connections between local Unix sockets and other
// machines over an embedded Tailscale node.
package mesh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"

	"tailscale.com/client/local"
	"tailscale.com/envknob"
	"tailscale.com/tsnet"
	"tailscale.com/types/logger"
)

// Self describes this daemon's own node.
type Self struct {
	Name    string `json:"name"`     // first DNS label
	DNSName string `json:"dns_name"` // full MagicDNS name, no trailing dot
	Login   string `json:"login"`    // owner's login name; empty for a tagged node
	UserID  int64  `json:"user_id"`
	Tagged  bool   `json:"tagged"`
	State   string `json:"state"` // Tailscale backend state, such as Running or NeedsLogin
	AuthURL string `json:"auth_url,omitempty"`
}

// Peer is another node on the tailnet.
type Peer struct {
	Name    string // first DNS label
	DNSName string
	Addr    string // Tailscale IP
	Online  bool
	UserID  int64
	Login   string
	Tagged  bool
	Shared  bool // shared in from another tailnet
}

// Identity is who Tailscale says is on the other end of a connection.
type Identity struct {
	UserID int64
	Login  string
	Node   string
	Tagged bool
	Shared bool
}

// Network is the part of Tailscale the daemon uses. Tests replace it.
type Network interface {
	Listen(port int) (net.Listener, error)
	Dial(ctx context.Context, addr string, port int) (net.Conn, error)
	WhoIs(ctx context.Context, remoteAddr string) (Identity, error)
	Status(ctx context.Context) (Self, []Peer, error)
	Close() error
}

// Tailnet is a Network backed by an embedded Tailscale node.
type Tailnet struct {
	srv *tsnet.Server
	lc  *local.Client
}

// TailnetOptions configures the embedded node.
type TailnetOptions struct {
	Dir        string
	Hostname   string
	ControlURL string
	Ephemeral  bool
	SendLogs   bool        // upload Tailscale's diagnostic logs to Tailscale
	Verbose    bool        // pass every backend log line to Logf, not only the important ones
	Logf       logger.Logf // backend logs; nil discards
}

// NewTailnet starts the embedded node. The node may still need a sign-in;
// Status reports the link.
func NewTailnet(o TailnetOptions) (*Tailnet, error) {
	logf := logger.Discard
	if o.Logf != nil {
		logf = func(format string, args ...any) {
			if line := fmt.Sprintf(format, args...); o.Verbose || importantLine(line) {
				o.Logf("%s", redactLinks(line))
			}
		}
	}
	if !o.SendLogs {
		// The library uploads its logs, which name this device and its
		// peers, to log.tailscale.com unless told not to.
		envknob.SetNoLogsNoSupport()
	}
	srv := &tsnet.Server{
		Dir:        o.Dir,
		Hostname:   o.Hostname,
		ControlURL: o.ControlURL,
		Ephemeral:  o.Ephemeral,
		Logf:       logf,
		// The library reports the sign-in link here. Status carries it
		// instead, so that it never reaches a log file.
		UserLogf: logger.Discard,
	}
	if err := srv.Start(); err != nil {
		return nil, fmt.Errorf("start tailscale node: %w", err)
	}
	lc, err := srv.LocalClient()
	if err != nil {
		srv.Close()
		return nil, err
	}
	return &Tailnet{srv: srv, lc: lc}, nil
}

func (m *Tailnet) Listen(port int) (net.Listener, error) {
	return m.srv.Listen("tcp", fmt.Sprintf(":%d", port))
}

func (m *Tailnet) Dial(ctx context.Context, addr string, port int) (net.Conn, error) {
	return m.srv.Dial(ctx, "tcp", net.JoinHostPort(addr, fmt.Sprint(port)))
}

func (m *Tailnet) WhoIs(ctx context.Context, remoteAddr string) (Identity, error) {
	who, err := m.lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return Identity{}, err
	}
	if who == nil || who.Node == nil || who.UserProfile == nil {
		return Identity{}, errors.New("tailscale returned an incomplete identity")
	}
	return Identity{
		UserID: int64(who.UserProfile.ID),
		Login:  who.UserProfile.LoginName,
		Node:   firstLabel(who.Node.Name),
		Tagged: who.Node.IsTagged(),
		Shared: who.Node.Sharer != 0,
	}, nil
}

func (m *Tailnet) Status(ctx context.Context) (Self, []Peer, error) {
	st, err := m.lc.Status(ctx)
	if err != nil {
		return Self{}, nil, err
	}
	self := Self{State: st.BackendState, AuthURL: st.AuthURL}
	if st.Self != nil {
		self.DNSName = strings.TrimSuffix(st.Self.DNSName, ".")
		self.Name = firstLabel(st.Self.DNSName)
		self.UserID = int64(st.Self.UserID)
		self.Tagged = st.Self.Tags != nil && st.Self.Tags.Len() > 0
		if !self.Tagged {
			self.Login = st.User[st.Self.UserID].LoginName
		}
	}
	peers := make([]Peer, 0, len(st.Peer))
	for _, p := range st.Peer {
		if len(p.TailscaleIPs) == 0 {
			continue
		}
		peers = append(peers, Peer{
			Name:    firstLabel(p.DNSName),
			DNSName: strings.TrimSuffix(p.DNSName, "."),
			Addr:    p.TailscaleIPs[0].String(),
			Online:  p.Online,
			UserID:  int64(p.UserID),
			Login:   st.User[p.UserID].LoginName,
			Tagged:  p.Tags != nil && p.Tags.Len() > 0,
			Shared:  p.AltSharerUserID != 0 || p.ShareeNode,
		})
	}
	return self, peers, nil
}

func (m *Tailnet) Close() error { return m.srv.Close() }

// importantLine reports whether a backend log line must be kept even when the
// rest are dropped. The library's deadlock detector logs every goroutine's
// stack just before it stops the process, and that is the only record of what
// was stuck.
func importantLine(line string) bool {
	return strings.Contains(line, "watchdog goroutine stacks") || strings.Contains(line, "deadlock")
}

var linkRE = regexp.MustCompile(`https?://[^\s"'<>]+`)

// redactLinks removes URLs from a log line. A sign-in link lets whoever opens
// it choose the account that owns this node, so it must not be logged.
func redactLinks(line string) string {
	return linkRE.ReplaceAllString(line, "[link removed]")
}

func firstLabel(dns string) string {
	name, _, _ := strings.Cut(dns, ".")
	return name
}
