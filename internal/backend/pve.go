package backend

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/tomblancdev/videur/internal/config"
)

// PVE writes into a Proxmox cluster firewall ipset over one ssh identity
// restricted to a single forced command on each node.
//
// The point of the forced command, and the reason no API token is used
// instead: Proxmox has no permission that grants "this one ipset". The
// narrowest token that can edit a cluster firewall can edit ALL of it. The
// forced command inverts that — the node holds a table naming the sets it
// will touch, and this program can only ask for a set that is in it. A
// stolen key is worth exactly the sets the operator listed, on the nodes
// they listed, and nothing else.
//
// Unlike a router alias, a Proxmox ipset entry carries a comment. The lease's
// id and expiry are written there, so an operator's own timer on the node can
// purge what has run out with no credential at all and no help from this
// program — the backstop that survives the bouncer being dead.
type PVE struct {
	name    string
	user    string
	timeout time.Duration
	signer  ssh.Signer
	hosts   []config.NodeHost
	keys    map[string]ssh.PublicKey
}

// NewPVE loads the key and pins every declared host key.
func NewPVE(name string, c config.Backend) (*PVE, error) {
	if len(c.Hosts) == 0 {
		return nil, fmt.Errorf("backend %s: no hosts declared", name)
	}
	rawKey, err := os.ReadFile(c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("backend %s: key: %w", name, err)
	}
	signer, err := ssh.ParsePrivateKey(rawKey)
	if err != nil {
		return nil, fmt.Errorf("backend %s: key: %w", name, err)
	}
	p := &PVE{name: name, user: c.User, timeout: c.Timeout.D(), signer: signer, keys: map[string]ssh.PublicKey{}}
	if p.user == "" {
		p.user = "root"
	}
	if p.timeout == 0 {
		p.timeout = 30 * time.Second
	}
	for _, h := range c.Hosts {
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(h.HostKey))
		if err != nil {
			return nil, fmt.Errorf("backend %s: host %s: host key: %w", name, h.Node, err)
		}
		p.keys[h.Node] = pk
		p.hosts = append(p.hosts, h)
	}
	sort.Slice(p.hosts, func(i, j int) bool { return p.hosts[i].Node < p.hosts[j].Node })
	return p, nil
}

func (p *PVE) Name() string   { return p.name }
func (p *PVE) Driver() string { return "pve-ipset" }
func (p *PVE) Comments() bool { return true }

// run asks each declared node in turn. A cluster firewall is cluster-wide, so
// any node can carry the change; trying them in a stable order means a
// half-broken node costs one retry and never a flapping set.
func (p *PVE) run(ctx context.Context, args ...string) (string, error) {
	var last error
	for _, h := range p.hosts {
		out, err := p.runOn(ctx, h, args...)
		if err == nil {
			return out, nil
		}
		last = err
	}
	return "", fmt.Errorf("%s: no node answered: %w", p.name, last)
}

func (p *PVE) runOn(ctx context.Context, h config.NodeHost, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	dial := p.timeout / 4
	if dial < 5*time.Second {
		dial = 5 * time.Second
	}
	d := net.Dialer{Timeout: dial}
	conn, err := d.DialContext(ctx, "tcp", h.Addr)
	if err != nil {
		return "", fmt.Errorf("%s: %w", h.Node, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	key := p.keys[h.Node]
	cc, chans, reqs, err := ssh.NewClientConn(conn, h.Addr, &ssh.ClientConfig{
		User:              p.user,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(p.signer)},
		HostKeyCallback:   ssh.FixedHostKey(key),
		HostKeyAlgorithms: []string{key.Type()},
		Timeout:           p.timeout,
	})
	if err != nil {
		conn.Close()
		return "", fmt.Errorf("%s: %w", h.Node, err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", fmt.Errorf("%s: %w", h.Node, err)
	}
	defer sess.Close()

	var out, errb bytes.Buffer
	sess.Stdout, sess.Stderr = &out, &errb
	if err := sess.Run(strings.Join(args, " ")); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s: %s", h.Node, msg)
	}
	return out.String(), nil
}

// safe refuses anything that is not a plain set name. The node checks this
// too — the far side is the authority — but a program that would send shell
// syntax down a pipe has a bug worth failing on here.
func safeSet(s string) error {
	if s == "" {
		return fmt.Errorf("empty set name")
	}
	for _, r := range s {
		ok := r == '_' || r == '-' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if !ok {
			return fmt.Errorf("set %q contains %q", s, string(r))
		}
	}
	return nil
}

func safeAddr(s string) error {
	if _, err := parse(s); err != nil {
		return fmt.Errorf("address %q: %w", s, err)
	}
	return nil
}

// safeComment keeps a comment to one line of harmless characters: it crosses
// a shell on the far side, and the node's own validation should never be the
// only thing standing between a lease note and an argument list.
func safeComment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '=' || r == ':' || r == '-' || r == '+' || r == '.' || r == '_' || r == ' ':
			b.WriteRune(r)
		default:
			b.WriteRune('.')
		}
		if b.Len() > 160 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// List reads the ipset. Output is one entry per line: "<cidr>\t<comment>".
func (p *PVE) List(ctx context.Context, set string) ([]Entry, error) {
	if err := safeSet(set); err != nil {
		return nil, err
	}
	out, err := p.run(ctx, "list", set)
	if err != nil {
		return nil, fmt.Errorf("%s: list %s: %w", p.name, set, err)
	}
	var entries []Entry
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		addr, comment, _ := strings.Cut(line, "\t")
		entries = append(entries, Entry{Addr: strings.TrimSpace(addr), Comment: strings.TrimSpace(comment)})
	}
	return entries, nil
}

// Add writes one address, with the lease's identity and expiry beside it.
func (p *PVE) Add(ctx context.Context, set string, e Entry) error {
	if err := safeSet(set); err != nil {
		return err
	}
	if err := safeAddr(e.Addr); err != nil {
		return err
	}
	args := []string{"add", set, e.Addr}
	if c := safeComment(e.Comment); c != "" {
		args = append(args, c)
	}
	if _, err := p.run(ctx, args...); err != nil {
		return fmt.Errorf("%s: add %s to %s: %w", p.name, e.Addr, set, err)
	}
	return nil
}

// Del takes one address out.
func (p *PVE) Del(ctx context.Context, set, addr string) error {
	if err := safeSet(set); err != nil {
		return err
	}
	if err := safeAddr(addr); err != nil {
		return err
	}
	if _, err := p.run(ctx, "del", set, addr); err != nil {
		return fmt.Errorf("%s: del %s from %s: %w", p.name, addr, set, err)
	}
	return nil
}
