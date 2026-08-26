// Package backend is where an address actually lands: an alias on a router,
// an ipset on a hypervisor cluster, a set in a kernel firewall.
//
// Two rules hold for every driver.
//
// **The set is a projection, never an accumulation.** Project() computes what
// should be in a set from the live leases and makes the set match — which
// means it REMOVES anything it did not put there. There is no additive path,
// so an entry cannot accumulate, be forgotten, or outlive the lease behind
// it; and an address added by a hand in a web GUI is gone at the next pass.
//
// **A driver owns contents, never existence.** Creating the alias or the
// ipset is the operator's converge; a driver that cannot find its set fails
// loudly rather than creating one, because a set the operator did not
// declare is referenced by no rule and would open nothing while looking like
// it had worked.
package backend

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Entry is one address in a set, with whatever metadata the backend can
// carry alongside it (some can carry none).
type Entry struct {
	Addr    string
	Comment string
}

// Backend is one place addresses are written.
type Backend interface {
	Name() string
	Driver() string
	// List reads a set's current contents. A missing set is an error.
	List(ctx context.Context, set string) ([]Entry, error)
	Add(ctx context.Context, set string, e Entry) error
	Del(ctx context.Context, set, addr string) error
	// Comments reports whether a comment written by Add survives a round
	// trip. Where it does, the entry itself carries its expiry and an
	// operator's own timer can purge it with no credential and no help
	// from this program. Where it does not, the projection is the only
	// thing keeping the set honest.
	Comments() bool
}

// Result is what one pass over one set did.
type Result struct {
	Backend string
	Set     string
	Added   []string
	Removed []string
}

// Changed reports whether the pass moved anything.
func (r Result) Changed() bool { return len(r.Added) > 0 || len(r.Removed) > 0 }

func (r Result) String() string {
	switch {
	case !r.Changed():
		return fmt.Sprintf("%s/%s unchanged", r.Backend, r.Set)
	default:
		return fmt.Sprintf("%s/%s +%v -%v", r.Backend, r.Set, r.Added, r.Removed)
	}
}

// Project makes a set match `desired` exactly. Removals happen first: if a
// pass is going to fail half way, it must fail with too little open rather
// than too much.
func Project(ctx context.Context, b Backend, set string, desired []Entry) (Result, error) {
	res := Result{Backend: b.Name(), Set: set}

	live, err := b.List(ctx, set)
	if err != nil {
		return res, err
	}

	want := map[netip.Prefix]Entry{}
	for _, e := range desired {
		p, err := parse(e.Addr)
		if err != nil {
			return res, fmt.Errorf("%s/%s: desired %q: %w", b.Name(), set, e.Addr, err)
		}
		want[p] = e
	}
	have := map[netip.Prefix]Entry{}
	for _, e := range live {
		p, err := parse(e.Addr)
		if err != nil {
			// An unparseable entry is not ours and cannot be matched to a
			// lease: it goes, like anything else the store does not know.
			if err := b.Del(ctx, set, e.Addr); err != nil {
				return res, fmt.Errorf("%s/%s: removing unreadable entry %q: %w", b.Name(), set, e.Addr, err)
			}
			res.Removed = append(res.Removed, e.Addr)
			continue
		}
		have[p] = e
	}

	for p, e := range have {
		if _, ok := want[p]; ok {
			continue
		}
		if err := b.Del(ctx, set, e.Addr); err != nil {
			return res, fmt.Errorf("%s/%s: removing %s: %w", b.Name(), set, e.Addr, err)
		}
		res.Removed = append(res.Removed, e.Addr)
	}
	for p, e := range want {
		if _, ok := have[p]; ok {
			continue
		}
		if err := b.Add(ctx, set, e); err != nil {
			return res, fmt.Errorf("%s/%s: adding %s: %w", b.Name(), set, e.Addr, err)
		}
		res.Added = append(res.Added, e.Addr)
	}
	sort.Strings(res.Added)
	sort.Strings(res.Removed)
	return res, nil
}

// Flush empties a set. It is what an operator's dead-man reaches for when
// this program can no longer be asked anything.
func Flush(ctx context.Context, b Backend, set string) (Result, error) {
	return Project(ctx, b, set, nil)
}

// parse normalises what different firewalls hand back: some return a bare
// address where they were given a /32, some return the prefix as written.
func parse(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, fmt.Errorf("empty address")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
