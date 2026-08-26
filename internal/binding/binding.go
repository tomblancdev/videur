// Package binding answers one question: does this hardware address really
// hold this IP address, right now?
//
// It exists because a firewall cannot answer it. Once a packet has been
// routed, the source MAC belongs to the last router that touched it — the
// client's is gone. Proxmox firewall rules have no MAC field at all, and a
// pf rule matches addresses, not hardware. So "open this only for that
// device" cannot be a rule; it has to be a continuously re-checked claim.
//
// The semantics matter, and they are deliberately asymmetric:
//
//	found, matching     -> verified
//	found, different    -> CONTRADICTED, and a contradiction closes the lease
//	not found           -> unknown, and unknown changes nothing
//
// Absence is not a violation. A neighbour table forgets a device that has
// been quiet for a few minutes, and a lease that closed itself every time
// its owner paused would be a worse failure than the one it guards against —
// the lease's own expiry is the floor underneath it either way. A device
// that is actually using the door it asked for is, by definition, talking.
package binding

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Result of a check.
type Result int

const (
	Unknown Result = iota
	Verified
	Contradicted
)

func (r Result) String() string {
	switch r {
	case Verified:
		return "verified"
	case Contradicted:
		return "contradicted"
	default:
		return "unknown"
	}
}

// Verifier reads a live address-to-hardware map.
type Verifier interface {
	Name() string
	Driver() string
	// Lookup returns the hardware address currently answering for addr, or
	// ErrNotFound if nothing is.
	Lookup(ctx context.Context, addr string) (mac string, iface string, err error)
}

// ErrNotFound means the address is not in the table — which is unknown, not
// a violation.
var ErrNotFound = errors.New("address not in the neighbour table")

// Check applies the asymmetry above. It normalises the address first: a
// caller may hold "192.0.2.5" or "192.0.2.5/32" for the same host, and a
// verifier must not be asked the same question two different ways.
func Check(ctx context.Context, v Verifier, addr, want string) (Result, string, error) {
	got, iface, err := v.Lookup(ctx, Host(addr))
	switch {
	case errors.Is(err, ErrNotFound):
		return Unknown, "", nil
	case err != nil:
		// The verifier itself is broken. That is unknown too: a router with
		// a failing API must not close every door in the house.
		return Unknown, "", err
	}
	if Normalise(got) == Normalise(want) {
		return Verified, iface, nil
	}
	return Contradicted, got, nil
}

// Host reduces a single-host prefix to a bare address and leaves anything
// else alone.
func Host(addr string) string {
	addr = strings.TrimSpace(addr)
	p, err := netip.ParsePrefix(addr)
	if err != nil {
		return addr
	}
	if p.Bits() == p.Addr().BitLen() {
		return p.Addr().String()
	}
	return addr
}

// Normalise makes 00:00:5E:00:53:16, 00-00-5e-00-53-16 and 0000.5e00.5316
// the same string, because three vendors write the same address three ways.
func Normalise(mac string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(mac) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Valid reports whether a string is a hardware address at all.
func Valid(mac string) error {
	if n := len(Normalise(mac)); n != 12 && n != 16 {
		return fmt.Errorf("%q is not a hardware address", mac)
	}
	return nil
}
