// Package engine is the bouncer's one loop, and every guarantee the product
// makes lives in it.
//
// Each pass, in this order:
//
//  1. expire  — active leases whose time has run out end, before anything
//     else looks at the store;
//  2. verify  — a lease that required a hardware binding is re-checked, and
//     a CONTRADICTION revokes it (absence does not; see package binding);
//  3. project — every (backend, set) a gate names is made to match the live
//     leases exactly. This is the step that removes what nobody leased.
//
// Ordering is not incidental. Expiry and revocation run first so that the
// projection is computed from a store that is already correct; a pass that
// projected first would carry a dead lease onto a firewall and take it off
// again one interval later.
//
// The projection is also why an entry cannot leak. There is no code path
// that adds an address to a firewall other than "a live lease implies it",
// so an entry with no lease behind it — a hand in a web GUI, a leftover from
// a crash, a half-finished pass — is removed the next time the loop runs,
// and said so out loud.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tomblancdev/videur/internal/backend"
	"github.com/tomblancdev/videur/internal/binding"
	"github.com/tomblancdev/videur/internal/config"
	"github.com/tomblancdev/videur/internal/store"
)

// Engine holds the wiring. It is safe for concurrent use.
type Engine struct {
	cfg       *config.Config
	st        *store.Store
	log       *slog.Logger
	backends  map[string]backend.Backend
	verifiers map[string]binding.Verifier
	now       func() time.Time

	mu      sync.RWMutex
	last    Pass
	metrics Metrics
}

// Pass is what one reconcile did — the board's "as of".
type Pass struct {
	At      time.Time
	Took    time.Duration
	Live    int
	Expired int
	Revoked int
	Results []backend.Result
	Errs    []string
}

// OK reports a pass that touched every backend without error.
func (p Pass) OK() bool { return len(p.Errs) == 0 }

// Metrics are the counters an operator graphs.
type Metrics struct {
	Opened      int
	Extended    int
	Closed      int
	Expired     int
	Revoked     int
	Denied      int
	Projected   int // entries added or removed by a projection
	Unleased    int // entries removed that no lease explained
	PassErrors  int
	LastSuccess time.Time
}

// New wires an engine from a validated config.
func New(cfg *config.Config, st *store.Store, log *slog.Logger) (*Engine, error) {
	e := &Engine{
		cfg: cfg, st: st, log: log,
		backends:  map[string]backend.Backend{},
		verifiers: map[string]binding.Verifier{},
		now:       time.Now,
	}
	for name, b := range cfg.Backends {
		var (
			drv backend.Backend
			err error
		)
		switch b.Driver {
		case "opnsense-alias":
			drv, err = backend.NewOPNsense(name, b)
		case "pve-ipset":
			drv, err = backend.NewPVE(name, b)
		case "mock":
			drv = backend.NewMock(name, b.CarriesExpiry(), setsOf(cfg, name)...)
		default:
			err = fmt.Errorf("unknown driver %q", b.Driver)
		}
		if err != nil {
			return nil, fmt.Errorf("backend %s: %w", name, err)
		}
		e.backends[name] = drv
	}
	for name, v := range cfg.Verifiers {
		var (
			drv binding.Verifier
			err error
		)
		switch v.Driver {
		case "opnsense-arp":
			drv, err = binding.NewOPNsenseARP(name, v)
		case "mock":
			drv = binding.NewMock(name)
		default:
			err = fmt.Errorf("unknown driver %q", v.Driver)
		}
		if err != nil {
			return nil, fmt.Errorf("verifier %s: %w", name, err)
		}
		e.verifiers[name] = drv
	}
	return e, nil
}

// WithClock replaces the clock. Tests need to watch an hour pass without
// waiting an hour.
func (e *Engine) WithClock(f func() time.Time) *Engine { e.now = f; return e }

// Backend exposes a driver by name (tests, and the admin console's "what is
// actually in the set" view).
func (e *Engine) Backend(name string) (backend.Backend, bool) {
	b, ok := e.backends[name]
	return b, ok
}

// Verifier exposes a verifier by name.
func (e *Engine) Verifier(name string) (binding.Verifier, bool) {
	v, ok := e.verifiers[name]
	return v, ok
}

// Now is the engine's clock.
func (e *Engine) Now() time.Time { return e.now() }

// Last is the most recent pass.
func (e *Engine) Last() Pass {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.last
}

// Metrics is a copy of the counters.
func (e *Engine) Metrics() Metrics {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.metrics
}

func (e *Engine) count(f func(*Metrics)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f(&e.metrics)
}

// Denied records a refusal, so a graph shows what is being turned away.
func (e *Engine) Denied() { e.count(func(m *Metrics) { m.Denied++ }) }

// Opened records an accepted lease.
func (e *Engine) Opened() { e.count(func(m *Metrics) { m.Opened++ }) }

// ExtendedOne records an extension.
func (e *Engine) ExtendedOne() { e.count(func(m *Metrics) { m.Extended++ }) }

// ClosedOne records a deliberate close.
func (e *Engine) ClosedOne() { e.count(func(m *Metrics) { m.Closed++ }) }

// Run reconciles until the context is cancelled. The first pass happens
// immediately: live leases are re-applied at start, so a restart does not
// leave a door the store still believes in shut, nor one it has forgotten
// open.
func (e *Engine) Run(ctx context.Context) {
	interval := e.cfg.Interval.D()
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	e.Reconcile(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.Reconcile(ctx)
		}
	}
}

// Reconcile runs one pass.
func (e *Engine) Reconcile(ctx context.Context) Pass {
	start := e.now()
	p := Pass{At: start}

	// 1. expiry, before anything reads the store
	for _, l := range e.st.Due(start) {
		if _, err := e.st.End(l.ID, store.Expired, "videur", "expired"); err != nil {
			p.Errs = append(p.Errs, fmt.Sprintf("expire %s: %v", l.ID, err))
			continue
		}
		p.Expired++
		e.count(func(m *Metrics) { m.Expired++ })
		e.log.Info("lease expired", "lease", l.ID, "gate", l.Gate, "subject", l.Subject,
			"source", l.Source, "open_for", start.Sub(l.Opened).Truncate(time.Second).String())
	}

	// 2. the hardware binding, re-checked
	for _, l := range e.st.Live(start) {
		g, ok := e.cfg.Gates[l.Gate]
		if !ok {
			// The gate was withdrawn from the config while the lease ran.
			// The door it names may no longer mean what it meant; the lease
			// goes, loudly.
			e.revoke(l, "gate no longer declared", &p)
			continue
		}
		if g.Binding == "" || l.MAC == "" {
			continue
		}
		v, ok := e.verifiers[g.Binding]
		if !ok {
			e.revoke(l, "verifier "+g.Binding+" no longer declared", &p)
			continue
		}
		res, got, err := binding.Check(ctx, v, l.Source, l.MAC)
		if err != nil {
			e.log.Warn("binding unreadable", "lease", l.ID, "source", l.Source, "err", err)
		}
		if res == binding.Contradicted {
			e.revoke(l, fmt.Sprintf("binding contradicted: %s is now %s, not %s", l.Source, got, l.MAC), &p)
		}
	}

	// 3. the projection
	live := e.st.Live(start)
	p.Live = len(live)
	desired := e.desired(live)
	for _, key := range sortedKeys(desired) {
		b, ok := e.backends[key.backend]
		if !ok {
			p.Errs = append(p.Errs, fmt.Sprintf("no backend %q", key.backend))
			continue
		}
		res, err := backend.Project(ctx, b, key.set, desired[key])
		if err != nil {
			p.Errs = append(p.Errs, err.Error())
			e.log.Error("projection", "backend", key.backend, "set", key.set, "err", err)
		}
		if res.Changed() {
			e.log.Info("set reconciled", "backend", res.Backend, "set", res.Set,
				"added", res.Added, "removed", res.Removed)
			e.count(func(m *Metrics) { m.Projected += len(res.Added) + len(res.Removed) })
			// Anything removed while its lease is still live never existed
			// in the store: it is what someone else put there.
			if n := e.unleased(res.Removed, desired[key]); n > 0 {
				e.count(func(m *Metrics) { m.Unleased += n })
				e.log.Warn("entries removed that no lease explains",
					"backend", res.Backend, "set", res.Set, "count", n, "entries", res.Removed)
			}
		}
		p.Results = append(p.Results, res)
	}

	p.Took = e.now().Sub(start)
	e.mu.Lock()
	e.last = p
	if len(p.Errs) > 0 {
		e.metrics.PassErrors++
	} else {
		e.metrics.LastSuccess = start
	}
	e.mu.Unlock()
	return p
}

func (e *Engine) revoke(l store.Lease, why string, p *Pass) {
	if _, err := e.st.End(l.ID, store.Revoked, "videur", why); err != nil {
		p.Errs = append(p.Errs, fmt.Sprintf("revoke %s: %v", l.ID, err))
		return
	}
	p.Revoked++
	e.count(func(m *Metrics) { m.Revoked++ })
	e.log.Warn("lease revoked", "lease", l.ID, "gate", l.Gate, "subject", l.Subject,
		"source", l.Source, "why", why)
}

// unleased counts removals that correspond to no desired entry — i.e. that
// the store never asked for.
func (e *Engine) unleased(removed []string, want []backend.Entry) int {
	has := map[string]bool{}
	for _, w := range want {
		has[w.Addr] = true
	}
	n := 0
	for _, r := range removed {
		if !has[r] {
			n++
		}
	}
	return n
}

type setKey struct{ backend, set string }

// desired computes what every set a gate names must contain. A set named by
// more than one gate carries the union — and is listed even when empty, so
// that an emptied gate actually empties its set instead of being skipped.
func (e *Engine) desired(live []store.Lease) map[setKey][]backend.Entry {
	out := map[setKey][]backend.Entry{}
	for _, g := range e.cfg.Gates {
		for _, s := range g.Sets {
			k := setKey{s.Backend, s.Set}
			if _, ok := out[k]; !ok {
				out[k] = nil
			}
		}
	}
	for _, l := range live {
		g, ok := e.cfg.Gates[l.Gate]
		if !ok {
			continue
		}
		for _, s := range g.Sets {
			k := setKey{s.Backend, s.Set}
			out[k] = append(out[k], backend.Entry{Addr: l.Source, Comment: comment(l)})
		}
	}
	return out
}

// comment is what a backend that can carry metadata gets written beside the
// address: enough for an operator's own timer to purge an expired entry
// without asking this program anything.
func comment(l store.Lease) string {
	return fmt.Sprintf("videur id=%s gate=%s subject=%s expires=%s",
		l.ID, l.Gate, l.Subject, l.Expires.UTC().Format(time.RFC3339))
}

func sortedKeys(m map[setKey][]backend.Entry) []setKey {
	out := make([]setKey, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].backend != out[j].backend {
			return out[i].backend < out[j].backend
		}
		return out[i].set < out[j].set
	})
	return out
}

func setsOf(cfg *config.Config, backendName string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range cfg.Gates {
		for _, s := range g.Sets {
			if s.Backend == backendName && !seen[s.Set] {
				seen[s.Set] = true
				out = append(out, s.Set)
			}
		}
	}
	sort.Strings(out)
	return out
}

// --- opening a lease -------------------------------------------------------

// Request is what a client asks for. It names a gate, never a port or a host.
type Request struct {
	Gate     string
	Subject  string
	Source   string
	MAC      string
	Duration time.Duration
	Why      string
	OpenedBy string
	Via      string
	Groups   []string
	Token    string
}

// ErrDenied is every refusal. The reason is for the audit and for the person
// reading it; it never hints at what would have been allowed instead.
type ErrDenied struct{ Reason string }

func (e *ErrDenied) Error() string { return "denied: " + e.Reason }

// Open checks a request against every ceiling and, if it survives all of
// them, records the lease and projects it immediately — a client that gets
// 201 can use the door, rather than waiting for the next tick.
func (e *Engine) Open(ctx context.Context, r Request) (store.Lease, error) {
	now := e.now()

	allowed := e.cfg.GatesFor(r.Groups, r.Token)
	max, ok := allowed[r.Gate]
	if !ok {
		e.Denied()
		e.audit(r, "no policy grants this gate")
		return store.Lease{}, &ErrDenied{Reason: "no policy grants this gate"}
	}
	g := e.cfg.Gates[r.Gate]

	src, err := config.ParsePrefix(r.Source)
	if err != nil {
		e.Denied()
		return store.Lease{}, &ErrDenied{Reason: "source is not an address"}
	}
	// The deny list, evaluated a second time — the first was at load, on the
	// gate; this one is on the concrete address in front of us.
	if err := e.cfg.CheckSubject(src); err != nil {
		e.Denied()
		e.audit(r, err.Error())
		return store.Lease{}, &ErrDenied{Reason: err.Error()}
	}
	// A public gate opens exactly one address. Its sources are the width of
	// the internet, so a request for a range would be a range of strangers.
	if g.Public && src.Bits() != src.Addr().BitLen() {
		e.Denied()
		e.audit(r, "a public gate opens one address, not a range")
		return store.Lease{}, &ErrDenied{Reason: "a public gate opens one address, not a range"}
	}
	if !withinAny(src, g.Sources) {
		e.Denied()
		e.audit(r, "source outside the gate's allowed sources")
		return store.Lease{}, &ErrDenied{Reason: "source outside the gate's allowed sources"}
	}

	d := r.Duration
	if d <= 0 {
		d = max
	}
	if d > max {
		e.Denied()
		e.audit(r, fmt.Sprintf("duration %s exceeds the ceiling %s", d, max))
		return store.Lease{}, &ErrDenied{Reason: "duration exceeds the ceiling for this gate"}
	}

	// The hardware binding, checked before the door opens. Here — unlike the
	// re-check — absence IS a refusal: a device that cannot be seen holding
	// the address it claims has not proved anything yet.
	if g.Binding != "" {
		if r.MAC == "" {
			e.Denied()
			e.audit(r, "this gate requires a hardware address")
			return store.Lease{}, &ErrDenied{Reason: "this gate requires a hardware address"}
		}
		if err := binding.Valid(r.MAC); err != nil {
			e.Denied()
			return store.Lease{}, &ErrDenied{Reason: "mac is not a hardware address"}
		}
		v, ok := e.verifiers[g.Binding]
		if !ok {
			return store.Lease{}, fmt.Errorf("gate %s: verifier %s missing", r.Gate, g.Binding)
		}
		res, got, err := binding.Check(ctx, v, r.Source, r.MAC)
		if err != nil {
			e.Denied()
			e.audit(r, "the binding could not be checked")
			return store.Lease{}, &ErrDenied{Reason: "the binding could not be checked"}
		}
		if res != binding.Verified {
			e.Denied()
			detail := "not seen holding that address"
			if res == binding.Contradicted {
				detail = "that address is held by " + got
			}
			e.audit(r, "binding refused: "+detail)
			return store.Lease{}, &ErrDenied{Reason: "the device does not hold that address"}
		}
	}

	l, err := e.st.Add(store.Lease{
		Gate: r.Gate, Subject: r.Subject, OpenedBy: r.OpenedBy, Via: r.Via,
		Source: src.String(), MAC: r.MAC, Why: r.Why,
		Opened: now, Expires: now.Add(d),
	})
	if err != nil {
		return store.Lease{}, err
	}
	e.Opened()
	e.log.Info("lease opened", "lease", l.ID, "gate", l.Gate, "subject", l.Subject,
		"source", l.Source, "mac", l.MAC, "by", l.OpenedBy, "via", l.Via,
		"until", l.Expires.Format(time.RFC3339), "why", l.Why)
	e.Reconcile(ctx)
	return l, nil
}

// Extend pushes a lease out, within the same ceilings.
func (e *Engine) Extend(ctx context.Context, id string, d time.Duration, by string, groups []string, token string) (store.Lease, error) {
	l, err := e.st.Get(id)
	if err != nil {
		return store.Lease{}, err
	}
	if l.State != store.Active {
		return store.Lease{}, &ErrDenied{Reason: "the lease is " + l.State}
	}
	allowed := e.cfg.GatesFor(groups, token)
	max, ok := allowed[l.Gate]
	if !ok {
		e.Denied()
		return store.Lease{}, &ErrDenied{Reason: "no policy grants this gate"}
	}
	g := e.cfg.Gates[l.Gate]
	if g.MaxExtends > 0 && l.Extensions >= g.MaxExtends {
		e.Denied()
		return store.Lease{}, &ErrDenied{Reason: "no extensions left on this gate"}
	}
	if d <= 0 {
		d = max
	}
	now := e.now()
	until := now.Add(d)
	// The ceiling is measured from the lease's start, not from now: extending
	// forever in small steps is the obvious way around a maximum duration.
	if until.Sub(l.Opened) > max {
		e.Denied()
		return store.Lease{}, &ErrDenied{Reason: "that would take the lease past its total ceiling"}
	}
	out, err := e.st.Extend(id, until, by)
	if err != nil {
		return store.Lease{}, err
	}
	e.ExtendedOne()
	e.log.Info("lease extended", "lease", out.ID, "gate", out.Gate, "by", by,
		"until", out.Expires.Format(time.RFC3339), "extensions", out.Extensions)
	e.Reconcile(ctx)
	return out, nil
}

// Close ends a lease now.
func (e *Engine) Close(ctx context.Context, id, by, reason string) (store.Lease, error) {
	l, err := e.st.End(id, store.Closed, by, reason)
	if err != nil {
		return store.Lease{}, err
	}
	e.ClosedOne()
	e.log.Info("lease closed", "lease", l.ID, "gate", l.Gate, "by", by, "reason", reason)
	e.Reconcile(ctx)
	return l, nil
}

// Refuse records a refusal decided OUTSIDE the engine — the HTTP layer turning
// something away before a Request is ever built. Without it such a refusal is
// invisible: not in videur_leases_denied_total, not in the audit trail, and so
// a client probing at what it may not do leaves no trace at all. Found by
// drilling the refusals against the live bouncer (7 counted out of 8).
func (e *Engine) Refuse(gate, subject, source, by, via, reason string) {
	e.Denied()
	e.audit(Request{Gate: gate, Subject: subject, Source: source, OpenedBy: by, Via: via}, reason)
}

// audit writes a refusal to the durable log as well as the structured one:
// what was turned away is as much a part of the trail as what was let in.
func (e *Engine) audit(r Request, reason string) {
	e.st.Log(store.Event{Type: "lease.denied", Actor: r.OpenedBy, Gate: r.Gate,
		Subject: r.Subject, Source: r.Source, Detail: reason})
	e.log.Warn("lease denied", "gate", r.Gate, "subject", r.Subject, "source", r.Source,
		"by", r.OpenedBy, "via", r.Via, "reason", reason)
}

func withinAny(p netip.Prefix, cidrs []string) bool {
	for _, c := range cidrs {
		q, err := config.ParsePrefix(c)
		if err != nil {
			continue
		}
		// Containment, not overlap: a subject must sit INSIDE a declared
		// source, or a /24 request would pass on a /32's authority.
		if q.Overlaps(p) && q.Bits() <= p.Bits() {
			return true
		}
	}
	return false
}

// Healthy reports whether the bouncer can currently do its job: a pass that
// could not reach a backend means the doors on it are not being kept honest,
// and an operator should hear about it rather than read a green page.
func (e *Engine) Healthy() error {
	p := e.Last()
	if p.At.IsZero() {
		return errors.New("no reconcile has completed yet")
	}
	if !p.OK() {
		return fmt.Errorf("last pass had errors: %s", strings.Join(p.Errs, "; "))
	}
	return nil
}
