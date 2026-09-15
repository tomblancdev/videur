package engine

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tomblancdev/videur/internal/backend"
	"github.com/tomblancdev/videur/internal/binding"
	"github.com/tomblancdev/videur/internal/config"
	"github.com/tomblancdev/videur/internal/store"
)

// These are the drills the design is meant to survive, run against mock
// backends so that CI exercises every one of them with no router and no
// hypervisor anywhere near it.

const cfgYAML = `
reconcile_interval: 1s
backends:
  cluster: { driver: mock }
  router:  { driver: mock, comments: false }   # a router alias cannot keep an expiry
verifiers:
  arp: { driver: mock }
never:
  targets: [192.0.2.0/24]
  sources: [192.0.2.0/24]
  ports: ["8006"]
  wider_sources_than: /24
gates:
  play:
    label: Moonlight to the console
    target: 203.0.113.21/32
    ports: ["47984/tcp", "47998-48000/udp"]
    sources: [198.51.100.0/25, 198.51.100.128/25]
    max_duration: 4h
    max_extensions: 1
    require_binding: arp
    sets:
      - { backend: cluster, set: videur_play }
      - { backend: router,  set: play_active }
  street:
    label: a public gate - subjects from the internet, one address each
    target: 203.0.113.21/32
    ports: ["47984/tcp"]
    sources: [198.51.100.0/24, 203.0.113.0/24]
    public: true
    max_duration: 2h
    sets:
      - { backend: cluster, set: videur_street }
  plain:
    label: a gate with no binding
    target: 203.0.113.22/32
    ports: ["25565/tcp"]
    sources: [198.51.100.0/25]
    max_duration: 1h
    sets:
      - { backend: cluster, set: videur_plain }
policies:
  - groups: [admins]
    gates: [play, plain, street]
  - tokens: [panel]
    gates: [play]
    max_duration: 30m
`

type rig struct {
	e      *Engine
	st     *store.Store
	cfg    *config.Config
	now    time.Time
	arp    *binding.Mock
	clus   *backend.Mock
	router *backend.Mock
}

func (r *rig) advance(d time.Duration) { r.now = r.now.Add(d) }

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := New(cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{e: eng, st: st, cfg: cfg, now: time.Date(2026, 8, 26, 20, 0, 0, 0, time.UTC)}
	eng.WithClock(func() time.Time { return r.now })

	b, _ := eng.Backend("cluster")
	r.clus = b.(*backend.Mock)
	b, _ = eng.Backend("router")
	r.router = b.(*backend.Mock)
	v, _ := eng.Verifier("arp")
	r.arp = v.(*binding.Mock)
	r.arp.Set("198.51.100.50", "00:00:5E:00:53:AA")
	return r
}

func (r *rig) open(t *testing.T, req Request) (store.Lease, error) {
	t.Helper()
	if req.Gate == "" {
		req.Gate = "play"
	}
	if req.Source == "" {
		req.Source = "198.51.100.50"
	}
	if req.Groups == nil && req.Token == "" {
		req.Groups = []string{"admins"}
	}
	if req.OpenedBy == "" {
		req.OpenedBy = "tom"
	}
	if req.Subject == "" {
		req.Subject = req.OpenedBy
	}
	if req.MAC == "" && r.cfg.Gates[req.Gate].Binding != "" {
		req.MAC = "00:00:5E:00:53:AA"
	}
	return r.e.Open(context.Background(), req)
}

func addrs(entries []backend.Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Addr)
	}
	return out
}

func want(t *testing.T, got []string, expect ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(expect, ",") {
		t.Fatalf("set holds %v, want %v", got, expect)
	}
}

//  1. Open — a lease reaches EVERY set its gate names, immediately, without
//     waiting for a tick.
func TestOpenProjectsToEverySet(t *testing.T) {
	r := newRig(t)
	l, err := r.open(t, Request{Duration: time.Hour, Why: "a game"})
	if err != nil {
		t.Fatal(err)
	}
	want(t, addrs(r.clus.Contents("videur_play")), "198.51.100.50/32")
	want(t, addrs(r.router.Contents("play_active")), "198.51.100.50/32")
	// the backend that can carry one gets the expiry beside the address
	if c := r.clus.Contents("videur_play")[0].Comment; !strings.Contains(c, "expires=") || !strings.Contains(c, l.ID) {
		t.Fatalf("no expiry beside the address: %q", c)
	}
	// the one that cannot, does not pretend to
	if c := r.router.Contents("play_active")[0].Comment; c != "" {
		t.Fatalf("router kept a comment it cannot hold: %q", c)
	}
}

// 2. Expiry — on time, from every set, with no help from anyone.
func TestLeaseExpiresOnItsOwn(t *testing.T) {
	r := newRig(t)
	if _, err := r.open(t, Request{Duration: 30 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	r.advance(29 * time.Minute)
	r.e.Reconcile(context.Background())
	want(t, addrs(r.clus.Contents("videur_play")), "198.51.100.50/32")

	r.advance(2 * time.Minute)
	p := r.e.Reconcile(context.Background())
	if p.Expired != 1 {
		t.Fatalf("expired %d", p.Expired)
	}
	want(t, addrs(r.clus.Contents("videur_play")))
	want(t, addrs(r.router.Contents("play_active")))
}

// 3. The projection eats what nobody leased — the hand in the firewall GUI.
func TestProjectionRemovesAnUnleasedEntry(t *testing.T) {
	r := newRig(t)
	if _, err := r.open(t, Request{Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	r.clus.Plant("videur_play", backend.Entry{Addr: "198.51.100.99/32", Comment: "added by a person"})
	r.router.Plant("play_active", backend.Entry{Addr: "203.0.113.7"})

	r.e.Reconcile(context.Background())
	want(t, addrs(r.clus.Contents("videur_play")), "198.51.100.50/32")
	want(t, addrs(r.router.Contents("play_active")), "198.51.100.50/32")
	if n := r.e.Metrics().Unleased; n != 2 {
		t.Fatalf("unleased counted %d, want 2", n)
	}
}

// 4. A set belonging to a gate nobody is using is EMPTIED, not skipped.
func TestUnusedSetIsEmptied(t *testing.T) {
	r := newRig(t)
	r.clus.Plant("videur_plain", backend.Entry{Addr: "198.51.100.77/32"})
	r.e.Reconcile(context.Background())
	want(t, addrs(r.clus.Contents("videur_plain")))
}

// 5. The binding: a contradiction closes the door, absence does not.
func TestBindingContradictionRevokes(t *testing.T) {
	r := newRig(t)
	if _, err := r.open(t, Request{Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	// the device goes quiet — unknown, and unknown changes nothing
	r.arp.Forget("198.51.100.50")
	r.e.Reconcile(context.Background())
	want(t, addrs(r.clus.Contents("videur_play")), "198.51.100.50/32")

	// somebody else now answers for that address — that is a contradiction
	r.arp.Set("198.51.100.50", "00:00:5E:00:53:11")
	p := r.e.Reconcile(context.Background())
	if p.Revoked != 1 {
		t.Fatalf("revoked %d", p.Revoked)
	}
	want(t, addrs(r.clus.Contents("videur_play")))
}

// 6. A broken verifier must not close every door in the house.
func TestBrokenVerifierDoesNotRevoke(t *testing.T) {
	r := newRig(t)
	if _, err := r.open(t, Request{Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	r.arp.Err = errors.New("the router is down")
	p := r.e.Reconcile(context.Background())
	if p.Revoked != 0 {
		t.Fatalf("a failing verifier revoked %d leases", p.Revoked)
	}
	want(t, addrs(r.clus.Contents("videur_play")), "198.51.100.50/32")
}

// 7. Every refusal — and in every case, nothing reaches a firewall.
func TestRefusals(t *testing.T) {
	const goodMAC = "00:00:5E:00:53:AA"
	cases := []struct {
		name string
		req  Request
		want string
	}{
		{"a gate no policy grants", Request{Gate: "plain", Token: "panel", OpenedBy: "panel"}, "no policy grants"},
		{"a gate that does not exist", Request{Gate: "ghost", MAC: goodMAC}, "no policy grants"},
		{"a source outside the gate's sources", Request{Source: "203.0.113.99", MAC: goodMAC}, "outside the gate"},
		{"a source the deny list forbids", Request{Source: "192.0.2.11", MAC: goodMAC}, "never.sources"},
		{"a source broader than the width rule", Request{Source: "198.51.100.0/16", MAC: goodMAC}, "broader than"},
		{"longer than the ceiling", Request{Duration: 9 * time.Hour, MAC: goodMAC}, "exceeds the ceiling"},
		{"longer than the TOKEN's lower ceiling", Request{Token: "panel", OpenedBy: "panel", Duration: time.Hour, MAC: goodMAC}, "exceeds the ceiling"},
		{"no hardware address where the gate wants one", Request{}, "requires a hardware address"},
		{"a device that does not hold that address", Request{MAC: "00:00:5E:00:53:99"}, "does not hold"},
		{"not a hardware address at all", Request{MAC: "banana"}, "not a hardware address"},
		{"not an address at all", Request{Source: "console.example.com", MAC: goodMAC}, "not an address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			_, err := r.openRaw(tc.req)
			if err == nil {
				t.Fatal("the request was allowed")
			}
			var denied *ErrDenied
			if !errors.As(err, &denied) {
				t.Fatalf("not a denial: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wrong reason: %v", err)
			}
			want(t, addrs(r.clus.Contents("videur_play")))
			want(t, addrs(r.router.Contents("play_active")))
			if r.e.Metrics().Denied == 0 {
				t.Fatal("the refusal was not counted")
			}
		})
	}
}

// A public gate: one address from the internet opens; a range of the
// internet does not, even one narrower than the width rule; a private
// address is still outside its sources.
func TestPublicGateOpensOneAddress(t *testing.T) {
	r := newRig(t)
	if _, err := r.openRaw(Request{Gate: "street", Source: "127.0.0.9"}); err == nil ||
		!strings.Contains(err.Error(), "outside the gate") {
		t.Fatalf("an address outside the street's sources: %v", err)
	}
	if _, err := r.openRaw(Request{Gate: "street", Source: "198.51.100.128/26"}); err == nil ||
		!strings.Contains(err.Error(), "one address") {
		t.Fatalf("a range on a public gate: %v", err)
	}
	if _, err := r.openRaw(Request{Gate: "street", Source: "192.0.2.11"}); err == nil ||
		!strings.Contains(err.Error(), "never.sources") {
		t.Fatalf("the deny list on a public gate: %v", err)
	}
	if _, err := r.openRaw(Request{Gate: "street", Source: "198.51.100.9", Duration: time.Hour}); err != nil {
		t.Fatalf("one public address was refused: %v", err)
	}
	want(t, addrs(r.clus.Contents("videur_street")), "198.51.100.9/32")
}

// openRaw fills in everything EXCEPT the hardware address, so a test can
// leave it deliberately empty.
func (r *rig) openRaw(req Request) (store.Lease, error) {
	if req.Gate == "" {
		req.Gate = "play"
	}
	if req.Source == "" {
		req.Source = "198.51.100.50"
	}
	if req.Groups == nil && req.Token == "" {
		req.Groups = []string{"admins"}
	}
	if req.OpenedBy == "" {
		req.OpenedBy = "tom"
	}
	if req.Subject == "" {
		req.Subject = req.OpenedBy
	}
	return r.e.Open(context.Background(), req)
}

// 8. Extensions: counted, and measured from the START, so small steps cannot
// walk past a maximum duration.
func TestExtensionsCannotWalkPastTheCeiling(t *testing.T) {
	r := newRig(t)
	l, err := r.open(t, Request{Duration: 3 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	// 3h in, +1h = 4h total, exactly the ceiling: allowed
	r.advance(3 * time.Hour)
	if _, err := r.e.Extend(context.Background(), l.ID, time.Hour, "tom", []string{"admins"}, ""); err != nil {
		t.Fatalf("an extension inside the ceiling was refused: %v", err)
	}
	// a second one would exceed max_extensions AND the total; either refusal
	// is correct, but there must be one
	if _, err := r.e.Extend(context.Background(), l.ID, time.Hour, "tom", []string{"admins"}, ""); err == nil {
		t.Fatal("a second extension was allowed")
	}
}

func TestExtensionBeyondTotalIsRefused(t *testing.T) {
	r := newRig(t)
	l, err := r.open(t, Request{Gate: "plain", Duration: 50 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	r.advance(45 * time.Minute)
	if _, err := r.e.Extend(context.Background(), l.ID, time.Hour, "tom", []string{"admins"}, ""); err == nil {
		t.Fatal("an extension past the total ceiling was allowed")
	}
}

// 9. A restart re-applies what the store still believes in, and only that.
func TestRestartReappliesLiveLeases(t *testing.T) {
	r := newRig(t)
	if _, err := r.open(t, Request{Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	// the firewalls lose everything while the bouncer is down...
	for _, e := range r.clus.Contents("videur_play") {
		_ = r.clus.Del(context.Background(), "videur_play", e.Addr)
	}
	// ...and the first pass after start puts back exactly what is leased
	r.e.Reconcile(context.Background())
	want(t, addrs(r.clus.Contents("videur_play")), "198.51.100.50/32")
}

//  10. A backend that cannot be reached is a DEGRADED bouncer, said out loud —
//     not a green page with the sets quietly drifting.
func TestUnreachableBackendIsUnhealthy(t *testing.T) {
	r := newRig(t)
	if err := r.e.Healthy(); err == nil {
		t.Fatal("healthy before any pass ran")
	}
	r.e.Reconcile(context.Background())
	if err := r.e.Healthy(); err != nil {
		t.Fatalf("unhealthy after a clean pass: %v", err)
	}
	r.clus.FailNext["list"] = true
	r.e.Reconcile(context.Background())
	if err := r.e.Healthy(); err == nil {
		t.Fatal("a failed pass left the bouncer healthy")
	}
}

//  11. A gate withdrawn from the config takes its leases with it: the door it
//     named may no longer mean what it meant.
func TestWithdrawnGateRevokesItsLeases(t *testing.T) {
	r := newRig(t)
	if _, err := r.open(t, Request{Duration: time.Hour}); err != nil {
		t.Fatal(err)
	}
	delete(r.cfg.Gates, "play")
	p := r.e.Reconcile(context.Background())
	if p.Revoked != 1 {
		t.Fatalf("revoked %d", p.Revoked)
	}
}

// 12. Closing is immediate and idempotent.
func TestCloseIsImmediateAndIdempotent(t *testing.T) {
	r := newRig(t)
	l, err := r.open(t, Request{Duration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.e.Close(context.Background(), l.ID, "tom", "done"); err != nil {
		t.Fatal(err)
	}
	want(t, addrs(r.clus.Contents("videur_play")))
	if _, err := r.e.Close(context.Background(), l.ID, "tom", "again"); err != nil {
		t.Fatalf("closing twice failed: %v", err)
	}
}
