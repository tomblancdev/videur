package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// write puts a config on disk and loads it.
func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

const base = `
backends:
  cluster: { driver: mock }
  router:  { driver: mock }
verifiers:
  arp: { driver: mock }
gates:
  play:
    label: a door
    target: 203.0.113.21/32
    ports: ["47984/tcp", "47998-48000/udp"]
    sources: [198.51.100.0/25]
    max_duration: 8h
    max_extensions: 2
    sets:
      - { backend: cluster, set: videur_play }
policies:
  - groups: [admins]
    gates: [play]
`

func TestLoadsAGoodConfig(t *testing.T) {
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Gates) != 1 || c.Gates["play"].Name() != "play" {
		t.Fatalf("gates: %+v", c.Gates)
	}
	if got := c.GatesFor([]string{"admins"}, ""); got["play"] != 8*time.Hour {
		t.Fatalf("ceiling: %v", got)
	}
	if got := c.GatesFor([]string{"nobody"}, ""); len(got) != 0 {
		t.Fatalf("a group with no policy sees gates: %v", got)
	}
}

// The deny list is the guardrail on the whitelist itself: these are the
// mistakes an operator makes in their OWN data, not attacks.
func TestNeverRefusesAMisdeclaredGate(t *testing.T) {
	cases := []struct{ name, extra, want string }{
		{"target in a forbidden range",
			"never:\n  targets: [192.0.2.0/24]\n" + strings.Replace(base, "203.0.113.21/32", "192.0.2.11/32", 1),
			"never.targets"},
		{"a forbidden port",
			"never:\n  ports: [\"47984\"]\n" + base,
			"never.ports"},
		{"a forbidden source",
			"never:\n  sources: [198.51.100.0/25]\n" + base,
			"never.sources"},
		{"a forbidden port inside a range the gate opens",
			"never:\n  ports: [\"47999/udp\"]\n" + base,
			"never.ports"},
		{"a source range broader than the width rule",
			"never:\n  wider_sources_than: /26\n" + base,
			"wider_sources_than"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.extra)
			if err == nil {
				t.Fatal("a gate touching the deny list loaded")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wrong refusal: %v", err)
			}
		})
	}
}

// A public gate is exempt from the width rule on its sources, and from
// nothing else: the range rules, the ports and the target still hold, and a
// hardware binding is refused because a MAC means nothing across the internet.
func TestPublicGateLiftsTheWidthRuleAndNothingElse(t *testing.T) {
	street := strings.Replace(base, "sources: [198.51.100.0/25]", "sources: [198.51.100.0/24]\n    public: true", 1)
	withWidth := "never:\n  wider_sources_than: /25\n  sources: [192.0.2.0/24]\n" + street
	if _, err := load(t, withWidth); err != nil {
		t.Fatalf("a public gate was refused by the width rule: %v", err)
	}
	// the same sources without `public` are refused, as ever
	private := strings.Replace(withWidth, "\n    public: true", "", 1)
	if _, err := load(t, private); err == nil || !strings.Contains(err.Error(), "wider_sources_than") {
		t.Fatalf("the width rule no longer holds for a gate that is not public: %v", err)
	}
	for _, tc := range []struct{ name, cfg, want string }{
		{"a public source overlapping never.sources",
			"never:\n  sources: [198.51.100.128/25]\n" + street, "never.sources"},
		{"a public gate aimed at a forbidden target",
			"never:\n  targets: [203.0.113.0/24]\n" + street, "never.targets"},
		{"a public gate opening a forbidden port",
			"never:\n  ports: [\"47984\"]\n" + street, "never.ports"},
		{"a public gate that wants a hardware binding",
			strings.Replace(street, "max_extensions: 2", "max_extensions: 2\n    require_binding: arp", 1), "hardware binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// A gate whose every backend forgets an expiry has no backstop: nothing would
// close it if the bouncer died. That has to be a decision, not an oversight.
func TestGateWithoutADeadmanIsRefused(t *testing.T) {
	cfg := strings.Replace(base, "cluster: { driver: mock }", "cluster: { driver: opnsense-alias, url: https://x }", 1)
	_, err := load(t, cfg)
	if err == nil || !strings.Contains(err.Error(), "deadman") {
		t.Fatalf("want a deadman refusal, got %v", err)
	}
	// ...unless the operator says so on purpose.
	ok := strings.Replace(cfg, "max_extensions: 2", "max_extensions: 2\n    deadman: none", 1)
	if _, err := load(t, ok); err != nil {
		t.Fatalf("deadman: none was still refused: %v", err)
	}
}

func TestRefusesNonsense(t *testing.T) {
	for _, tc := range []struct{ name, cfg, want string }{
		{"no gates at all", "backends:\n  a: { driver: mock }\n", "no gates"},
		{"a gate with no sets", strings.Replace(base, "    sets:\n      - { backend: cluster, set: videur_play }", "    sets: []", 1), "no sets"},
		{"a gate with no sources", strings.Replace(base, "    sources: [198.51.100.0/25]\n", "", 1), "no sources"},
		{"a gate with no ceiling", strings.Replace(base, "    max_duration: 8h\n", "", 1), "max_duration"},
		{"a set on an unknown backend", strings.Replace(base, "backend: cluster", "backend: nowhere", 1), "no backend named"},
		{"a verifier that does not exist", strings.Replace(base, "    max_extensions: 2", "    require_binding: ghost", 1), "no verifier named"},
		{"a policy naming an unknown gate", strings.Replace(base, "gates: [play]\n", "gates: [ghost]\n", 1), "no gate named"},
		{"a typo'd key", base + "\nnonsense: true\n", "field nonsense not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// A policy may lower a gate's ceiling; it must never raise it.
func TestPolicyCannotRaiseACeiling(t *testing.T) {
	cfg := base + `
  - groups: [operators]
    gates: [play]
    max_duration: 30m
  - groups: [greedy]
    gates: [play]
    max_duration: 99h
`
	c, err := load(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.GatesFor([]string{"operators"}, "")["play"]; got != 30*time.Minute {
		t.Fatalf("a policy could not lower the ceiling: %v", got)
	}
	if got := c.GatesFor([]string{"greedy"}, "")["play"]; got != 8*time.Hour {
		t.Fatalf("a policy raised the ceiling to %v", got)
	}
}

func TestParsePrefixTakesABareAddress(t *testing.T) {
	p, err := ParsePrefix("192.0.2.5")
	if err != nil || p.String() != "192.0.2.5/32" {
		t.Fatalf("%v %v", p, err)
	}
	if _, err := ParsePrefix("not-an-address"); err == nil {
		t.Fatal("a hostname parsed as an address")
	}
}

func TestPortRangesOverlapAcrossProtocols(t *testing.T) {
	got, err := parsePorts([]string{"47998-48000/udp"})
	if err != nil {
		t.Fatal(err)
	}
	tcp, _ := parsePorts([]string{"47999/tcp"})
	if got[0].overlaps(tcp[0]) {
		t.Fatal("udp and tcp ranges must not overlap")
	}
	udp, _ := parsePorts([]string{"47999/udp"})
	if !got[0].overlaps(udp[0]) {
		t.Fatal("a port inside a range must overlap it")
	}
}

// The shipped example must always load. An example that has drifted from the
// schema is worse than none: it is the first thing anyone tries.
func TestShippedExampleLoads(t *testing.T) {
	c, err := Load("../../example/config.yaml")
	if err != nil {
		t.Fatalf("example/config.yaml does not load: %v", err)
	}
	if len(c.Gates) == 0 || len(c.Policies) == 0 {
		t.Fatal("the example demonstrates nothing")
	}
	// and it must demonstrate the guardrail, not just the happy path
	if len(c.Never.Targets) == 0 || c.Never.WiderThan == "" {
		t.Fatal("the example does not show the deny list")
	}
}
