// Package config is everything Le Videur is told, and nothing it assumes.
//
// The product ships no knowledge of the network it guards. Gates, policies,
// backends, verifiers and the deny list all arrive from the operator's own
// files — so the same binary serves a home lab, an office, or a rack, and
// the only thing that changes is YAML.
//
// The shape rests on one idea: **a gate is the whitelist**. A client never
// names a host, a port or a CIDR; it names a gate that an administrator
// declared. Nothing outside the declared set is expressible, which is a
// stronger guarantee than any check performed after the fact.
//
// The deny list (Never) exists for the other failure — not an attacker, but
// a gate declared wrong. It is checked here at load, and again by the engine
// before any backend is touched, so a mistake has to survive two independent
// evaluations of the same rule to reach a firewall.
package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole of it.
type Config struct {
	Listen    string              `yaml:"listen"`
	DataDir   string              `yaml:"data_dir"`
	TZ        string              `yaml:"timezone"`
	House     string              `yaml:"house"` // branding word; empty = the product's own name alone
	Interval  Duration            `yaml:"reconcile_interval"`
	Auth      Auth                `yaml:"auth"`
	Never     Never               `yaml:"never"`
	Backends  map[string]Backend  `yaml:"backends"`
	Verifiers map[string]Verifier `yaml:"verifiers"`
	Gates     map[string]Gate     `yaml:"gates"`
	Policies  []Policy            `yaml:"policies"`
}

// Auth: identity is the proxy's job for people, a bearer token's for machines.
type Auth struct {
	TrustedProxies []string `yaml:"trusted_proxies"`
	UserHeader     string   `yaml:"user_header"`
	GroupsHeader   string   `yaml:"groups_header"`
	AdminGroups    []string `yaml:"admin_groups"`
	TokensFile     string   `yaml:"tokens_file"`
	DevUser        string   `yaml:"dev_user"` // local development only
}

// Never is the guardrail on the whitelist itself. It does not defend against
// a client — a client cannot express anything but a gate name. It defends
// against a gate DECLARED WRONG: one alias typo aiming a door at the
// management plane, with every other ceiling still working perfectly, just
// around the wrong door.
type Never struct {
	Targets []string `yaml:"targets"` // CIDRs no gate may point at
	Ports   []string `yaml:"ports"`   // ports no gate may contain ("22", "8006/tcp")
	Sources []string `yaml:"sources"` // CIDRs that may never be a subject

	// WiderThan bounds how BROAD a gate's sources may be ("/24"). It is a
	// separate rule from Sources on purpose: "no machine in the management
	// range may ever be a subject" is a statement about a range, and is
	// caught by overlap; "never open a gate to the whole internet" is a
	// statement about width, and listing 0.0.0.0/0 under Sources would
	// overlap every gate ever declared and refuse the lot.
	WiderThan string `yaml:"wider_sources_than"`
	// A gate that declares `public: true` is exempt from WiderThan, and from
	// nothing else in this list (see Gate.Public).
}

// Backend is one place an address gets written. The driver name selects the
// implementation; everything else is that driver's own configuration.
type Backend struct {
	Driver string `yaml:"driver"` // opnsense-alias | pve-ipset | mock

	// Comments overrides whether this backend can keep a lease's expiry
	// beside the address. Only the mock driver honours it — a real one
	// either can or cannot, and says so itself.
	Comments *bool `yaml:"comments"`

	// opnsense-alias
	URL             string `yaml:"url"`
	CredentialsFile string `yaml:"credentials_file"` // "key:secret", one line
	Insecure        bool   `yaml:"insecure_skip_verify"`

	// pve-ipset (one ssh identity, one forced command, host keys pinned)
	User    string     `yaml:"user"`
	KeyFile string     `yaml:"key_file"`
	Timeout Duration   `yaml:"timeout"`
	Hosts   []NodeHost `yaml:"hosts"`
}

// NodeHost is one hypervisor the bouncer may speak to.
type NodeHost struct {
	Node    string `yaml:"node"`
	Addr    string `yaml:"addr"`     // host:port
	HostKey string `yaml:"host_key"` // authorized_keys line — pinned, never learned
}

// Verifier answers "does this MAC really hold this address, right now?".
// A firewall cannot match on a MAC once a packet has been routed, so the
// binding is enforced by continuous verification instead of by a rule.
type Verifier struct {
	Driver          string `yaml:"driver"` // opnsense-arp | mock | none
	URL             string `yaml:"url"`
	CredentialsFile string `yaml:"credentials_file"`
	Insecure        bool   `yaml:"insecure_skip_verify"`
}

// Gate is a door that may be opened: what it leads to, who may ever come
// through it, for how long, and where the address has to be written for the
// path to actually open.
type Gate struct {
	Label       string    `yaml:"label"`
	Target      string    `yaml:"target"`  // CIDR — documentation and the Never check
	Ports       []string  `yaml:"ports"`   // "47984/tcp", "47998-48000/udp"
	Sources     []string  `yaml:"sources"` // CIDRs a subject may EVER come from
	MaxDuration Duration  `yaml:"max_duration"`
	MaxExtends  int       `yaml:"max_extensions"`
	Binding     string    `yaml:"require_binding"` // verifier name, or empty
	Deadman     string    `yaml:"deadman"`         // required (default) | none
	Sets        []GateSet `yaml:"sets"`

	// Public declares a gate whose subjects come from the internet. It
	// exempts the gate's `sources` from never.wider_sources_than — the one
	// rule a street door cannot meet, since its sources are the whole address
	// space the operator did not forbid — and nothing else: the range rules
	// still refuse any overlap with never.sources, the target and the ports
	// are still checked, and a lease on it still opens exactly one address.
	// A hardware binding is refused on it: a MAC means nothing across the
	// internet, so a verifier would only ever say "absent".
	Public bool `yaml:"public"`

	name string // filled at load, for error messages
}

// Name is the gate's key in the config.
func (g Gate) Name() string { return g.name }

// GateSet is one (backend, set) pair a lease on this gate is written to.
// A gate that opens a path crossing two firewalls names both; a gate whose
// path is enforced in one place names one. The product does not know which
// is which — the operator does.
type GateSet struct {
	Backend string `yaml:"backend"`
	Set     string `yaml:"set"`
}

// Policy says who may open which gates. The gate carries the absolute
// ceiling; a policy may only lower it, never raise it.
type Policy struct {
	Groups      []string `yaml:"groups"` // identity groups from the proxy
	Tokens      []string `yaml:"tokens"` // machine clients, by token name
	Gates       []string `yaml:"gates"`
	MaxDuration Duration `yaml:"max_duration"`
}

// Load reads, defaults and validates. A config that would let a gate touch
// the deny list does not start a bouncer: it starts an error.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	c := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true) // a typo'd key is a failure, never a silent default
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	c.defaults()
	for name, g := range c.Gates {
		g.name = name
		c.Gates[name] = g
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) defaults() {
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	if c.DataDir == "" {
		c.DataDir = "/data"
	}
	if c.TZ == "" {
		c.TZ = "UTC"
	}
	if c.Interval == 0 {
		c.Interval = Duration(30 * time.Second)
	}
	if c.Auth.UserHeader == "" {
		c.Auth.UserHeader = "Remote-User"
	}
	if c.Auth.GroupsHeader == "" {
		c.Auth.GroupsHeader = "Remote-Groups"
	}
	if len(c.Auth.AdminGroups) == 0 {
		c.Auth.AdminGroups = []string{"admins"}
	}
}

var reSet = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// Validate is the whole safety argument at load time.
func (c *Config) Validate() error {
	if len(c.Gates) == 0 {
		return fmt.Errorf("config: no gates declared — a bouncer with no list opens nothing")
	}
	never, err := c.Never.parse()
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(c.Gates) {
		g := c.Gates[name]
		if !reSet.MatchString(name) {
			return fmt.Errorf("gate %q: name must be [A-Za-z][A-Za-z0-9_-]*", name)
		}
		if g.MaxDuration <= 0 {
			return fmt.Errorf("gate %q: max_duration is required (everything expires)", name)
		}
		if len(g.Sets) == 0 {
			return fmt.Errorf("gate %q: no sets — a gate that writes nowhere opens nothing", name)
		}
		target, err := netip.ParsePrefix(g.Target)
		if err != nil {
			return fmt.Errorf("gate %q: target %q: %w", name, g.Target, err)
		}
		if len(g.Sources) == 0 {
			return fmt.Errorf("gate %q: no sources — a gate must say who may EVER come through it", name)
		}
		srcs, err := parsePrefixes(g.Sources)
		if err != nil {
			return fmt.Errorf("gate %q: sources: %w", name, err)
		}
		ports, err := parsePorts(g.Ports)
		if err != nil {
			return fmt.Errorf("gate %q: ports: %w", name, err)
		}
		if err := never.check(name, target, srcs, ports, g.Public); err != nil {
			return err
		}
		for _, s := range g.Sets {
			if _, ok := c.Backends[s.Backend]; !ok {
				return fmt.Errorf("gate %q: no backend named %q", name, s.Backend)
			}
			if !reSet.MatchString(s.Set) {
				return fmt.Errorf("gate %q: set %q must be [A-Za-z][A-Za-z0-9_-]*", name, s.Set)
			}
		}
		if g.Public && g.Binding != "" {
			return fmt.Errorf("gate %q: a public gate cannot require a hardware binding — "+
				"a MAC means nothing across the internet", name)
		}
		if g.Binding != "" {
			if _, ok := c.Verifiers[g.Binding]; !ok {
				return fmt.Errorf("gate %q: no verifier named %q", name, g.Binding)
			}
		}
		if err := c.checkDeadman(name, g); err != nil {
			return err
		}
	}
	for i, p := range c.Policies {
		if len(p.Groups) == 0 && len(p.Tokens) == 0 {
			return fmt.Errorf("policy %d: names neither groups nor tokens", i)
		}
		for _, gn := range p.Gates {
			if _, ok := c.Gates[gn]; !ok {
				return fmt.Errorf("policy %d: no gate named %q", i, gn)
			}
		}
	}
	for name, b := range c.Backends {
		switch b.Driver {
		case "opnsense-alias", "pve-ipset", "mock":
		default:
			return fmt.Errorf("backend %q: unknown driver %q", name, b.Driver)
		}
	}
	for name, v := range c.Verifiers {
		switch v.Driver {
		case "opnsense-arp", "mock":
		default:
			return fmt.Errorf("verifier %q: unknown driver %q", name, v.Driver)
		}
	}
	return nil
}

// CarriesExpiry reports whether a driver can keep a lease's expiry beside
// the address it writes. Where it can, an operator's own timer purges what
// has run out with no credential and no help from this program — which is
// the only backstop that still works when this program is dead.
func CarriesExpiry(driver string) bool {
	switch driver {
	case "pve-ipset", "mock":
		return true
	default:
		// A router alias, for instance, stores bare addresses and has
		// nowhere to keep an expiry.
		return false
	}
}

// CarriesExpiry reports it for one configured backend.
func (b Backend) CarriesExpiry() bool {
	if b.Comments != nil {
		return *b.Comments
	}
	return CarriesExpiry(b.Driver)
}

// checkDeadman refuses a gate that nothing could close if this program died.
//
// A path opens only when EVERY layer it names allows it, so one layer that
// can close itself is enough to close the path — the others may hold a stale
// address, which is visible, alerted on, and on its own opens nothing. A gate
// with no such layer has no backstop at all, and that has to be a decision
// somebody wrote down (`deadman: none`), never an oversight.
func (c *Config) checkDeadman(name string, g Gate) error {
	switch g.Deadman {
	case "", "required":
	case "none":
		return nil
	default:
		return fmt.Errorf("gate %q: deadman must be \"required\" or \"none\"", name)
	}
	for _, s := range g.Sets {
		if c.Backends[s.Backend].CarriesExpiry() {
			return nil
		}
	}
	return fmt.Errorf("gate %q: no backend can carry an expiry, so nothing would close this gate "+
		"if the bouncer died — add a set on a backend that can, or say `deadman: none` on purpose", name)
}

// GatesFor is the whitelist as one identity sees it: the union of the gates
// every matching policy names, each with the tightest ceiling that applies.
func (c *Config) GatesFor(groups []string, token string) map[string]time.Duration {
	out := map[string]time.Duration{}
	for _, p := range c.Policies {
		if !p.matches(groups, token) {
			continue
		}
		for _, gn := range p.Gates {
			g, ok := c.Gates[gn]
			if !ok {
				continue
			}
			max := g.MaxDuration.D()
			if p.MaxDuration > 0 && p.MaxDuration.D() < max {
				max = p.MaxDuration.D() // a policy may lower a ceiling, never raise it
			}
			if cur, seen := out[gn]; !seen || max > cur {
				out[gn] = max
			}
		}
	}
	return out
}

func (p Policy) matches(groups []string, token string) bool {
	for _, want := range p.Tokens {
		if token != "" && strings.EqualFold(want, token) {
			return true
		}
	}
	for _, want := range p.Groups {
		for _, has := range groups {
			if strings.EqualFold(want, has) {
				return true
			}
		}
	}
	return false
}

// --- the deny list ---------------------------------------------------------

type parsedNever struct {
	targets   []netip.Prefix
	sources   []netip.Prefix
	ports     []portRange
	widerBits int // 0 = no width rule
}

func (n Never) parse() (parsedNever, error) {
	var out parsedNever
	var err error
	if out.targets, err = parsePrefixes(n.Targets); err != nil {
		return out, fmt.Errorf("never.targets: %w", err)
	}
	if out.sources, err = parsePrefixes(n.Sources); err != nil {
		return out, fmt.Errorf("never.sources: %w", err)
	}
	if out.ports, err = parsePorts(n.Ports); err != nil {
		return out, fmt.Errorf("never.ports: %w", err)
	}
	if w := strings.TrimPrefix(strings.TrimSpace(n.WiderThan), "/"); w != "" {
		bits, err := strconv.Atoi(w)
		if err != nil || bits < 0 || bits > 128 {
			return out, fmt.Errorf("never.wider_sources_than: %q is not a prefix length", n.WiderThan)
		}
		out.widerBits = bits
	}
	return out, nil
}

// check refuses a gate that touches the deny list. It errs on the side of
// refusing: any OVERLAP with a forbidden range counts, not just containment,
// so a gate cannot creep past by being declared one bit wider. A public gate
// is exempt from the width rule on its sources, and from nothing else.
func (n parsedNever) check(gate string, target netip.Prefix, sources []netip.Prefix, ports []portRange, public bool) error {
	for _, bad := range n.targets {
		if overlaps(target, bad) {
			return fmt.Errorf("gate %q: target %s is forbidden by never.targets (%s)", gate, target, bad)
		}
	}
	for _, s := range sources {
		for _, bad := range n.sources {
			if overlaps(s, bad) {
				return fmt.Errorf("gate %q: source %s is forbidden by never.sources (%s)", gate, s, bad)
			}
		}
		if !public && n.widerBits > 0 && s.Bits() < n.widerBits {
			return fmt.Errorf("gate %q: source %s is broader than never.wider_sources_than (/%d)",
				gate, s, n.widerBits)
		}
	}
	for _, p := range ports {
		for _, bad := range n.ports {
			if p.overlaps(bad) {
				return fmt.Errorf("gate %q: port %s is forbidden by never.ports (%s)", gate, p, bad)
			}
		}
	}
	return nil
}

// CheckSubject is the second evaluation: the same deny list, applied to a
// concrete address at the moment a lease is asked for. The gate's own
// sources are checked by the caller; this is the floor underneath them.
func (c *Config) CheckSubject(addr netip.Prefix) error {
	never, err := c.Never.parse()
	if err != nil {
		return err
	}
	for _, bad := range never.sources {
		if overlaps(addr, bad) {
			return fmt.Errorf("source %s is forbidden by never.sources (%s)", addr, bad)
		}
	}
	if never.widerBits > 0 && addr.Bits() < never.widerBits {
		return fmt.Errorf("source %s is broader than never.wider_sources_than (/%d)", addr, never.widerBits)
	}
	return nil
}

func overlaps(a, b netip.Prefix) bool { return a.Overlaps(b) }

func parsePrefixes(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePrefix accepts "192.0.2.1" as well as "192.0.2.0/24": a bare address is
// the /32 a person means when they type it.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is neither an address nor a CIDR", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// --- ports -----------------------------------------------------------------

type portRange struct {
	lo, hi int
	proto  string // tcp | udp | "" = both
}

func (p portRange) String() string {
	s := strconv.Itoa(p.lo)
	if p.hi != p.lo {
		s += "-" + strconv.Itoa(p.hi)
	}
	if p.proto != "" {
		s += "/" + p.proto
	}
	return s
}

func (p portRange) overlaps(q portRange) bool {
	if p.proto != "" && q.proto != "" && p.proto != q.proto {
		return false
	}
	return p.lo <= q.hi && q.lo <= p.hi
}

// parsePorts reads "22", "8006/tcp", "47998-48000/udp".
func parsePorts(in []string) ([]portRange, error) {
	out := make([]portRange, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		pr := portRange{}
		if i := strings.IndexByte(s, '/'); i >= 0 {
			pr.proto = strings.ToLower(s[i+1:])
			if pr.proto != "tcp" && pr.proto != "udp" {
				return nil, fmt.Errorf("%q: protocol must be tcp or udp", s)
			}
			s = s[:i]
		}
		lo, hi := s, s
		if i := strings.IndexByte(s, '-'); i >= 0 {
			lo, hi = s[:i], s[i+1:]
		}
		var err error
		if pr.lo, err = strconv.Atoi(strings.TrimSpace(lo)); err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		if pr.hi, err = strconv.Atoi(strings.TrimSpace(hi)); err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		if pr.lo < 1 || pr.hi > 65535 || pr.lo > pr.hi {
			return nil, fmt.Errorf("%q: not a port range", s)
		}
		out = append(out, pr)
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ReadCredentials reads a "key:secret" line. It is a secret: mounted, never
// baked, never logged.
func ReadCredentials(path string) (string, string, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return "", "", fmt.Errorf("credentials %s: %w", path, err)
	}
	line := strings.TrimSpace(string(raw))
	i := strings.IndexByte(line, ':')
	if i <= 0 {
		return "", "", fmt.Errorf("credentials %s: want one line 'key:secret'", path)
	}
	return line[:i], strings.TrimSpace(line[i+1:]), nil
}
