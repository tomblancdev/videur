package web

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/tomblancdev/videur/internal/auth"
	"github.com/tomblancdev/videur/internal/config"
	"github.com/tomblancdev/videur/internal/engine"
	"github.com/tomblancdev/videur/internal/store"
)

const cfgYAML = `
house: ""
auth:
  trusted_proxies: [192.0.2.1]
  admin_groups: [admins]
backends:
  cluster: { driver: mock }
gates:
  play:
    label: a door
    target: 203.0.113.21/32
    ports: ["47984/tcp"]
    sources: [198.51.100.0/25]
    max_duration: 2h
    sets:
      - { backend: cluster, set: videur_play }
policies:
  - groups: [admins]
    gates: [play]
  - tokens: [panel]
    gates: [play]
`

func rig(t *testing.T) (http.Handler, *engine.Engine) {
	t.Helper()
	return rigWithHouse(t, "")
}

func rigWithHouse(t *testing.T, house string) (http.Handler, *engine.Engine) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	tokens := filepath.Join(dir, "tokens")
	if err := os.WriteFile(tokens, []byte("panel:client:0123456789abcdef0123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(cfgYAML, "  admin_groups: [admins]",
		"  admin_groups: [admins]\n  tokens_file: "+tokens, 1)
	body = strings.Replace(body, `house: ""`, "house: "+strconv.Quote(house), 1)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := engine.New(cfg, st, log)
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.New(cfg.Auth)
	if err != nil {
		t.Fatal(err)
	}
	return New("test", log, cfg, st, eng, a).Handler(), eng
}

type who int

const (
	anon who = iota
	admin
	client
)

func call(t *testing.T, h http.Handler, method, path, body string, id who) (int, string) {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	}
	switch id {
	case admin:
		r.Header.Set("Remote-User", "tom")
		r.Header.Set("Remote-Groups", "admins")
	case client:
		r.Header.Set("Authorization", "Bearer 0123456789abcdef0123")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	out, _ := io.ReadAll(rec.Result().Body)
	return rec.Code, string(out)
}

func TestHealthIsDegradedUntilAPassSucceeds(t *testing.T) {
	h, eng := rig(t)
	if code, _ := call(t, h, "GET", "/healthz", "", anon); code != 503 {
		t.Fatalf("healthz before any pass: %d — a bouncer that has not reconciled is not healthy", code)
	}
	eng.Reconcile(t.Context())
	if code, body := call(t, h, "GET", "/healthz", "", anon); code != 200 || !strings.Contains(body, "ok") {
		t.Fatalf("healthz after a clean pass: %d %q", code, body)
	}
}

// The console is the administrator's. A machine holds a token and speaks to
// the API; it has no business rendering a page.
func TestConsoleIsAdminsOnly(t *testing.T) {
	h, _ := rig(t)
	for _, tc := range []struct {
		id   who
		want int
	}{{anon, 403}, {client, 403}, {admin, 200}} {
		if code, _ := call(t, h, "GET", "/", "", tc.id); code != tc.want {
			t.Fatalf("console as %v: %d, want %d", tc.id, code, tc.want)
		}
	}
	if code, body := call(t, h, "GET", "/", "", admin); code != 200 || !strings.Contains(body, "Open gates") {
		t.Fatalf("console did not render: %d", code)
	}
}

func TestAPINeedsAnIdentity(t *testing.T) {
	h, _ := rig(t)
	for _, p := range []string{"/api/gates", "/api/leases"} {
		if code, _ := call(t, h, "GET", p, "", anon); code != 401 {
			t.Fatalf("%s anonymous: %d, want 401", p, code)
		}
	}
	// a bearer token that is not in the file is nobody, not everybody
	r := httptest.NewRequest("GET", "/api/leases", nil)
	r.Header.Set("Authorization", "Bearer not-a-real-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Fatalf("an unknown token got %d", rec.Code)
	}
}

// Identity headers are only believed from a proxy the operator listed.
func TestHeadersFromAnUntrustedHopAreIgnored(t *testing.T) {
	h, _ := rig(t)
	r := httptest.NewRequest("GET", "/api/leases", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Header.Set("Remote-User", "tom")
	r.Header.Set("Remote-Groups", "admins")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 401 {
		t.Fatalf("an untrusted hop asserted an identity: %d", rec.Code)
	}
}

func TestMachineClientOpensAndSeesOnlyItsOwn(t *testing.T) {
	h, _ := rig(t)
	code, body := call(t, h, "POST", "/api/leases",
		`{"gate":"play","source":"198.51.100.50","duration":"1h","why":"a test"}`, client)
	if code != 201 {
		t.Fatalf("open: %d %s", code, body)
	}
	var l store.Lease
	if err := json.Unmarshal([]byte(body), &l); err != nil {
		t.Fatal(err)
	}
	if l.OpenedBy != "panel" || l.Via != "token" {
		t.Fatalf("the audit does not name the client: %+v", l)
	}

	// an administrator opens one for somebody else
	if code, body := call(t, h, "POST", "/api/leases",
		`{"gate":"play","subject":"someone","source":"198.51.100.51","duration":"1h"}`, admin); code != 201 {
		t.Fatalf("admin open: %d %s", code, body)
	}
	// ...which the client must not see
	_, body = call(t, h, "GET", "/api/leases", "", client)
	if strings.Contains(body, "198.51.100.51") {
		t.Fatal("a client saw a lease it did not open")
	}
	_, body = call(t, h, "GET", "/api/leases", "", admin)
	if !strings.Contains(body, "198.51.100.51") || !strings.Contains(body, "198.51.100.50") {
		t.Fatal("an administrator did not see every lease")
	}
}

// A client may not open a door in somebody else's name: the audit says who
// the door is FOR, and that has to mean something.
func TestClientCannotOpenForSomeoneElse(t *testing.T) {
	h, _ := rig(t)
	if code, _ := call(t, h, "POST", "/api/leases",
		`{"gate":"play","subject":"tom","source":"198.51.100.50"}`, client); code != 403 {
		t.Fatalf("a client opened a lease for someone else: %d", code)
	}
}

func TestRefusalIs403WithAReason(t *testing.T) {
	h, _ := rig(t)
	code, body := call(t, h, "POST", "/api/leases",
		`{"gate":"play","source":"203.0.113.9","duration":"1h"}`, client)
	if code != 403 || !strings.Contains(body, "outside the gate") {
		t.Fatalf("want 403 with a reason, got %d %s", code, body)
	}
}

func TestSetsEndpointIsAdminsOnly(t *testing.T) {
	h, _ := rig(t)
	if code, _ := call(t, h, "GET", "/api/sets", "", client); code != 403 {
		t.Fatal("a client read the live firewall contents")
	}
	code, body := call(t, h, "GET", "/api/sets", "", admin)
	if code != 200 || !strings.Contains(body, "videur_play") {
		t.Fatalf("sets: %d %s", code, body)
	}
}

func TestOpenAPIIsPublishedAndParses(t *testing.T) {
	h, _ := rig(t)
	code, body := call(t, h, "GET", "/openapi.json", "", anon)
	if code != 200 {
		t.Fatalf("openapi: %d", code)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("openapi is not JSON: %v", err)
	}
	if doc["openapi"] != "3.0.3" {
		t.Fatalf("openapi version: %v", doc["openapi"])
	}
	if !strings.Contains(body, "/api/leases") {
		t.Fatal("the contract does not describe the leases endpoint")
	}
}

func TestMetricsCarryTheNumbersThatMatter(t *testing.T) {
	h, eng := rig(t)
	if code, _ := call(t, h, "POST", "/api/leases",
		`{"gate":"play","source":"198.51.100.50","duration":"1h"}`, client); code != 201 {
		t.Fatal("open failed")
	}
	eng.Reconcile(t.Context())
	_, body := call(t, h, "GET", "/metrics", "", anon)
	for _, want := range []string{
		`videur_leases_open{gate="play"} 1`,
		"videur_leases_opened_total 1",
		"videur_unleased_entries_total",
		"videur_pass_errors_total",
		"videur_gates_declared 1",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q", want)
		}
	}
}

// The house word is the operator's, and only ever theirs: with none
// configured the product names itself, and with one configured that word —
// whatever it is — is what appears. Neither test names a particular house,
// because the product must not contain one.
func TestHouseWordComesFromConfig(t *testing.T) {
	h, _ := rig(t)
	_, page := call(t, h, "GET", "/", "", admin)
	if !strings.Contains(page, "le videur") {
		t.Fatal("with no house configured the page does not name the product")
	}
	_, mark := call(t, h, "GET", "/static/logo-animated.svg", "", anon)
	if !strings.Contains(mark, ">V<") || !strings.Contains(mark, ">D<") {
		t.Fatal("the shipped mark does not spell the product's name")
	}

	const house = "Someone Else"
	h2, _ := rigWithHouse(t, house)
	_, page2 := call(t, h2, "GET", "/", "", admin)
	if !strings.Contains(page2, house) {
		t.Fatalf("the configured house word never reached the page")
	}
	_, mark2 := call(t, h2, "GET", "/static/logo-animated.svg", "", anon)
	if !strings.Contains(mark2, ">S<") || !strings.Contains(mark2, ">E<") {
		t.Fatal("the configured house word never reached the mark")
	}
}

// A refusal decided before the engine is still a refusal: it must be counted
// and audited, or a client probing at what it may not do leaves no trace.
func TestRefusalAtTheEdgeIsStillCounted(t *testing.T) {
	h, eng := rig(t)
	before := eng.Metrics().Denied
	if code, _ := call(t, h, "POST", "/api/leases",
		`{"gate":"play","subject":"tom","source":"198.51.100.50"}`, client); code != 403 {
		t.Fatal("a client opened a lease for someone else")
	}
	if eng.Metrics().Denied != before+1 {
		t.Fatal("the refusal was not counted")
	}
}
