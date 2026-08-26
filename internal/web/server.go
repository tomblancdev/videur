// Package web is the bouncer's HTTP surface: a JSON API that automations
// consume, and one console for the administrator who has to answer "what is
// open, who opened it, and why".
//
// There is deliberately no self-service page. Le Videur is a component other
// systems call; a person's own "let me in" button belongs in whatever product
// the person is actually using, and that product is a client here.
package web

import (
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/tomblancdev/videur/internal/auth"
	"github.com/tomblancdev/videur/internal/config"
	"github.com/tomblancdev/videur/internal/engine"
	"github.com/tomblancdev/videur/internal/store"
	"github.com/tomblancdev/videur/ui"
)

// Server holds what every handler needs.
type Server struct {
	version string
	started time.Time
	log     *slog.Logger
	cfg     *config.Config
	st      *store.Store
	eng     *engine.Engine
	auth    *Auth
	page    *template.Template
	loc     *time.Location
}

// Auth is the identity resolver; aliased so the package's users need only
// this one import.
type Auth = auth.Auth

// New builds the surface.
func New(version string, log *slog.Logger, cfg *config.Config, st *store.Store, eng *engine.Engine, a *Auth) *Server {
	loc, err := time.LoadLocation(cfg.TZ)
	if err != nil {
		log.Warn("timezone", "want", cfg.TZ, "err", err)
		loc = time.UTC
	}
	return &Server{
		version: version, started: time.Now(), log: log,
		cfg: cfg, st: st, eng: eng, auth: a, loc: loc,
		page: template.Must(template.New("console").Funcs(funcs).Parse(consoleHTML)),
	}
}

// Handler routes the bouncer's surface.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /openapi.json", s.openapi)
	// the mark is rendered, not served: the operator's house word goes in it
	mux.HandleFunc("GET /static/logo-animated.svg", s.mark)
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(ui.Static)))

	mux.HandleFunc("GET /api/gates", s.apiGates)
	mux.HandleFunc("GET /api/leases", s.apiLeases)
	mux.HandleFunc("POST /api/leases", s.apiOpen)
	mux.HandleFunc("POST /api/leases/{id}/extend", s.apiExtend)
	mux.HandleFunc("DELETE /api/leases/{id}", s.apiClose)
	mux.HandleFunc("GET /api/sets", s.apiSets)

	// the console: the administrator's window, and its two form posts
	mux.HandleFunc("GET /{$}", s.console)
	mux.HandleFunc("POST /open", s.formOpen)
	mux.HandleFunc("POST /close/{id}", s.formClose)

	return logging(s.log, mux)
}

// logging records every request that changes something, with who did it.
// Reads are left alone: a console that polls would drown the trail that
// matters.
func logging(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		rec := &recorder{ResponseWriter: w, code: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		log.Info("request", "method", r.Method, "path", r.URL.Path,
			"status", rec.code, "took", time.Since(start).Truncate(time.Millisecond).String())
	})
}

type recorder struct {
	http.ResponseWriter
	code int
}

func (r *recorder) WriteHeader(c int) { r.code = c; r.ResponseWriter.WriteHeader(c) }

// healthz is 503 while the bouncer cannot keep the firewalls honest — a pass
// that could not reach a backend is not a healthy bouncer with a warning, it
// is a bouncer whose sets may already be wrong.
// mark serves the lockup with the operator's own house word in it.
func (s *Server) mark(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(ui.Lockup(s.cfg.House))
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.eng.Healthy(); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "degraded:", err)
		return
	}
	fmt.Fprintln(w, "ok")
}

// metrics is the Prometheus text exposition, hand-written — the product has
// no client library and needs none for eleven numbers.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	m := s.eng.Metrics()
	p := s.eng.Last()
	now := s.eng.Now()
	live := s.st.Live(now)

	perGate := map[string]int{}
	for _, g := range s.cfg.Gates {
		perGate[g.Name()] = 0
	}
	for _, l := range live {
		perGate[l.Gate]++
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# HELP videur_build_info Build information of the bouncer.\n# TYPE videur_build_info gauge\nvideur_build_info{version=%q} 1\n", s.version)
	fmt.Fprintf(w, "# HELP videur_uptime_seconds Seconds since the bouncer started.\n# TYPE videur_uptime_seconds gauge\nvideur_uptime_seconds %d\n", int64(time.Since(s.started).Seconds()))
	fmt.Fprintf(w, "# HELP videur_leases_open Leases currently projected onto the firewalls.\n# TYPE videur_leases_open gauge\n")
	for _, g := range sortedStrings(perGate) {
		fmt.Fprintf(w, "videur_leases_open{gate=%q} %d\n", g, perGate[g])
	}
	fmt.Fprintf(w, "# HELP videur_gates_declared Gates in the whitelist.\n# TYPE videur_gates_declared gauge\nvideur_gates_declared %d\n", len(s.cfg.Gates))
	for name, val := range map[string]int{
		"opened": m.Opened, "extended": m.Extended, "closed": m.Closed,
		"expired": m.Expired, "revoked": m.Revoked, "denied": m.Denied,
	} {
		fmt.Fprintf(w, "# HELP videur_leases_%s_total Leases %s since start.\n# TYPE videur_leases_%s_total counter\nvideur_leases_%s_total %d\n", name, name, name, name, val)
	}
	fmt.Fprintf(w, "# HELP videur_projection_changes_total Entries added or removed by a projection.\n# TYPE videur_projection_changes_total counter\nvideur_projection_changes_total %d\n", m.Projected)
	fmt.Fprintf(w, "# HELP videur_unleased_entries_total Entries removed that no lease explained — somebody edited a firewall by hand.\n# TYPE videur_unleased_entries_total counter\nvideur_unleased_entries_total %d\n", m.Unleased)
	fmt.Fprintf(w, "# HELP videur_pass_errors_total Reconcile passes that could not reach a backend.\n# TYPE videur_pass_errors_total counter\nvideur_pass_errors_total %d\n", m.PassErrors)
	var since float64
	if !m.LastSuccess.IsZero() {
		since = now.Sub(m.LastSuccess).Seconds()
	}
	fmt.Fprintf(w, "# HELP videur_last_success_age_seconds Age of the last clean reconcile.\n# TYPE videur_last_success_age_seconds gauge\nvideur_last_success_age_seconds %.0f\n", since)
	fmt.Fprintf(w, "# HELP videur_reconcile_seconds Duration of the last reconcile.\n# TYPE videur_reconcile_seconds gauge\nvideur_reconcile_seconds %.3f\n", p.Took.Seconds())
}

func sortedStrings[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- the console -----------------------------------------------------------

type consoleRow struct {
	store.Lease
	Remaining string
	Opened    string
	Expires   string
}

type consoleData struct {
	House    string
	Version  string
	Now      string
	Identity auth.Identity
	Open     []consoleRow
	Recent   []consoleRow
	Gates    []config.Gate
	Pass     engine.Pass
	Healthy  string
	Flash    string
	Err      string
}

func (s *Server) console(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.IsAdmin() {
		// The console is the administrator's. A machine client holds a token
		// and speaks to the API; it has no business rendering a page.
		http.Error(w, "administrators only", http.StatusForbidden)
		return
	}
	now := s.eng.Now()
	d := consoleData{
		House: s.cfg.House, Version: s.version, Identity: id,
		Now:   now.In(s.loc).Format("15:04:05"),
		Pass:  s.eng.Last(),
		Flash: r.URL.Query().Get("ok"), Err: r.URL.Query().Get("err"),
	}
	if err := s.eng.Healthy(); err != nil {
		d.Healthy = err.Error()
	}
	for _, l := range s.st.All() {
		row := consoleRow{
			Lease:     l,
			Remaining: l.Remaining(now).String(),
			Opened:    l.Opened.In(s.loc).Format("15:04:05"),
			Expires:   l.Expires.In(s.loc).Format("15:04:05"),
		}
		if l.Live(now) {
			d.Open = append(d.Open, row)
		} else if len(d.Recent) < 25 {
			d.Recent = append(d.Recent, row)
		}
	}
	for _, name := range sortedStrings(s.cfg.Gates) {
		d.Gates = append(d.Gates, s.cfg.Gates[name])
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.page.Execute(w, d); err != nil {
		s.log.Error("render", "err", err)
	}
}

// formOpen is the console's "register a new one" — the same engine call the
// API makes, so a hand-made lease obeys every ceiling a client's does.
func (s *Server) formOpen(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.IsAdmin() {
		http.Error(w, "administrators only", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirect(w, r, "", "that form did not parse")
		return
	}
	var d time.Duration
	if v := strings.TrimSpace(r.FormValue("duration")); v != "" {
		p, err := time.ParseDuration(v)
		if err != nil {
			redirect(w, r, "", "duration is not a duration")
			return
		}
		d = p
	}
	subject := strings.TrimSpace(r.FormValue("subject"))
	if subject == "" {
		subject = id.User
	}
	l, err := s.eng.Open(r.Context(), engine.Request{
		Gate: strings.TrimSpace(r.FormValue("gate")), Subject: subject,
		Source: strings.TrimSpace(r.FormValue("source")), MAC: strings.TrimSpace(r.FormValue("mac")),
		Duration: d, Why: strings.TrimSpace(r.FormValue("why")),
		OpenedBy: id.User, Via: id.Via, Groups: id.Groups, Token: id.Token,
	})
	if err != nil {
		_, msg := status(err)
		redirect(w, r, "", msg)
		return
	}
	redirect(w, r, "opened "+l.Gate+" for "+l.Source, "")
}

func (s *Server) formClose(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.IsAdmin() {
		http.Error(w, "administrators only", http.StatusForbidden)
		return
	}
	l, err := s.eng.Close(r.Context(), r.PathValue("id"), id.User, "closed from the console")
	if err != nil {
		_, msg := status(err)
		redirect(w, r, "", msg)
		return
	}
	redirect(w, r, "closed "+l.Gate+" for "+l.Source, "")
}

func redirect(w http.ResponseWriter, r *http.Request, ok, errMsg string) {
	u := "/"
	switch {
	case errMsg != "":
		u += "?err=" + urlEscape(errMsg)
	case ok != "":
		u += "?ok=" + urlEscape(ok)
	}
	http.Redirect(w, r, u, http.StatusSeeOther)
}

func urlEscape(s string) string {
	return strings.NewReplacer(" ", "+", "&", "%26", "#", "%23", "?", "%3F", "\"", "%22", "<", "%3C", ">", "%3E").Replace(s)
}

var funcs = template.FuncMap{
	"upper": strings.ToUpper,
}
