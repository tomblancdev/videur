package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tomblancdev/videur/internal/auth"
	"github.com/tomblancdev/videur/internal/engine"
	"github.com/tomblancdev/videur/internal/store"
)

// The API is the product; the console is one of its clients. Every automation
// that consumes Le Videur speaks this and nothing else.

type openReq struct {
	Gate     string `json:"gate"`
	Subject  string `json:"subject"`
	Source   string `json:"source"`
	MAC      string `json:"mac"`
	Duration string `json:"duration"`
	Why      string `json:"why"`
}

type extendReq struct {
	Duration string `json:"duration"`
}

type errBody struct {
	Error string `json:"error"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, errBody{Error: msg})
}

// status maps a denial to a status code: a refusal is 403, a malformed ask
// is 400, and the difference matters to a client deciding whether to retry.
func status(err error) (int, string) {
	var denied *engine.ErrDenied
	switch {
	case errors.As(err, &denied):
		return http.StatusForbidden, denied.Reason
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "no such lease"
	default:
		return http.StatusInternalServerError, "internal error"
	}
}

func (s *Server) apiGates(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.Known() {
		writeErr(w, http.StatusUnauthorized, "who are you?")
		return
	}
	type gateOut struct {
		Name        string   `json:"name"`
		Label       string   `json:"label"`
		Target      string   `json:"target"`
		Ports       []string `json:"ports"`
		Sources     []string `json:"sources"`
		MaxDuration string   `json:"max_duration"`
		MaxExtends  int      `json:"max_extensions"`
		Binding     string   `json:"require_binding,omitempty"`
		Public      bool     `json:"public,omitempty"`
	}
	allowed := s.cfg.GatesFor(id.Groups, id.Token)
	out := []gateOut{}
	for name, max := range allowed {
		g := s.cfg.Gates[name]
		out = append(out, gateOut{
			Name: name, Label: g.Label, Target: g.Target, Ports: g.Ports,
			Sources: g.Sources, MaxDuration: max.String(), MaxExtends: g.MaxExtends,
			Binding: g.Binding, Public: g.Public,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"gates": out})
}

func (s *Server) apiLeases(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.Known() {
		writeErr(w, http.StatusUnauthorized, "who are you?")
		return
	}
	all := s.eng.Now()
	leases := s.st.All()
	out := make([]store.Lease, 0, len(leases))
	for _, l := range leases {
		// A client sees what it opened; an administrator sees everything.
		if !id.IsAdmin() && l.OpenedBy != id.User {
			continue
		}
		if r.URL.Query().Get("state") == "active" && !l.Live(all) {
			continue
		}
		out = append(out, l)
	}
	writeJSON(w, http.StatusOK, map[string]any{"leases": out, "now": all})
}

func (s *Server) apiOpen(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.Known() {
		writeErr(w, http.StatusUnauthorized, "who are you?")
		return
	}
	var req openReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "body is not the expected JSON")
		return
	}
	var d time.Duration
	if strings.TrimSpace(req.Duration) != "" {
		p, err := time.ParseDuration(req.Duration)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "duration is not a duration")
			return
		}
		d = p
	}
	subject := strings.TrimSpace(req.Subject)
	if subject == "" {
		subject = id.User
	}
	// A client may only open leases in its own name. Naming somebody else is
	// an administrator's act, because the audit says who the door is for.
	if !id.IsAdmin() && subject != id.User {
		s.eng.Refuse(strings.TrimSpace(req.Gate), subject, strings.TrimSpace(req.Source),
			id.User, id.Via, "a client tried to open a lease in another subject's name")
		writeErr(w, http.StatusForbidden, "only an administrator opens a lease for someone else")
		return
	}
	l, err := s.eng.Open(r.Context(), engine.Request{
		Gate: strings.TrimSpace(req.Gate), Subject: subject,
		Source: strings.TrimSpace(req.Source), MAC: strings.TrimSpace(req.MAC),
		Duration: d, Why: strings.TrimSpace(req.Why),
		OpenedBy: id.User, Via: id.Via, Groups: id.Groups, Token: id.Token,
	})
	if err != nil {
		code, msg := status(err)
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, http.StatusCreated, l)
}

func (s *Server) apiExtend(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.Known() {
		writeErr(w, http.StatusUnauthorized, "who are you?")
		return
	}
	l, err := s.st.Get(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such lease")
		return
	}
	if !id.IsAdmin() && l.OpenedBy != id.User {
		writeErr(w, http.StatusNotFound, "no such lease")
		return
	}
	var req extendReq
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req)
	var d time.Duration
	if strings.TrimSpace(req.Duration) != "" {
		p, err := time.ParseDuration(req.Duration)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "duration is not a duration")
			return
		}
		d = p
	}
	out, err := s.eng.Extend(r.Context(), l.ID, d, id.User, id.Groups, id.Token)
	if err != nil {
		code, msg := status(err)
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apiClose(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.Known() {
		writeErr(w, http.StatusUnauthorized, "who are you?")
		return
	}
	l, err := s.st.Get(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "no such lease")
		return
	}
	if !id.IsAdmin() && l.OpenedBy != id.User {
		writeErr(w, http.StatusNotFound, "no such lease")
		return
	}
	reason := strings.TrimSpace(r.URL.Query().Get("reason"))
	if reason == "" {
		reason = "closed by " + id.User
	}
	out, err := s.eng.Close(r.Context(), l.ID, id.User, reason)
	if err != nil {
		code, msg := status(err)
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// apiSets is the honesty endpoint: what the firewalls ACTUALLY hold right
// now, read from the backends rather than from this program's own opinion.
// It is how an administrator checks the projection instead of trusting it.
func (s *Server) apiSets(w http.ResponseWriter, r *http.Request) {
	id := s.auth.Identify(r)
	if !id.IsAdmin() {
		writeErr(w, http.StatusForbidden, "administrators only")
		return
	}
	type setOut struct {
		Backend string   `json:"backend"`
		Set     string   `json:"set"`
		Entries []string `json:"entries"`
		Error   string   `json:"error,omitempty"`
	}
	seen := map[string]bool{}
	out := []setOut{}
	for _, g := range s.cfg.Gates {
		for _, gs := range g.Sets {
			key := gs.Backend + "/" + gs.Set
			if seen[key] {
				continue
			}
			seen[key] = true
			row := setOut{Backend: gs.Backend, Set: gs.Set, Entries: []string{}}
			b, ok := s.eng.Backend(gs.Backend)
			if !ok {
				row.Error = "no such backend"
				out = append(out, row)
				continue
			}
			entries, err := b.List(r.Context(), gs.Set)
			if err != nil {
				row.Error = err.Error()
			}
			for _, e := range entries {
				row.Entries = append(row.Entries, e.Addr)
			}
			out = append(out, row)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sets": out})
}

var _ = auth.None
