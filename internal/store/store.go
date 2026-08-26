// Package store keeps the leases. It is the truth: the firewalls are a
// projection of what is in here, re-applied at every reconcile and again at
// start, so a bouncer that restarts does not lose the doors it opened — and
// cannot leave behind doors it no longer knows about.
//
// A file, not a database. A lease store holds tens of rows with a lifetime
// measured in hours; the durable record of what happened is the event log
// and whatever the operator ships it to. Choosing SQLite here would buy
// nothing and cost a C toolchain or a very large pure-Go dependency in an
// image that is otherwise one static binary on `scratch`.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// State of a lease.
const (
	Active  = "active"
	Closed  = "closed"  // a person or a client closed it
	Expired = "expired" // its time ran out
	Revoked = "revoked" // the bouncer withdrew it (binding broken, gate gone)
)

// Lease is one opening: who, from where, to which gate, until when.
type Lease struct {
	ID         string    `json:"id"`
	Gate       string    `json:"gate"`
	Subject    string    `json:"subject"`       // who it is FOR
	OpenedBy   string    `json:"opened_by"`     // who asked for it
	Via        string    `json:"via"`           // token | header | dev
	Source     string    `json:"source"`        // CIDR, normally a /32
	MAC        string    `json:"mac,omitempty"` // the bound hardware address
	Why        string    `json:"why"`
	Opened     time.Time `json:"opened"`
	Expires    time.Time `json:"expires"`
	Extensions int       `json:"extensions"`
	State      string    `json:"state"`
	Ended      time.Time `json:"ended,omitempty"`
	EndedBy    string    `json:"ended_by,omitempty"`
	Reason     string    `json:"reason,omitempty"` // why it ended
}

// Live reports whether this lease should be projected onto the firewalls.
func (l Lease) Live(now time.Time) bool { return l.State == Active && now.Before(l.Expires) }

// Remaining is what a person wants to read on a board.
func (l Lease) Remaining(now time.Time) time.Duration {
	if d := l.Expires.Sub(now); d > 0 {
		return d.Truncate(time.Second)
	}
	return 0
}

// Event is one line of the audit trail. The structured logger gets it too;
// this file is what survives a log pipeline being down.
type Event struct {
	At      time.Time `json:"at"`
	Type    string    `json:"type"`
	Actor   string    `json:"actor,omitempty"`
	Gate    string    `json:"gate,omitempty"`
	Subject string    `json:"subject,omitempty"`
	Source  string    `json:"source,omitempty"`
	Lease   string    `json:"lease,omitempty"`
	Detail  string    `json:"detail,omitempty"`
}

// historyKept bounds what the file carries after a lease ends: enough for an
// administrator to see this morning's activity after a restart, not a
// growing archive. The archive is events.jsonl.
const historyKept = 200

type file struct {
	Leases []Lease `json:"leases"`
}

// Store is safe for concurrent use.
type Store struct {
	mu     sync.RWMutex
	path   string
	events string
	f      file
}

// ErrNotFound is returned for an unknown lease.
var ErrNotFound = errors.New("no such lease")

// Open loads (or creates) the store under dir.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	probe := filepath.Join(dir, ".writable")
	if err := os.WriteFile(probe, []byte("videur"), 0o600); err != nil {
		return nil, fmt.Errorf("data: %s is not writable by uid %d: %w", dir, os.Getuid(), err)
	}
	_ = os.Remove(probe)

	s := &Store{path: filepath.Join(dir, "leases.json"), events: filepath.Join(dir, "events.jsonl")}
	raw, err := os.ReadFile(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := json.Unmarshal(raw, &s.f); err != nil {
		return nil, fmt.Errorf("store %s: %w", s.path, err)
	}
	return s, nil
}

func (s *Store) save() error {
	raw, err := json.MarshalIndent(s.f, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Log appends one event. A failed write never fails the action it describes —
// but it is the caller's structured log that must then carry the truth.
func (s *Store) Log(e Event) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	f, err := os.OpenFile(s.events, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if raw, err := json.Marshal(e); err == nil {
		_, _ = f.Write(append(raw, '\n'))
	}
}

// Open records a new lease.
func (s *Store) Add(l Lease) (Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l.ID = newID()
	if l.Opened.IsZero() {
		l.Opened = time.Now()
	}
	l.State = Active
	s.f.Leases = append(s.f.Leases, l)
	s.prune()
	if err := s.save(); err != nil {
		return Lease{}, err
	}
	s.Log(Event{Type: "lease.opened", Actor: l.OpenedBy, Gate: l.Gate, Subject: l.Subject,
		Source: l.Source, Lease: l.ID,
		Detail: fmt.Sprintf("until %s (%s)", l.Expires.Format(time.RFC3339), l.Why)})
	return l, nil
}

// Extend pushes a lease's expiry out. The caller has already checked the
// policy ceiling; the store only counts.
func (s *Store) Extend(id string, until time.Time, by string) (Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.f.Leases {
		l := &s.f.Leases[i]
		if l.ID != id {
			continue
		}
		if l.State != Active {
			return Lease{}, fmt.Errorf("lease %s is %s", id, l.State)
		}
		l.Expires = until
		l.Extensions++
		if err := s.save(); err != nil {
			return Lease{}, err
		}
		s.Log(Event{Type: "lease.extended", Actor: by, Gate: l.Gate, Subject: l.Subject,
			Source: l.Source, Lease: l.ID,
			Detail: fmt.Sprintf("until %s (extension %d)", until.Format(time.RFC3339), l.Extensions)})
		return *l, nil
	}
	return Lease{}, ErrNotFound
}

// End closes, expires or revokes a lease. Idempotent: ending an ended lease
// is not an error, because the reconciler and a person may race to do it.
func (s *Store) End(id, state, by, reason string) (Lease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.f.Leases {
		l := &s.f.Leases[i]
		if l.ID != id {
			continue
		}
		if l.State != Active {
			return *l, nil
		}
		l.State, l.Ended, l.EndedBy, l.Reason = state, time.Now(), by, reason
		if err := s.save(); err != nil {
			return Lease{}, err
		}
		s.Log(Event{Type: "lease." + state, Actor: by, Gate: l.Gate, Subject: l.Subject,
			Source: l.Source, Lease: l.ID,
			Detail: fmt.Sprintf("open for %s — %s", time.Since(l.Opened).Truncate(time.Second), reason)})
		return *l, nil
	}
	return Lease{}, ErrNotFound
}

// Get one lease.
func (s *Store) Get(id string) (Lease, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, l := range s.f.Leases {
		if l.ID == id {
			return l, nil
		}
	}
	return Lease{}, ErrNotFound
}

// All leases, newest first.
func (s *Store) All() []Lease {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]Lease(nil), s.f.Leases...)
	sort.Slice(out, func(i, j int) bool { return out[i].Opened.After(out[j].Opened) })
	return out
}

// Live is what the firewalls must currently carry.
func (s *Store) Live(now time.Time) []Lease {
	var out []Lease
	for _, l := range s.All() {
		if l.Live(now) {
			out = append(out, l)
		}
	}
	return out
}

// Due lists active leases whose time has run out.
func (s *Store) Due(now time.Time) []Lease {
	var out []Lease
	for _, l := range s.All() {
		if l.State == Active && !now.Before(l.Expires) {
			out = append(out, l)
		}
	}
	return out
}

// CountToday is how many leases a subject opened on this gate since midnight —
// the number a per-day ceiling is measured against.
func (s *Store) CountToday(gate, subject string, now time.Time) int {
	midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	n := 0
	for _, l := range s.All() {
		if l.Gate == gate && l.Subject == subject && l.Opened.After(midnight) {
			n++
		}
	}
	return n
}

// prune keeps the file bounded: every active lease, and the most recent
// finished ones. Called with the lock held.
func (s *Store) prune() {
	var live, dead []Lease
	for _, l := range s.f.Leases {
		if l.State == Active {
			live = append(live, l)
		} else {
			dead = append(dead, l)
		}
	}
	sort.Slice(dead, func(i, j int) bool { return dead[i].Ended.After(dead[j].Ended) })
	if len(dead) > historyKept {
		dead = dead[:historyKept]
	}
	s.f.Leases = append(live, dead...)
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
