package backend

import (
	"context"
	"fmt"
	"sync"
)

// Mock is an in-memory backend. It exists so the whole engine — projection,
// expiry, revocation, the dead-man — can be exercised in CI with no router
// and no hypervisor anywhere near it.
type Mock struct {
	mu       sync.Mutex
	name     string
	sets     map[string][]Entry
	comments bool

	// FailNext makes the next call of that verb fail once ("list", "add",
	// "del"), so error paths are tested rather than assumed.
	FailNext map[string]bool
	Calls    []string
}

// NewMock builds a mock owning the named sets.
func NewMock(name string, comments bool, sets ...string) *Mock {
	m := &Mock{name: name, sets: map[string][]Entry{}, comments: comments, FailNext: map[string]bool{}}
	for _, s := range sets {
		m.sets[s] = nil
	}
	return m
}

func (m *Mock) Name() string   { return m.name }
func (m *Mock) Driver() string { return "mock" }
func (m *Mock) Comments() bool { return m.comments }

func (m *Mock) fail(verb string) error {
	if m.FailNext[verb] {
		m.FailNext[verb] = false
		return fmt.Errorf("mock %s: %s failed on purpose", m.name, verb)
	}
	return nil
}

// List returns a copy; a missing set is an error, as on a real backend.
func (m *Mock) List(_ context.Context, set string) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls = append(m.Calls, "list "+set)
	if err := m.fail("list"); err != nil {
		return nil, err
	}
	cur, ok := m.sets[set]
	if !ok {
		return nil, fmt.Errorf("mock %s: no set %q", m.name, set)
	}
	return append([]Entry(nil), cur...), nil
}

func (m *Mock) Add(_ context.Context, set string, e Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls = append(m.Calls, "add "+set+" "+e.Addr)
	if err := m.fail("add"); err != nil {
		return err
	}
	if _, ok := m.sets[set]; !ok {
		return fmt.Errorf("mock %s: no set %q", m.name, set)
	}
	if !m.comments {
		e.Comment = ""
	}
	m.sets[set] = append(m.sets[set], e)
	return nil
}

func (m *Mock) Del(_ context.Context, set, addr string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Calls = append(m.Calls, "del "+set+" "+addr)
	if err := m.fail("del"); err != nil {
		return err
	}
	cur, ok := m.sets[set]
	if !ok {
		return fmt.Errorf("mock %s: no set %q", m.name, set)
	}
	out := cur[:0]
	for _, e := range cur {
		if e.Addr != addr {
			out = append(out, e)
		}
	}
	m.sets[set] = out
	return nil
}

// Contents is the test's window into the set.
func (m *Mock) Contents(set string) []Entry {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Entry(nil), m.sets[set]...)
}

// Plant puts an entry in a set behind the program's back — the hand in the
// web GUI that the projection has to eat.
func (m *Mock) Plant(set string, e Entry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sets[set] = append(m.sets[set], e)
}
