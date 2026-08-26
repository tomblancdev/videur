package binding

import (
	"context"
	"fmt"
	"sync"
)

// Mock is a neighbour table a test can write to.
type Mock struct {
	mu    sync.Mutex
	name  string
	table map[string]string // addr -> mac
	Err   error             // when set, every lookup fails (a broken router)
}

// NewMock builds an empty table.
func NewMock(name string) *Mock { return &Mock{name: name, table: map[string]string{}} }

func (m *Mock) Name() string   { return m.name }
func (m *Mock) Driver() string { return "mock" }

// Set puts an address-to-hardware pair in the table.
func (m *Mock) Set(addr, mac string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.table[addr] = mac
}

// Forget drops an address — the device that went quiet.
func (m *Mock) Forget(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.table, addr)
}

// Lookup implements Verifier.
func (m *Mock) Lookup(_ context.Context, addr string) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return "", "", fmt.Errorf("mock %s: %w", m.name, m.Err)
	}
	mac, ok := m.table[addr]
	if !ok {
		return "", "", ErrNotFound
	}
	return mac, "mock0", nil
}
