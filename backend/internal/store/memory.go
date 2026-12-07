// Package store holds domain and scan records.
// TODO: replace the in-memory store with PostgreSQL (see db/migrations).
package store

import (
	"errors"
	"sync"
	"time"

	"github.com/oneaction/oneaction/backend/internal/verification"
)

var ErrNotFound = errors.New("not found")

type Domain struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Method     verification.Method `json:"method"`
	Token      string              `json:"-"`
	VerifiedAt *time.Time          `json:"verified_at,omitempty"`
	CreatedAt  time.Time           `json:"created_at"`
}

func (d Domain) Verified() bool { return d.VerifiedAt != nil }

type Scan struct {
	ID        string    `json:"id"`
	DomainID  string    `json:"domain_id"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

type Memory struct {
	mu      sync.RWMutex
	domains map[string]Domain
	scans   map[string]Scan
}

func NewMemory() *Memory {
	return &Memory{domains: map[string]Domain{}, scans: map[string]Scan{}}
}

func (m *Memory) PutDomain(d Domain) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.domains[d.ID] = d
}

func (m *Memory) GetDomain(id string) (Domain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.domains[id]
	if !ok {
		return Domain{}, ErrNotFound
	}
	return d, nil
}

func (m *Memory) PutScan(s Scan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.scans[s.ID] = s
}
