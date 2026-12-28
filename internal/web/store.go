// Package web is the CloudCost web application: auth, AWS connection,
// async scans and an embedded dashboard. It reuses internal/engine, so the
// CLI and web app run identical checks.
package web

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
}

// Connection is one AWS account linked via a read-only IAM role.
// No AWS access keys are ever stored.
type Connection struct {
	ID         string    `json:"id"`
	UserID     string    `json:"user_id"`
	RoleARN    string    `json:"role_arn,omitempty"`
	ExternalID string    `json:"external_id"`
	AccountID  string    `json:"account_id,omitempty"`
	Region     string    `json:"region"`
	AllRegions bool      `json:"all_regions"`
	Verified   bool      `json:"verified"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type ScanStatus string

const (
	ScanQueued  ScanStatus = "queued"
	ScanRunning ScanStatus = "running"
	ScanDone    ScanStatus = "done"
	ScanFailed  ScanStatus = "failed"
)

type Scan struct {
	ID           string             `json:"id"`
	UserID       string             `json:"user_id"`
	ConnectionID string             `json:"connection_id"`
	Status       ScanStatus         `json:"status"`
	Error        string             `json:"error,omitempty"`
	CreatedAt    time.Time          `json:"created_at"`
	StartedAt    *time.Time         `json:"started_at,omitempty"`
	FinishedAt   *time.Time         `json:"finished_at,omitempty"`
	Report       *models.ScanReport `json:"report,omitempty"`
}

type session struct {
	TokenHash string    `json:"token_hash"`
	UserID    string    `json:"user_id"`
	CSRFToken string    `json:"csrf_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type dbData struct {
	Users       []User       `json:"users"`
	Sessions    []session    `json:"sessions"`
	Connections []Connection `json:"connections"`
	Scans       []Scan       `json:"scans"`
}

// Store is a JSON file store with atomic writes (tmp file + rename, 0600).
// It suits a single-instance MVP; the interface is deliberately small so it
// can be swapped for Postgres (users/connections/scans tables, report as
// JSONB) when multi-instance or billing arrives.
type Store struct {
	mu   sync.Mutex
	path string
	data dbData
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "cloudcost.json")}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, s.saveLocked()
		}
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, fmt.Errorf("corrupt data file %s: %w", s.path, err)
		}
	}
	return s, nil
}

// saveLocked must be called with s.mu held (or before publishing the store).
func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) mutate(fn func(*dbData) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := fn(&s.data); err != nil {
		return err
	}
	return s.saveLocked()
}

func (s *Store) userByEmail(email string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.data.Users {
		if u.Email == email {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) userByID(id string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.data.Users {
		if u.ID == id {
			return u, true
		}
	}
	return User{}, false
}

func (s *Store) connectionForUser(userID string) (Connection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.data.Connections {
		if c.UserID == userID {
			return c, true
		}
	}
	return Connection{}, false
}

func (s *Store) scansForUser(userID string) []Scan {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Scan
	for _, sc := range s.data.Scans {
		if sc.UserID == userID {
			out = append(out, sc)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (s *Store) scanForUser(userID, scanID string) (Scan, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sc := range s.data.Scans {
		if sc.UserID == userID && sc.ID == scanID {
			return sc, true
		}
	}
	return Scan{}, false
}
