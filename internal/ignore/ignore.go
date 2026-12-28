// Package ignore persists findings the user chose to ignore, so they do
// not reappear on every scan.
package ignore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Anoop-v-official/cloudcost/internal/models"
)

type Entry struct {
	Key       string    `json:"key"`
	FindingID string    `json:"finding_id"`
	Resource  string    `json:"resource_id"`
	Region    string    `json:"region"`
	Title     string    `json:"title,omitempty"`
	IgnoredAt time.Time `json:"ignored_at"`
}

type Store struct {
	Path    string
	Entries map[string]Entry `json:"entries"`
}

// Key identifies a finding instance across scans.
func Key(f models.Finding) string {
	return f.ID + "|" + f.Region + "|" + f.ResourceID
}

// DefaultPath is ~/.cloudcost/ignore.json (overridable for tests).
func DefaultPath() (string, error) {
	if p := os.Getenv("CLOUDCOST_IGNORE_FILE"); p != "" {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cloudcost", "ignore.json"), nil
}

func Load(path string) (*Store, error) {
	s := &Store{Path: path, Entries: map[string]Entry{}}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var file struct {
		Entries []Entry `json:"entries"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("parse ignore file %s: %w", path, err)
	}
	for _, e := range file.Entries {
		s.Entries[e.Key] = e
	}
	return s, nil
}

func (s *Store) Save() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	entries := make([]Entry, 0, len(s.Entries))
	for _, e := range s.Entries {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key < entries[j].Key })
	data, err := json.MarshalIndent(map[string]any{"entries": entries}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

func (s *Store) Add(f models.Finding) error {
	s.Entries[Key(f)] = Entry{
		Key: Key(f), FindingID: f.ID, Resource: f.ResourceID,
		Region: f.Region, Title: f.Title, IgnoredAt: time.Now().UTC(),
	}
	return s.Save()
}

// Filter removes ignored findings, returning kept findings and ignore count.
func (s *Store) Filter(findings []models.Finding) ([]models.Finding, int) {
	var kept []models.Finding
	ignored := 0
	for _, f := range findings {
		if _, ok := s.Entries[Key(f)]; ok {
			ignored++
			continue
		}
		kept = append(kept, f)
	}
	return kept, ignored
}
