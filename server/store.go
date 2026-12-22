package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"sync"
	"time"
)

// HostRecord is what the server remembers about a registered host. The
// server never stores the host secret itself, only its SHA-256.
type HostRecord struct {
	ID        string    `json:"id"`
	TokenHash string    `json:"tokenHash"`
	PublicKey string    `json:"publicKey,omitempty"` // base64 Ed25519, reserved for key pinning (phase 1.5)
	Name      string    `json:"name"`
	OS        string    `json:"os"`
	CreatedAt time.Time `json:"createdAt"`
}

// Store is the host registry. It is a single JSON file, written atomically,
// which is plenty for phase 1. Swap it for SQLite/Postgres later.
type Store struct {
	mu    sync.RWMutex
	path  string // empty = in-memory only (tests)
	hosts map[string]*HostRecord
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, hosts: make(map[string]*HostRecord)}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &s.hosts); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return s, nil
}

// Register allocates a fresh 9-digit ID and a secret token for a new host.
// The returned token has the form "<id>.<secret>" and is shown only once.
func (s *Store) Register(name, osName, publicKey string) (*HostRecord, string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw)

	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < 50; i++ {
		id, err := randomID()
		if err != nil {
			return nil, "", err
		}
		if _, taken := s.hosts[id]; taken {
			continue
		}
		rec := &HostRecord{
			ID:        id,
			TokenHash: hashSecret(secret),
			PublicKey: publicKey,
			Name:      name,
			OS:        osName,
			CreatedAt: time.Now().UTC(),
		}
		s.hosts[id] = rec
		if err := s.saveLocked(); err != nil {
			delete(s.hosts, id)
			return nil, "", err
		}
		return rec, id + "." + secret, nil
	}
	return nil, "", errors.New("could not allocate a free id")
}

// Authenticate checks an (id, secret) pair in constant time.
func (s *Store) Authenticate(id, secret string) (*HostRecord, bool) {
	s.mu.RLock()
	rec := s.hosts[id]
	s.mu.RUnlock()
	if rec == nil {
		return nil, false
	}
	got := []byte(hashSecret(secret))
	want := []byte(rec.TokenHash)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return nil, false
	}
	return rec, true
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.hosts, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func hashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// randomID returns a uniformly random 9-digit number with no leading zero.
func randomID() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(900_000_000))
	if err != nil {
		return "", err
	}
	return strconv.FormatInt(n.Int64()+100_000_000, 10), nil
}
