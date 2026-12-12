// SPDX-License-Identifier: EPL-2.0

package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var validStoreKeyRe = regexp.MustCompile(`^[a-zA-Z0-9.:_-]+$`)

type versionedEnvelope struct {
	Revision  uint64          `json:"revision"`
	UpdatedAt time.Time       `json:"updated_at"`
	Payload   json.RawMessage `json:"payload"`
}

type leaseRecord struct {
	HolderID  string    `json:"holder_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

// FileStore implements Store using atomic local filesystem renames and in-memory/file locks.
type FileStore struct {
	mu       sync.RWMutex
	dir      string
	mem      map[string]versionedEnvelope
	leases   map[string]leaseRecord
	auditMem []json.RawMessage
}

// NewFileStore constructs a FileStore rooted at stateDir (or purely in-memory if stateDir is empty).
func NewFileStore(stateDir string) (*FileStore, error) {
	clean := strings.TrimSpace(stateDir)
	if clean != "" {
		if err := os.MkdirAll(filepath.Join(clean, "kv"), 0o700); err != nil {
			return nil, fmt.Errorf("init filestore dir %q: %w", clean, err)
		}
	}
	return &FileStore{
		dir:    clean,
		mem:    make(map[string]versionedEnvelope),
		leases: make(map[string]leaseRecord),
	}, nil
}

func (f *FileStore) Mode() string { return "file" }

func (f *FileStore) PeekRevision(key string) (uint64, bool, error) {
	cleanKey, err := validateStoreKey(key)
	if err != nil {
		return 0, false, err
	}
	f.mu.RLock()
	env, ok := f.mem[cleanKey]
	f.mu.RUnlock()
	if ok {
		return env.Revision, true, nil
	}
	if f.dir != "" {
		raw, err := os.ReadFile(f.kvPath(cleanKey))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return 0, false, nil
			}
			return 0, false, err
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return 0, false, err
		}
		return env.Revision, true, nil
	}
	return 0, false, nil
}

func (f *FileStore) GetLease(_ context.Context, leaseName string) (LeaseInfo, bool, error) {
	now := time.Now().UTC()
	f.mu.RLock()
	rec, ok := f.leases[leaseName]
	f.mu.RUnlock()
	if !ok {
		return LeaseInfo{}, false, nil
	}
	return LeaseInfo{
		LeaseName: leaseName,
		HolderID:  rec.HolderID,
		ExpiresAt: rec.ExpiresAt,
		UpdatedAt: now,
		Active:    now.Before(rec.ExpiresAt),
	}, true, nil
}

func validateStoreKey(key string) (string, error) {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || trimmed == "." || trimmed == ".." || !validStoreKeyRe.MatchString(trimmed) {
		return "", fmt.Errorf("invalid store key %q (must match ^[a-zA-Z0-9.:_-]+$)", key)
	}
	return trimmed, nil
}

func (f *FileStore) kvPath(cleanKey string) string {
	safeFile := strings.ReplaceAll(cleanKey, ":", "__")
	return filepath.Join(f.dir, "kv", safeFile+".json")
}

func (f *FileStore) LoadVersionedJSON(key string, dst any) (uint64, bool, error) {
	cleanKey, err := validateStoreKey(key)
	if err != nil {
		return 0, false, err
	}
	f.mu.RLock()
	env, ok := f.mem[cleanKey]
	f.mu.RUnlock()

	if !ok && f.dir != "" {
		raw, err := os.ReadFile(f.kvPath(cleanKey))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return 0, false, nil
			}
			return 0, false, err
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return 0, false, err
		}
		f.mu.Lock()
		f.mem[cleanKey] = env
		f.mu.Unlock()
		ok = true
	}
	if !ok {
		return 0, false, nil
	}
	if dst != nil {
		if err := json.Unmarshal(env.Payload, dst); err != nil {
			return 0, false, err
		}
	}
	return env.Revision, true, nil
}

func (f *FileStore) LoadJSON(key string, dst any) (bool, error) {
	_, ok, err := f.LoadVersionedJSON(key, dst)
	return ok, err
}

func (f *FileStore) SaveJSON(key string, val any) error {
	cleanKey, err := validateStoreKey(key)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cur := f.mem[cleanKey]
	next := versionedEnvelope{
		Revision:  cur.Revision + 1,
		UpdatedAt: time.Now().UTC(),
		Payload:   raw,
	}
	f.mem[cleanKey] = next
	return f.writeDiskLocked(cleanKey, next)
}

func (f *FileStore) CompareAndSwapJSON(key string, expectedRev uint64, val any) (uint64, error) {
	cleanKey, err := validateStoreKey(key)
	if err != nil {
		return 0, err
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.mem[cleanKey]
	if !ok && f.dir != "" {
		if diskRaw, err := os.ReadFile(f.kvPath(cleanKey)); err == nil {
			_ = json.Unmarshal(diskRaw, &cur)
		}
	}
	if cur.Revision != expectedRev {
		return cur.Revision, ErrConflict
	}
	next := versionedEnvelope{
		Revision:  expectedRev + 1,
		UpdatedAt: time.Now().UTC(),
		Payload:   raw,
	}
	f.mem[cleanKey] = next
	if err := f.writeDiskLocked(cleanKey, next); err != nil {
		return cur.Revision, err
	}
	return next.Revision, nil
}

func (f *FileStore) writeDiskLocked(cleanKey string, env versionedEnvelope) error {
	if f.dir == "" {
		return nil
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	p := f.kvPath(cleanKey)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (f *FileStore) TryAcquireLease(_ context.Context, leaseName, holderID string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	now := time.Now().UTC()
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.leases[leaseName]
	if ok && rec.HolderID != holderID && now.Before(rec.ExpiresAt) {
		return false, nil
	}
	f.leases[leaseName] = leaseRecord{
		HolderID:  holderID,
		ExpiresAt: now.Add(ttl),
	}
	return true, nil
}

func (f *FileStore) DeleteKey(key string) error {
	cleanKey, err := validateStoreKey(key)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.mem, cleanKey)
	if f.dir != "" {
		if err := os.Remove(f.kvPath(cleanKey)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (f *FileStore) AppendAudit(actor, action, workspace, outcome, reason string, rawJSON []byte) error {
	payload := bytes.TrimSpace(rawJSON)
	if len(payload) == 0 {
		fallback, err := json.Marshal(map[string]string{
			"actor":     actor,
			"action":    action,
			"workspace": workspace,
			"outcome":   outcome,
			"reason":    reason,
		})
		if err != nil {
			return err
		}
		payload = fallback
	}
	cp := json.RawMessage(append([]byte(nil), payload...))
	f.mu.Lock()
	f.auditMem = append(f.auditMem, cp)
	if len(f.auditMem) > 2048 {
		f.auditMem = f.auditMem[len(f.auditMem)-2048:]
	}
	f.mu.Unlock()
	return nil
}

// QueryAudit reads newest-first up to limit JSONL audit records from audit.jsonl
// (falling back to in-memory AppendAudit records when audit.jsonl is not present).
func (f *FileStore) QueryAudit(ctx context.Context, limit int) ([]json.RawMessage, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if limit <= 0 {
		limit = 100
	}
	if f.dir != "" {
		auditPath := filepath.Join(f.dir, "audit.jsonl")
		file, err := os.Open(auditPath)
		if err == nil {
			defer file.Close()
			var lines []json.RawMessage
			sc := bufio.NewScanner(file)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			for sc.Scan() {
				trimmed := bytes.TrimSpace(sc.Bytes())
				if len(trimmed) == 0 {
					continue
				}
				lines = append(lines, json.RawMessage(append([]byte(nil), trimmed...)))
			}
			if err := sc.Err(); err != nil {
				return nil, err
			}
			out := make([]json.RawMessage, 0, minInt(limit, len(lines)))
			for i := len(lines) - 1; i >= 0 && len(out) < limit; i-- {
				out = append(out, lines[i])
			}
			return out, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}

	f.mu.RLock()
	defer f.mu.RUnlock()
	out := make([]json.RawMessage, 0, minInt(limit, len(f.auditMem)))
	for i := len(f.auditMem) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, json.RawMessage(append([]byte(nil), f.auditMem[i]...)))
	}
	return out, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (f *FileStore) Close() error { return nil }
