// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
)

const workspaceSecretsKVKey = "workspace_secrets"

var validEnvKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

func isReservedEnvKey(k string) bool {
	if strings.HasPrefix(k, "CHE_") || strings.HasPrefix(k, "KUBERNETES_") {
		return true
	}
	switch k {
	case "HOME", "PATH", "USER", "SHELL", "UID", "GID", "LD_PRELOAD", "LD_LIBRARY_PATH":
		return true
	}
	return false
}

func cloneStringMap(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneSecretsStoreMap(src map[string]map[string]string) map[string]map[string]string {
	out := make(map[string]map[string]string, len(src))
	for ws, kv := range src {
		if len(kv) > 0 {
			out[ws] = cloneStringMap(kv)
		}
	}
	return out
}

// secretsAESKey returns a 32-byte AES-256 key derived from cfg.SecretsEncryptionKey,
// falling back to an auto-generated 0600 keyfile alongside stateFile or an ephemeral
// CSPRNG key in memory so zero hardcoded cryptographic key material is ever used.
func (m *Manager) secretsAESKey() []byte {
	if secret := strings.TrimSpace(m.cfg.SecretsEncryptionKey); secret != "" {
		sum := sha256.Sum256([]byte(secret))
		return sum[:]
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.fallbackAESKey) == 32 {
		return m.fallbackAESKey
	}
	if m.stateFile != "" {
		keyPath := filepath.Join(filepath.Dir(m.stateFile), ".ws-secrets.key")
		if raw, err := os.ReadFile(keyPath); err == nil && len(strings.TrimSpace(string(raw))) >= 32 {
			sum := sha256.Sum256([]byte(strings.TrimSpace(string(raw))))
			m.fallbackAESKey = sum[:]
			return m.fallbackAESKey
		}
		var randBuf [32]byte
		if _, err := io.ReadFull(rand.Reader, randBuf[:]); err == nil {
			_ = os.MkdirAll(filepath.Dir(keyPath), 0o700)
			encoded := hex.EncodeToString(randBuf[:])
			if os.WriteFile(keyPath+".tmp", []byte(encoded), 0o600) == nil {
				_ = os.Rename(keyPath+".tmp", keyPath)
			}
			sum := sha256.Sum256([]byte(encoded))
			m.fallbackAESKey = sum[:]
			return m.fallbackAESKey
		}
	}
	buf := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, buf)
	m.fallbackAESKey = buf
	return m.fallbackAESKey
}

func (m *Manager) secretsFallbackFile() string {
	if m.stateFile == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(m.stateFile), "workspace-secrets.json")
}

func (m *Manager) rehydrateSecretsLocked() {
	for wsName, ws := range m.items {
		if ws == nil {
			continue
		}
		if kv, ok := m.secretsCache[wsName]; ok && len(kv) > 0 {
			ws.EncryptedEnv = cloneStringMap(kv)
			ws.EnvSecretKeys = sortedMapKeys(kv)
		} else if len(ws.EncryptedEnv) > 0 {
			ws.EnvSecretKeys = sortedMapKeys(ws.EncryptedEnv)
		}
	}
}

// loadSecretsLocked must be called during initialization (NewManager) or with m.mu held.
func (m *Manager) loadSecretsLocked() {
	if m.secretsCache == nil {
		m.secretsCache = make(map[string]map[string]string)
	}
	if m.cfg.Persister != nil {
		var loaded map[string]map[string]string
		if vp, ok := m.cfg.Persister.(versionedKeyValuePersister); ok {
			if rev, found, err := vp.LoadVersionedJSON(workspaceSecretsKVKey, &loaded); err == nil && found {
				if loaded != nil {
					m.secretsCache = cloneSecretsStoreMap(loaded)
				}
				m.secretsRev = rev
				m.secretsLastSync = time.Now()
				m.rehydrateSecretsLocked()
				return
			}
		} else if ok, err := m.cfg.Persister.LoadJSON(workspaceSecretsKVKey, &loaded); err == nil && ok && loaded != nil {
			m.secretsCache = cloneSecretsStoreMap(loaded)
			m.secretsLastSync = time.Now()
			m.rehydrateSecretsLocked()
			return
		}
	}
	if path := m.secretsFallbackFile(); path != "" {
		if raw, err := os.ReadFile(path); err == nil {
			var loaded map[string]map[string]string
			if json.Unmarshal(raw, &loaded) == nil && loaded != nil {
				m.secretsCache = cloneSecretsStoreMap(loaded)
			}
		}
	}
	m.rehydrateSecretsLocked()
}

func (m *Manager) syncSecretsFromPersister(force bool) {
	vp, ok := m.cfg.Persister.(versionedKeyValuePersister)
	if !ok {
		return
	}
	m.mu.RLock()
	lastRev := m.secretsRev
	recent := !force && !m.secretsLastSync.IsZero() && time.Since(m.secretsLastSync) < 120*time.Millisecond
	m.mu.RUnlock()
	if recent {
		return
	}
	rev, found, err := vp.PeekRevision(workspaceSecretsKVKey)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secretsLastSync = time.Now()
	if !found || (rev == m.secretsRev && rev == lastRev) {
		return
	}
	var loaded map[string]map[string]string
	loadedRev, okLoad, lerr := vp.LoadVersionedJSON(workspaceSecretsKVKey, &loaded)
	if lerr != nil || !okLoad {
		return
	}
	m.secretsCache = cloneSecretsStoreMap(loaded)
	m.secretsRev = loadedRev
	m.rehydrateSecretsLocked()
}

func (m *Manager) persistSecretsMutationLocked(apply func(all map[string]map[string]string)) {
	if m.secretsCache == nil {
		m.secretsCache = make(map[string]map[string]string)
	}
	if apply != nil {
		apply(m.secretsCache)
	}
	if m.cfg.Persister != nil {
		if cp, ok := m.cfg.Persister.(casKeyValuePersister); ok && apply != nil {
			const maxCASAttempts = 5
			saved := false
			for attempt := 0; attempt < maxCASAttempts; attempt++ {
				newRev, err := cp.CompareAndSwapJSON(workspaceSecretsKVKey, m.secretsRev, m.secretsCache)
				if err == nil {
					m.secretsRev = newRev
					m.secretsLastSync = time.Now()
					saved = true
					break
				}
				var fresh map[string]map[string]string
				rev, found, loadErr := cp.LoadVersionedJSON(workspaceSecretsKVKey, &fresh)
				if loadErr != nil {
					break
				}
				if found && fresh != nil {
					m.secretsCache = cloneSecretsStoreMap(fresh)
				} else {
					m.secretsCache = make(map[string]map[string]string)
				}
				m.secretsRev = rev
				apply(m.secretsCache)
			}
			if !saved {
				_ = m.cfg.Persister.SaveJSON(workspaceSecretsKVKey, m.secretsCache)
				if rev, found, err := cp.PeekRevision(workspaceSecretsKVKey); err == nil && found {
					m.secretsRev = rev
					m.secretsLastSync = time.Now()
				}
			}
		} else {
			_ = m.cfg.Persister.SaveJSON(workspaceSecretsKVKey, m.secretsCache)
			if vp, ok := m.cfg.Persister.(versionedKeyValuePersister); ok {
				if rev, found, err := vp.PeekRevision(workspaceSecretsKVKey); err == nil && found {
					m.secretsRev = rev
					m.secretsLastSync = time.Now()
				}
			}
		}
	}
	m.rehydrateSecretsLocked()
	if path := m.secretsFallbackFile(); path != "" && m.cfg.Persister == nil {
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		if raw, err := json.MarshalIndent(m.secretsCache, "", "  "); err == nil {
			tmp := path + ".tmp"
			if os.WriteFile(tmp, raw, 0o600) == nil {
				_ = os.Rename(tmp, path)
			}
		}
	}
}

func (m *Manager) deleteWorkspaceSecretsLocked(wsName string) {
	name := strings.ToLower(strings.TrimSpace(wsName))
	if name == "" {
		return
	}
	if _, exists := m.secretsCache[name]; !exists && m.cfg.Persister == nil {
		return
	}
	m.persistSecretsMutationLocked(func(all map[string]map[string]string) {
		delete(all, name)
	})
}

func encryptSecretValue(key []byte, plaintext string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ct), nil
}

func decryptSecretValue(key []byte, encoded string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	ns := gcm.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	pt, err := gcm.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// SetEnvSecrets encrypts (AES-256-GCM) and persists per-workspace environment variables.
// Only key names are surfaced in API responses; plaintext and ciphertext values are never exposed on /v1/ws.
func (m *Manager) SetEnvSecrets(rawName string, kv map[string]string, actor string, isAdmin bool) ([]string, error) {
	m.syncFromPersister(true)
	m.syncSecretsFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	ws, ok := m.Get(name)
	if !ok || ws == nil {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
		return nil, ErrForbidden
	}
	if len(kv) == 0 {
		return nil, errors.New("at least one env secret key/value is required")
	}
	aesKey := m.secretsAESKey()
	encUpdates := make(map[string]string, len(kv))
	for rawK, v := range kv {
		k := strings.ToUpper(strings.TrimSpace(rawK))
		if !validEnvKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid env key %q: must match ^[A-Z][A-Z0-9_]{0,63}$", rawK)
		}
		if isReservedEnvKey(k) {
			return nil, fmt.Errorf("env key %q is reserved by the platform", k)
		}
		if len(v) > 8192 {
			return nil, fmt.Errorf("env value for %q exceeds 8 KiB limit", k)
		}
		ct, err := encryptSecretValue(aesKey, v)
		if err != nil {
			return nil, err
		}
		encUpdates[k] = ct
	}

	var keys []string
	m.mu.Lock()
	m.persistSecretsMutationLocked(func(all map[string]map[string]string) {
		if all[name] == nil {
			all[name] = make(map[string]string, len(encUpdates))
		}
		for k, ct := range encUpdates {
			all[name][k] = ct
		}
		keys = sortedMapKeys(all[name])
	})
	m.persistMutationLocked(func(items map[string]*Workspace) {
		if cur, exists := items[name]; exists && cur != nil {
			cur.EnvSecretKeys = append([]string(nil), keys...)
		}
	})
	m.mu.Unlock()
	m.recordAudit("workspace.secrets.updated", actor, name, "allowed", fmt.Sprintf("keys=%s", strings.Join(keys, ",")))
	return keys, nil
}

// DeleteEnvSecret removes a single encrypted env var key from a workspace.
func (m *Manager) DeleteEnvSecret(rawName, rawKey, actor string, isAdmin bool) ([]string, error) {
	m.syncFromPersister(true)
	m.syncSecretsFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	ws, ok := m.Get(name)
	if !ok || ws == nil {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
		return nil, ErrForbidden
	}
	k := strings.ToUpper(strings.TrimSpace(rawKey))
	var keys []string
	m.mu.Lock()
	m.persistSecretsMutationLocked(func(all map[string]map[string]string) {
		if curKV := all[name]; curKV != nil {
			delete(curKV, k)
			if len(curKV) == 0 {
				delete(all, name)
				keys = nil
			} else {
				keys = sortedMapKeys(curKV)
			}
		}
	})
	m.persistMutationLocked(func(items map[string]*Workspace) {
		if cur, exists := items[name]; exists && cur != nil {
			cur.EnvSecretKeys = append([]string(nil), keys...)
		}
	})
	m.mu.Unlock()
	m.recordAudit("workspace.secrets.deleted", actor, name, "allowed", "key="+k)
	return keys, nil
}

// ListEnvSecretKeys returns only the sorted secret key names (never values) for a workspace.
func (m *Manager) ListEnvSecretKeys(rawName, actor string, isAdmin bool) ([]string, error) {
	m.syncSecretsFromPersister(false)
	name := strings.ToLower(strings.TrimSpace(rawName))
	ws, ok := m.Get(name)
	if !ok || ws == nil {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
		return nil, ErrForbidden
	}
	m.mu.RLock()
	cached := sortedMapKeys(m.secretsCache[name])
	m.mu.RUnlock()
	if len(cached) > 0 {
		return cached, nil
	}
	if len(ws.EnvSecretKeys) > 0 {
		return append([]string(nil), ws.EnvSecretKeys...), nil
	}
	return sortedMapKeys(ws.EncryptedEnv), nil
}

func (m *Manager) decryptedEnvForWorkspace(ws *Workspace) map[string]string {
	if ws == nil {
		return nil
	}
	m.syncSecretsFromPersister(true)
	m.mu.RLock()
	enc := cloneStringMap(m.secretsCache[ws.Name])
	m.mu.RUnlock()
	if len(enc) == 0 {
		enc = ws.EncryptedEnv
	}
	if len(enc) == 0 {
		return nil
	}
	aesKey := m.secretsAESKey()
	out := make(map[string]string, len(enc))
	for k, ct := range enc {
		if isReservedEnvKey(k) {
			continue
		}
		if pt, err := decryptSecretValue(aesKey, ct); err == nil {
			out[k] = pt
		}
	}
	return out
}

func sortedMapKeys(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// UpgradeTemplate updates a workspace to the latest active version of its template
// (recreating the pod on the new container image while retaining its dedicated PVC).
func (m *Manager) UpgradeTemplate(ctx context.Context, rawName, actor string, groups []string, isAdmin bool) (*Workspace, error) {
	m.syncFromPersister(true)
	name := strings.ToLower(strings.TrimSpace(rawName))
	ws, ok := m.Get(name)
	if !ok || ws == nil {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, name)
	}
	if !canAccessWorkspace(actor, ws.OwnerUPN, isAdmin) {
		return nil, ErrForbidden
	}
	if m.cfg.Templates == nil || strings.TrimSpace(ws.TemplateName) == "" {
		return nil, errors.New("workspace has no managed template to upgrade")
	}
	tv, found := m.cfg.Templates.Active(ws.TemplateName)
	if !found {
		return nil, fmt.Errorf("active template %q not found", ws.TemplateName)
	}
	newImg := strings.TrimSpace(tv.ContainerImage)
	if newImg == "" {
		newImg = strings.TrimSpace(m.cfg.WorkspaceImage)
	}
	if err := m.checkImageAllowed(newImg); err != nil {
		return nil, err
	}
	oldVer := ws.TemplateVersion
	wasRunning := strings.EqualFold(ws.Status, "running")

	m.mu.Lock()
	m.persistMutationLocked(func(items map[string]*Workspace) {
		if cur, exists := items[name]; exists && cur != nil {
			cur.TemplateVersion = tv.Version
			cur.ContainerImage = newImg
			cur.PostStartScript = strings.TrimSpace(tv.PostStartScript)
		}
	})
	m.mu.Unlock()

	if wasRunning && m.cfg.K8sStorage != nil {
		if ctx == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
		}
		_ = m.cfg.K8sStorage.StopWorkspacePodKeepPVC(ctx, ws.Namespace, name)
		_, _ = m.startWithRole(name, actor, groups, isAdmin)
	}
	updated, _ := m.Get(name)
	if m.cfg.BuildLogs != nil && updated != nil {
		m.cfg.BuildLogs.Append(buildlog.Entry{
			Workspace: name, Namespace: updated.Namespace, Stage: "upgrade", Level: "info",
			Message: fmt.Sprintf("Upgraded template %s from %s to %s (image=%s, dedicated PVC retained)", updated.TemplateName, oldVer, tv.Version, newImg),
		})
	}
	m.recordAudit("workspace.template.upgraded", actor, name, "allowed", fmt.Sprintf("template=%s %s->%s", ws.TemplateName, oldVer, tv.Version))
	m.notifyChange("workspace.template.upgraded", updated)
	return updated, nil
}

// Clone provisions a new canonical workspace copying template, preset, resources, dotfiles,
// encrypted env secrets, and (in local-process mode) project files or (in K8s mode) source PVC.
func (m *Manager) Clone(ctx context.Context, rawSrcName, newCustomName, actor string, groups []string, isAdmin bool) (*Workspace, error) {
	srcName := strings.ToLower(strings.TrimSpace(rawSrcName))
	src, ok := m.Get(srcName)
	if !ok || src == nil {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, srcName)
	}
	if !canAccessWorkspace(actor, src.OwnerUPN, isAdmin) {
		return nil, ErrForbidden
	}
	if strings.TrimSpace(newCustomName) == "" {
		newCustomName = "clone"
	}
	created, err := m.Create(CreateRequest{
		Name:           newCustomName,
		TemplateName:   src.TemplateName,
		Preset:         src.Preset,
		DotfilesRepo:   src.DotfilesRepo,
		CPU:            src.CPU,
		MemoryGiB:      src.MemoryGiB,
		StorageGiB:     src.StorageGiB,
		SourcePVCName:  src.PVCName,
		InitialSecrets: m.decryptedEnvForWorkspace(src),
	}, actor, groups)
	if err != nil {
		return nil, err
	}
	// In local-process mode, copy existing project files from source WorkDir to cloned WorkDir.
	if m.cfg.WorkspacesRoot != "" && isConfinedWorkDir(src.WorkDir, m.cfg.WorkspacesRoot) && isConfinedWorkDir(created.WorkDir, m.cfg.WorkspacesRoot) {
		_ = copyDirContents(src.WorkDir, created.WorkDir)
	}
	m.recordAudit("workspace.cloned", actor, created.Name, "allowed", "source="+src.Name)
	return created, nil
}

func copyDirContents(srcDir, dstDir string) error {
	return filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || path == srcDir {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		in, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
		if err != nil {
			return nil
		}
		defer out.Close()
		_, _ = io.Copy(out, io.LimitReader(in, 32<<20))
		return nil
	})
}

// CheckPodHealthAndAlert inspects all running workspaces and invokes cfg.OnPodAlert
// whenever a pod reports OOMKilled or CrashLoopBackOff (restarts >= 3), deduplicated per restart count.
func (m *Manager) CheckPodHealthAndAlert(ctx context.Context) int {
	if m.cfg.K8sStorage == nil || m.cfg.OnPodAlert == nil {
		return 0
	}
	inspector, ok := m.cfg.K8sStorage.(K8sPodHealthInspector)
	if !ok {
		return 0
	}
	alerted := 0
	for _, ws := range m.List() {
		if !strings.EqualFold(ws.Status, "running") {
			continue
		}
		h, err := inspector.GetWorkspacePodHealth(ctx, ws.Namespace, ws.Name)
		if err != nil {
			continue
		}
		if !h.OOMKilled && h.RestartCount < 3 {
			continue
		}
		key := fmt.Sprintf("%s:%d:%v", ws.Name, h.RestartCount, h.OOMKilled)
		m.mu.Lock()
		if m.alertedPods == nil {
			m.alertedPods = make(map[string]bool)
		}
		already := m.alertedPods[key]
		if !already {
			m.alertedPods[key] = true
		}
		m.mu.Unlock()
		if !already {
			wsCopy := ws
			m.cfg.OnPodAlert(&wsCopy, h)
			m.recordAudit("workspace.pod.health_alert", ws.OwnerUPN, ws.Name, "warning", fmt.Sprintf("oom=%v restarts=%d reason=%s", h.OOMKilled, h.RestartCount, h.Reason))
			alerted++
		}
	}
	return alerted
}
