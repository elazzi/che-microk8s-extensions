// SPDX-License-Identifier: EPL-2.0

package copilotproxy

import (
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// PodIdentity maps a workspace pod IP address to its Eclipse Che workspace and Entra ID actor.
type PodIdentity struct {
	IP        string   `json:"ip"`
	Workspace string   `json:"workspace"`
	Namespace string   `json:"namespace"`
	Actor     string   `json:"actor"`
	Groups    []string `json:"groups,omitempty"`
}

// PodDirectory resolves a client pod IP to workspace & actor metadata for SIEM audit attribution.
type PodDirectory interface {
	Lookup(ip string) (PodIdentity, bool)
}

// MemoryPodDirectory is a thread-safe in-memory PodDirectory with HTTP registration & bulk reload handlers.
type MemoryPodDirectory struct {
	mu   sync.RWMutex
	pods map[string]PodIdentity
}

// NewMemoryPodDirectory constructs an empty MemoryPodDirectory.
func NewMemoryPodDirectory() *MemoryPodDirectory {
	return &MemoryPodDirectory{
		pods: make(map[string]PodIdentity),
	}
}

// Lookup resolves a pod IP to its PodIdentity.
func (d *MemoryPodDirectory) Lookup(ip string) (PodIdentity, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	id, ok := d.pods[strings.TrimSpace(ip)]
	if !ok {
		return PodIdentity{}, false
	}
	if id.Groups != nil {
		id.Groups = append([]string(nil), id.Groups...)
	}
	return id, true
}

// Register adds or updates a single PodIdentity keyed by IP.
func (d *MemoryPodDirectory) Register(id PodIdentity) {
	ip := strings.TrimSpace(id.IP)
	if ip == "" {
		return
	}
	id.IP = ip
	if id.Groups != nil {
		id.Groups = append([]string(nil), id.Groups...)
	}
	d.mu.Lock()
	d.pods[ip] = id
	d.mu.Unlock()
}

// Remove deletes a pod entry by IP.
func (d *MemoryPodDirectory) Remove(ip string) {
	d.mu.Lock()
	delete(d.pods, strings.TrimSpace(ip))
	d.mu.Unlock()
}

// ReplaceAll atomically replaces the entire directory snapshot.
func (d *MemoryPodDirectory) ReplaceAll(list []PodIdentity) {
	next := make(map[string]PodIdentity, len(list))
	for _, id := range list {
		ip := strings.TrimSpace(id.IP)
		if ip == "" {
			continue
		}
		id.IP = ip
		if id.Groups != nil {
			id.Groups = append([]string(nil), id.Groups...)
		}
		next[ip] = id
	}
	d.mu.Lock()
	d.pods = next
	d.mu.Unlock()
}

// List returns all registered PodIdentity entries sorted by IP.
func (d *MemoryPodDirectory) List() []PodIdentity {
	d.mu.RLock()
	out := make([]PodIdentity, 0, len(d.pods))
	for _, id := range d.pods {
		if id.Groups != nil {
			id.Groups = append([]string(nil), id.Groups...)
		}
		out = append(out, id)
	}
	d.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out
}

// HandlePods serves GET/POST/PUT/DELETE /v1/pods for dynamic pod-IP directory synchronization.
func (d *MemoryPodDirectory) HandlePods(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"pods": d.List()})

	case http.MethodPost:
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeProxyJSONError(w, http.StatusBadRequest, "read_error", "failed to read body")
			return
		}
		var id PodIdentity
		if err := json.Unmarshal(body, &id); err != nil || strings.TrimSpace(id.IP) == "" {
			writeProxyJSONError(w, http.StatusBadRequest, "invalid_payload", "expected JSON object with non-empty 'ip'")
			return
		}
		d.Register(id)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(id)

	case http.MethodPut:
		defer r.Body.Close()
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeProxyJSONError(w, http.StatusBadRequest, "read_error", "failed to read body")
			return
		}
		var list []PodIdentity
		if err := json.Unmarshal(body, &list); err != nil {
			var wrapper struct {
				Pods []PodIdentity `json:"pods"`
			}
			if err2 := json.Unmarshal(body, &wrapper); err2 != nil {
				writeProxyJSONError(w, http.StatusBadRequest, "invalid_payload", "expected JSON array or {\"pods\": [...]}")
				return
			}
			list = wrapper.Pods
		}
		d.ReplaceAll(list)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"count": len(list)})

	case http.MethodDelete:
		ip := strings.TrimSpace(r.URL.Query().Get("ip"))
		if ip == "" {
			writeProxyJSONError(w, http.StatusBadRequest, "missing_ip", "query parameter 'ip' is required")
			return
		}
		d.Remove(ip)
		w.WriteHeader(http.StatusNoContent)

	default:
		w.Header().Set("Allow", "GET, POST, PUT, DELETE")
		writeProxyJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	}
}
