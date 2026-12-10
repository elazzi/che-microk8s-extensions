// SPDX-License-Identifier: EPL-2.0

package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Registry is a minimal, zero-dependency Prometheus text exposition format registry
// (text/plain; version=0.0.4) for Eclipse Che MicroK8s extension services.
type Registry struct {
	mu       sync.RWMutex
	counters map[string]uint64
	gauges   map[string]float64
	help     map[string]string
	types    map[string]string
}

// NewRegistry constructs an empty Prometheus metrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		counters: make(map[string]uint64),
		gauges:   make(map[string]float64),
		help:     make(map[string]string),
		types:    make(map[string]string),
	}
}

// RegisterHelp attaches HELP and TYPE metadata for a metric name.
func (r *Registry) RegisterHelp(name, metricType, help string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.types[name] = metricType
	r.help[name] = help
}

// IncCounter increments a labeled counter by 1.
func (r *Registry) IncCounter(name string, labels map[string]string) {
	r.AddCounter(name, labels, 1)
}

// AddCounter increments a labeled counter by delta.
func (r *Registry) AddCounter(name string, labels map[string]string, delta uint64) {
	key := formatSeries(name, labels)
	r.mu.Lock()
	r.counters[key] += delta
	if _, ok := r.types[name]; !ok {
		r.types[name] = "counter"
	}
	r.mu.Unlock()
}

// SetGauge sets a labeled gauge value.
func (r *Registry) SetGauge(name string, labels map[string]string, val float64) {
	key := formatSeries(name, labels)
	r.mu.Lock()
	r.gauges[key] = val
	if _, ok := r.types[name]; !ok {
		r.types[name] = "gauge"
	}
	r.mu.Unlock()
}

// Render returns all registered metrics in deterministic Prometheus exposition format.
func (r *Registry) Render() string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	names := make(map[string]struct{})
	for k := range r.types {
		names[k] = struct{}{}
	}
	sortedNames := make([]string, 0, len(names))
	for n := range names {
		sortedNames = append(sortedNames, n)
	}
	sort.Strings(sortedNames)

	counterKeys := make([]string, 0, len(r.counters))
	for k := range r.counters {
		counterKeys = append(counterKeys, k)
	}
	sort.Strings(counterKeys)

	gaugeKeys := make([]string, 0, len(r.gauges))
	for k := range r.gauges {
		gaugeKeys = append(gaugeKeys, k)
	}
	sort.Strings(gaugeKeys)

	var b strings.Builder
	for _, name := range sortedNames {
		if h := r.help[name]; h != "" {
			fmt.Fprintf(&b, "# HELP %s %s\n", name, h)
		}
		if t := r.types[name]; t != "" {
			fmt.Fprintf(&b, "# TYPE %s %s\n", name, t)
		}
		for _, k := range counterKeys {
			if seriesMetricName(k) == name {
				fmt.Fprintf(&b, "%s %d\n", k, r.counters[k])
			}
		}
		for _, k := range gaugeKeys {
			if seriesMetricName(k) == name {
				fmt.Fprintf(&b, "%s %g\n", k, r.gauges[k])
			}
		}
	}
	return b.String()
}

// ServeHTTP writes the Prometheus exposition payload.
func (r *Registry) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(r.Render()))
}

func formatSeries(name string, labels map[string]string) string {
	if len(labels) == 0 {
		return name
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(labels[k])
		parts = append(parts, fmt.Sprintf(`%s="%s"`, k, escaped))
	}
	return fmt.Sprintf("%s{%s}", name, strings.Join(parts, ","))
}

func seriesMetricName(series string) string {
	if idx := strings.IndexByte(series, '{'); idx >= 0 {
		return series[:idx]
	}
	return series
}
