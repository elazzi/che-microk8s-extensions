// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// LifecycleScript declares a workspace startup or readiness script with optional DAG dependencies.
type LifecycleScript struct {
	Name             string        `yaml:"name" json:"name"`
	Command          string        `yaml:"command" json:"command"`
	DependsOn        []string      `yaml:"depends_on,omitempty" json:"depends_on,omitempty"`
	StartBlocksLogin bool          `yaml:"start_blocks_login,omitempty" json:"start_blocks_login,omitempty"`
	Timeout          time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`
}

// ScriptStatus captures execution state and output of a LifecycleScript.
type ScriptStatus struct {
	Name       string    `json:"name"`
	State      string    `json:"state"` // pending | running | succeeded | failed
	ExitCode   int       `json:"exit_code"`
	Output     string    `json:"output,omitempty"`
	StartedAt  time.Time `json:"started_at,omitempty"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

// ScriptRunner executes workspace scripts in topological DAG order, enforcing cycle
// detection and StartBlocksLogin readiness gating.
type ScriptRunner struct {
	shell   string
	workDir string
	mu      sync.RWMutex
	status  map[string]ScriptStatus
}

// NewScriptRunner creates a DAG ScriptRunner.
func NewScriptRunner(shell, workDir string) *ScriptRunner {
	if strings.TrimSpace(shell) == "" {
		shell = "/bin/sh"
	}
	return &ScriptRunner{
		shell:   shell,
		workDir: workDir,
		status:  make(map[string]ScriptStatus),
	}
}

// RunDAG validates dependencies, topologically sorts scripts, and executes them in order.
func (r *ScriptRunner) RunDAG(ctx context.Context, scripts []LifecycleScript) ([]ScriptStatus, error) {
	ordered, err := topoSortScripts(scripts)
	if err != nil {
		return nil, err
	}

	results := make([]ScriptStatus, 0, len(ordered))
	for _, sc := range ordered {
		st := ScriptStatus{Name: sc.Name, State: "running", StartedAt: time.Now().UTC()}
		r.setStatus(st)

		runCtx := ctx
		var cancel context.CancelFunc
		if sc.Timeout > 0 {
			runCtx, cancel = context.WithTimeout(ctx, sc.Timeout)
		}

		cmd := exec.CommandContext(runCtx, r.shell, "-c", sc.Command)
		if r.workDir != "" {
			cmd.Dir = r.workDir
		}
		var buf bytes.Buffer
		cmd.Stdout = &buf
		cmd.Stderr = &buf

		runErr := cmd.Run()
		if cancel != nil {
			cancel()
		}

		st.FinishedAt = time.Now().UTC()
		st.Output = strings.TrimSpace(buf.String())
		if runErr != nil {
			st.State = "failed"
			st.ExitCode = 1
			if exitErr, ok := runErr.(*exec.ExitError); ok {
				st.ExitCode = exitErr.ExitCode()
			}
			r.setStatus(st)
			results = append(results, st)
			if sc.StartBlocksLogin {
				return results, fmt.Errorf("blocking startup script %q failed (exit %d): %s", sc.Name, st.ExitCode, st.Output)
			}
			continue
		}

		st.State = "succeeded"
		st.ExitCode = 0
		r.setStatus(st)
		results = append(results, st)
	}
	return results, nil
}

func (r *ScriptRunner) setStatus(st ScriptStatus) {
	r.mu.Lock()
	r.status[st.Name] = st
	r.mu.Unlock()
}

// Statuses returns a snapshot of all recorded script statuses.
func (r *ScriptRunner) Statuses() map[string]ScriptStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]ScriptStatus, len(r.status))
	for k, v := range r.status {
		out[k] = v
	}
	return out
}

func topoSortScripts(scripts []LifecycleScript) ([]LifecycleScript, error) {
	byName := make(map[string]LifecycleScript, len(scripts))
	inDeg := make(map[string]int, len(scripts))
	dependents := make(map[string][]string, len(scripts))

	for _, sc := range scripts {
		if strings.TrimSpace(sc.Name) == "" {
			return nil, fmt.Errorf("script name is required")
		}
		if _, dup := byName[sc.Name]; dup {
			return nil, fmt.Errorf("duplicate script name %q", sc.Name)
		}
		byName[sc.Name] = sc
		inDeg[sc.Name] = 0
	}
	for _, sc := range scripts {
		for _, dep := range sc.DependsOn {
			if _, ok := byName[dep]; !ok {
				return nil, fmt.Errorf("script %q depends on unknown script %q", sc.Name, dep)
			}
			dependents[dep] = append(dependents[dep], sc.Name)
			inDeg[sc.Name]++
		}
	}

	queue := make([]string, 0, len(scripts))
	for _, sc := range scripts {
		if inDeg[sc.Name] == 0 {
			queue = append(queue, sc.Name)
		}
	}
	ordered := make([]LifecycleScript, 0, len(scripts))
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		ordered = append(ordered, byName[cur])
		for _, next := range dependents[cur] {
			inDeg[next]--
			if inDeg[next] == 0 {
				queue = append(queue, next)
			}
		}
	}
	if len(ordered) != len(scripts) {
		return nil, fmt.Errorf("cyclic dependency detected in workspace startup scripts")
	}
	return ordered, nil
}

// SystemTelemetry holds host/container CPU, load, memory, and endpoint health metrics.
type SystemTelemetry struct {
	OS            string            `json:"os"`
	Arch          string            `json:"arch"`
	NumCPU        int               `json:"num_cpu"`
	Load1m        float64           `json:"load_1m"`
	MemTotalMiB   uint64            `json:"mem_total_mib"`
	MemAvailMiB   uint64            `json:"mem_avail_mib"`
	EndpointState map[string]string `json:"endpoint_state,omitempty"`
	CollectedAt   time.Time         `json:"collected_at"`
}

// CollectTelemetry reads Linux /proc/loadavg and /proc/meminfo and probes optional local ports.
func CollectTelemetry(probePorts map[string]int) SystemTelemetry {
	t := SystemTelemetry{
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		NumCPU:      runtime.NumCPU(),
		CollectedAt: time.Now().UTC(),
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if v, err := strconv.ParseFloat(fields[0], 64); err == nil {
				t.Load1m = v
			}
		}
	}
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			valKiB, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				continue
			}
			switch fields[0] {
			case "MemTotal:":
				t.MemTotalMiB = valKiB / 1024
			case "MemAvailable:":
				t.MemAvailMiB = valKiB / 1024
			}
		}
	}
	if len(probePorts) > 0 {
		t.EndpointState = make(map[string]string, len(probePorts))
		for name, port := range probePorts {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				t.EndpointState[name] = "healthy"
			} else {
				t.EndpointState[name] = "unhealthy"
			}
		}
	}
	return t
}
