// SPDX-License-Identifier: EPL-2.0

package agent

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestScriptRunner_DAGOrderingCycleDetectionAndTelemetry(t *testing.T) {
	dir := t.TempDir()
	runner := NewScriptRunner("/bin/sh", dir)

	// B depends on A; C depends on B -> must execute strictly A -> B -> C.
	scripts := []LifecycleScript{
		{Name: "step-c", DependsOn: []string{"step-b"}, Command: "cat order.log && echo C >> order.log", Timeout: 5 * time.Second},
		{Name: "step-a", Command: "echo A > order.log", StartBlocksLogin: true, Timeout: 5 * time.Second},
		{Name: "step-b", DependsOn: []string{"step-a"}, Command: "echo B >> order.log", Timeout: 5 * time.Second},
	}

	results, err := runner.RunDAG(context.Background(), scripts)
	if err != nil {
		t.Fatalf("RunDAG failed: %v", err)
	}
	if len(results) != 3 || results[0].Name != "step-a" || results[1].Name != "step-b" || results[2].Name != "step-c" {
		t.Fatalf("unexpected DAG execution order: %+v", results)
	}
	if !strings.Contains(results[2].Output, "A") || !strings.Contains(results[2].Output, "B") {
		t.Fatalf("expected step-c to observe step-a and step-b outputs, got %q", results[2].Output)
	}

	// Cycle detection must reject cyclic graphs.
	_, err = runner.RunDAG(context.Background(), []LifecycleScript{
		{Name: "x", DependsOn: []string{"y"}, Command: "true"},
		{Name: "y", DependsOn: []string{"x"}, Command: "true"},
	})
	if err == nil {
		t.Fatalf("expected cycle detection error")
	}

	// Telemetry + endpoint health probe.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	tel := CollectTelemetry(map[string]int{"webapp": port, "dead": 1})
	if tel.NumCPU <= 0 || tel.EndpointState["webapp"] != "healthy" || tel.EndpointState["dead"] != "unhealthy" {
		t.Fatalf("unexpected telemetry: %+v", tel)
	}
}
