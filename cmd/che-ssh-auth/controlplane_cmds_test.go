// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/elazzi/che-microk8s-extensions/pkg/buildlog"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/notify"
	"github.com/elazzi/che-microk8s-extensions/pkg/portshare"
	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
	"github.com/elazzi/che-microk8s-extensions/pkg/templates"
)

func TestCLI_ControlPlaneTemplatesSharesListAndLogs(t *testing.T) {
	ctrl, err := lifecycle.NewController(lifecycle.Config{Patcher: &lifecycle.DryRunPatcher{}})
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}
	_, _ = ctrl.RecordActivity(lifecycle.ActivityHeartbeat{
		Workspace: "ws-java",
		Namespace: "alice-che",
		Actor:     "alice@corp.example",
	})
	tplReg := templates.NewRegistry(nil)
	shares := portshare.NewManager(nil, nil)
	logs := buildlog.NewStore(100, nil)
	quotaMgr := quotas.NewManager(quotas.GroupQuota{})
	notifier := notify.NewDispatcher("", nil)
	_, _ = logs.Append(buildlog.Entry{Workspace: "ws-java", Stage: "prebuild", Message: "PowerStore thin clone ready"})

	mux := http.NewServeMux()
	mux.Handle("/v1/templates", tplReg.HTTPHandler())
	mux.Handle("/v1/templates/", tplReg.HTTPHandler())
	mux.Handle("/v1/shares", shares.HTTPHandler())
	mux.Handle("/v1/builds/", logs.HTTPHandler())
	mux.Handle("/v1/quotas", quotaMgr.HTTPHandler())
	mux.Handle("/v1/notifications/", notifier.HTTPHandler())
	mux.Handle("/", ctrl.HTTPHandler())

	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. list workspaces
	var out, errBuf bytes.Buffer
	if err := run([]string{"list", "--lifecycle-url", srv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !strings.Contains(out.String(), "ws-java") || !strings.Contains(out.String(), "alice@corp.example") {
		t.Fatalf("unexpected list output:\n%s", out.String())
	}

	// 2. templates push + list
	out.Reset()
	if err := run([]string{"templates", "push", "--lifecycle-url", srv.URL, "--name", "java-21", "--version", "v1.0.0", "--groups", "grp-backend"}, &out, &errBuf); err != nil {
		t.Fatalf("templates push failed: %v", err)
	}
	out.Reset()
	if err := run([]string{"templates", "list", "--lifecycle-url", srv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("templates list failed: %v", err)
	}
	if !strings.Contains(out.String(), "java-21") || !strings.Contains(out.String(), "v1.0.0") {
		t.Fatalf("unexpected templates list:\n%s", out.String())
	}

	// 3. shares create + list + delete
	out.Reset()
	if err := run([]string{"shares", "create", "--lifecycle-url", srv.URL, "--id", "web-8080", "--workspace", "ws-java", "--owner", "alice@corp.example", "--target-port", "8080", "--visibility", "group", "--groups", "grp-backend"}, &out, &errBuf); err != nil {
		t.Fatalf("shares create failed: %v", err)
	}
	out.Reset()
	if err := run([]string{"shares", "list", "--lifecycle-url", srv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("shares list failed: %v", err)
	}
	if !strings.Contains(out.String(), "web-8080") || !strings.Contains(out.String(), "grp-backend") {
		t.Fatalf("unexpected shares list:\n%s", out.String())
	}
	if err := run([]string{"shares", "delete", "--lifecycle-url", srv.URL, "--id", "web-8080"}, &out, &errBuf); err != nil {
		t.Fatalf("shares delete failed: %v", err)
	}

	// 4. logs
	out.Reset()
	if err := run([]string{"logs", "--lifecycle-url", srv.URL, "--workspace", "ws-java"}, &out, &errBuf); err != nil {
		t.Fatalf("logs failed: %v", err)
	}
	if !strings.Contains(out.String(), "PowerStore thin clone ready") {
		t.Fatalf("unexpected logs output:\n%s", out.String())
	}

	// 5. quotas set/list + notify test
	out.Reset()
	if err := run([]string{"quotas", "set", "--lifecycle-url", srv.URL, "--group", "grp-backend", "--max-workspaces", "4", "--max-cpu", "32"}, &out, &errBuf); err != nil {
		t.Fatalf("quotas set failed: %v", err)
	}
	out.Reset()
	if err := run([]string{"quotas", "list", "--lifecycle-url", srv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("quotas list failed: %v", err)
	}
	if !strings.Contains(out.String(), "grp-backend") || !strings.Contains(out.String(), "32") {
		t.Fatalf("unexpected quotas list:\n%s", out.String())
	}
	out.Reset()
	if err := run([]string{"notify", "test", "--lifecycle-url", srv.URL}, &out, &errBuf); err != nil {
		t.Fatalf("notify test failed: %v", err)
	}
}
