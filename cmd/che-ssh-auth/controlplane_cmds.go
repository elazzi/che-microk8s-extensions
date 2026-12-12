// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

func lifecycleBaseURL(flagVal string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(flagVal), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(os.Getenv("CHE_LIFECYCLE_URL")), "/")
	}
	if base == "" {
		return "", errors.New("--lifecycle-url (or CHE_LIFECYCLE_URL) is required")
	}
	return base, nil
}

func doControlPlaneRequest(client *http.Client, method, targetURL string, body []byte) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if intTok := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN")); intTok != "" {
		req.Header.Set("X-Che-Internal-Token", intTok)
	}
	if apiTok := strings.TrimSpace(os.Getenv("CHE_API_TOKEN")); apiTok != "" {
		req.Header.Set("Authorization", "Bearer "+apiTok)
	}
	return client.Do(req)
}

// runList implements `che-ssh-auth list` (parity with `coder list`).
func runList(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL (or CHE_LIFECYCLE_URL)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := lifecycleBaseURL(*lifecycleURL)
	if err != nil {
		return err
	}
	resp, err := doControlPlaneRequest(&http.Client{Timeout: 5 * time.Second}, http.MethodGet, base+"/v1/workspaces", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	var doc struct {
		Workspaces []struct {
			Workspace         string `json:"workspace"`
			Namespace         string `json:"namespace"`
			Actor             string `json:"actor"`
			ActiveConnections int    `json:"active_connections"`
			Stopped           bool   `json:"stopped"`
			IdleDeadline      string `json:"idle_deadline"`
		} `json:"workspaces"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%-20s %-16s %-24s %-8s %-6s %s\n", "WORKSPACE", "NAMESPACE", "OWNER", "STATE", "SSH", "IDLE_DEADLINE")
	for _, ws := range doc.Workspaces {
		state := "running"
		if ws.Stopped {
			state = "stopped"
		}
		fmt.Fprintf(stdout, "%-20s %-16s %-24s %-8s %-6d %s\n",
			ws.Workspace, ws.Namespace, ws.Actor, state, ws.ActiveConnections, ws.IdleDeadline)
	}
	return nil
}

// runTemplates implements `che-ssh-auth templates <list|push|promote>` (parity with `coder templates`).
func runTemplates(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("templates subcommand required (list, push, promote)")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("templates list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		resp, err := doControlPlaneRequest(client, http.MethodGet, base+"/v1/templates", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var list []struct {
			TemplateName       string   `json:"template_name"`
			Version            string   `json:"version"`
			CopilotPolicy      string   `json:"copilot_policy"`
			AllowedEntraGroups []string `json:"allowed_entra_groups"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%-24s %-12s %-16s %s\n", "TEMPLATE", "ACTIVE_VER", "COPILOT_POLICY", "ENTRA_GROUPS")
		for _, t := range list {
			fmt.Fprintf(stdout, "%-24s %-12s %-16s %s\n",
				t.TemplateName, t.Version, t.CopilotPolicy, strings.Join(t.AllowedEntraGroups, ","))
		}
		return nil

	case "push":
		fs := flag.NewFlagSet("templates push", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		name := fs.String("name", "", "Template name")
		version := fs.String("version", "", "Immutable version (e.g. v1.2.0)")
		groups := fs.String("groups", "", "Comma-separated allowed Entra ID groups")
		copilot := fs.String("copilot-policy", "group-required", "Copilot policy (group-required|allowed|denied)")
		message := fs.String("message", "", "Change message")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		var grpList []string
		for _, g := range strings.Split(*groups, ",") {
			if t := strings.TrimSpace(g); t != "" {
				grpList = append(grpList, t)
			}
		}
		body, _ := json.Marshal(map[string]any{
			"template_name":        strings.TrimSpace(*name),
			"version":              strings.TrimSpace(*version),
			"change_message":       strings.TrimSpace(*message),
			"allowed_entra_groups": grpList,
			"copilot_policy":       strings.TrimSpace(*copilot),
		})
		resp, err := doControlPlaneRequest(client, http.MethodPost, base+"/v1/templates/publish", body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		if resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("publish failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Fprintf(stdout, "Published %s@%s\n", *name, *version)
		return nil

	case "promote":
		fs := flag.NewFlagSet("templates promote", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		name := fs.String("name", "", "Template name")
		version := fs.String("version", "", "Existing immutable version to promote")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]string{
			"template_name": strings.TrimSpace(*name),
			"version":       strings.TrimSpace(*version),
		})
		resp, err := doControlPlaneRequest(client, http.MethodPost, base+"/v1/templates/promote", body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("promote failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Fprintf(stdout, "Promoted %s -> active %s\n", *name, *version)
		return nil

	default:
		return fmt.Errorf("unknown templates subcommand %q (expected list, push, promote)", args[0])
	}
}

// runShares implements `che-ssh-auth shares <list|create|delete>` (parity with `coder port-share`).
func runShares(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("shares subcommand required (list, create, delete)")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("shares list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		resp, err := doControlPlaneRequest(client, http.MethodGet, base+"/v1/shares", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var list []struct {
			ID         string   `json:"id"`
			Workspace  string   `json:"workspace"`
			TargetIP   string   `json:"target_ip"`
			TargetPort int      `json:"target_port"`
			Visibility string   `json:"visibility"`
			Groups     []string `json:"allowed_entra_groups"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%-16s %-16s %-22s %-14s %s\n", "SHARE_ID", "WORKSPACE", "TARGET", "VISIBILITY", "ENTRA_GROUPS")
		for _, s := range list {
			fmt.Fprintf(stdout, "%-16s %-16s %-22s %-14s %s\n",
				s.ID, s.Workspace, fmt.Sprintf("%s:%d", s.TargetIP, s.TargetPort), s.Visibility, strings.Join(s.Groups, ","))
		}
		return nil

	case "create":
		fs := flag.NewFlagSet("shares create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		id := fs.String("id", "", "Share ID")
		workspace := fs.String("workspace", "", "Workspace name")
		owner := fs.String("owner", "", "Workspace owner UPN")
		targetIP := fs.String("target-ip", "127.0.0.1", "Workspace routable pod IPv4")
		targetPort := fs.Int("target-port", 8080, "Target workspace HTTP port")
		visibility := fs.String("visibility", "owner", "Visibility ACL (owner|group|authenticated)")
		groups := fs.String("groups", "", "Comma-separated Entra ID groups (required when visibility=group)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		var grpList []string
		for _, g := range strings.Split(*groups, ",") {
			if t := strings.TrimSpace(g); t != "" {
				grpList = append(grpList, t)
			}
		}
		body, _ := json.Marshal(map[string]any{
			"id":                   strings.TrimSpace(*id),
			"workspace":            strings.TrimSpace(*workspace),
			"owner_upn":            strings.TrimSpace(*owner),
			"target_ip":            strings.TrimSpace(*targetIP),
			"target_port":          *targetPort,
			"visibility":           strings.TrimSpace(*visibility),
			"allowed_entra_groups": grpList,
		})
		resp, err := doControlPlaneRequest(client, http.MethodPost, base+"/v1/shares", body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		if resp.StatusCode != http.StatusCreated {
			return fmt.Errorf("create share failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Fprintf(stdout, "Created share %s -> %s/share/%s/\n", *id, base, *id)
		return nil

	case "delete":
		fs := flag.NewFlagSet("shares delete", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		id := fs.String("id", "", "Share ID to delete")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		resp, err := doControlPlaneRequest(client, http.MethodDelete, base+"/v1/shares?id="+url.QueryEscape(strings.TrimSpace(*id)), nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("delete share failed (HTTP %d)", resp.StatusCode)
		}
		fmt.Fprintf(stdout, "Deleted share %s\n", *id)
		return nil

	default:
		return fmt.Errorf("unknown shares subcommand %q (expected list, create, delete)", args[0])
	}
}

// runLogs implements `che-ssh-auth logs --workspace <ws>` (parity with `coder logs`).
func runLogs(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
	workspace := fs.String("workspace", "", "Workspace name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := lifecycleBaseURL(*lifecycleURL)
	if err != nil {
		return err
	}
	ws := strings.TrimSpace(*workspace)
	if ws == "" {
		return errors.New("--workspace is required")
	}
	resp, err := doControlPlaneRequest(&http.Client{Timeout: 5 * time.Second}, http.MethodGet, base+"/v1/builds/logs?workspace="+url.QueryEscape(ws), nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var entries []struct {
		Timestamp string `json:"timestamp"`
		Stage     string `json:"stage"`
		Level     string `json:"level"`
		Message   string `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return err
	}
	for _, e := range entries {
		fmt.Fprintf(stdout, "%s [%s/%s] %s\n", e.Timestamp, e.Stage, e.Level, e.Message)
	}
	return nil
}

// runQuotas implements `che-ssh-auth quotas <list|set>`.
func runQuotas(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("quotas subcommand required (list, set)")
	}
	client := &http.Client{Timeout: 10 * time.Second}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("quotas list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		resp, err := doControlPlaneRequest(client, http.MethodGet, base+"/v1/quotas", nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		var list []struct {
			EntraGroup    string `json:"entra_group"`
			MaxWorkspaces int    `json:"max_workspaces"`
			MaxCPU        int    `json:"max_cpu"`
			MaxMemoryGiB  int    `json:"max_memory_gib"`
			MaxStorageGiB int    `json:"max_storage_gib"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%-24s %-10s %-8s %-10s %s\n", "ENTRA_GROUP", "MAX_WS", "MAX_CPU", "MAX_RAM", "MAX_POWERSTORE")
		for _, q := range list {
			fmt.Fprintf(stdout, "%-24s %-10d %-8d %-10s %dGi\n",
				q.EntraGroup, q.MaxWorkspaces, q.MaxCPU, fmt.Sprintf("%dGi", q.MaxMemoryGiB), q.MaxStorageGiB)
		}
		return nil

	case "set":
		fs := flag.NewFlagSet("quotas set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
		group := fs.String("group", "", "Azure Entra ID group name or object ID")
		maxWS := fs.Int("max-workspaces", 3, "Max running workspaces per user")
		maxCPU := fs.Int("max-cpu", 16, "Max vCPU per user")
		maxMem := fs.Int("max-memory-gib", 32, "Max RAM GiB per user")
		maxStorage := fs.Int("max-storage-gib", 100, "Max PowerStore PVC GiB per user")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := lifecycleBaseURL(*lifecycleURL)
		if err != nil {
			return err
		}
		body, _ := json.Marshal(map[string]any{
			"entra_group":     strings.TrimSpace(*group),
			"max_workspaces":  *maxWS,
			"max_cpu":         *maxCPU,
			"max_memory_gib":  *maxMem,
			"max_storage_gib": *maxStorage,
		})
		resp, err := doControlPlaneRequest(client, http.MethodPost, base+"/v1/quotas", body)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
			return fmt.Errorf("set quota failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		fmt.Fprintf(stdout, "Updated quota for %s (ws=%d cpu=%d ram=%dGi storage=%dGi)\n", *group, *maxWS, *maxCPU, *maxMem, *maxStorage)
		return nil

	default:
		return fmt.Errorf("unknown quotas subcommand %q (expected list, set)", args[0])
	}
}

// runNotify implements `che-ssh-auth notify test`.
func runNotify(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "test" {
		return errors.New("notify subcommand required (test)")
	}
	fs := flag.NewFlagSet("notify test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
	title := fs.String("title", "CLI Notification Test", "Notification title")
	message := fs.String("message", "Test event triggered from che-ssh-auth", "Notification message")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	base, err := lifecycleBaseURL(*lifecycleURL)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{
		"title":   *title,
		"message": *message,
	})
	resp, err := doControlPlaneRequest(&http.Client{Timeout: 5 * time.Second}, http.MethodPost, base+"/v1/notifications/test", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("notify test failed (HTTP %d)", resp.StatusCode)
	}
	fmt.Fprintln(stdout, "Notification delivered")
	return nil
}

// runInsights implements `che-ssh-auth insights` (parity with Coder Deployment Insights).
func runInsights(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("insights", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lifecycleURL := fs.String("lifecycle-url", "", "che-lifecycle-controller base URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := lifecycleBaseURL(*lifecycleURL)
	if err != nil {
		return err
	}
	resp, err := doControlPlaneRequest(&http.Client{Timeout: 5 * time.Second}, http.MethodGet, base+"/v1/insights/summary", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var sum struct {
		TotalSamples        int     `json:"total_samples"`
		UniqueActiveUsers   int     `json:"unique_active_users"`
		TotalActiveMinutes  float64 `json:"total_active_minutes"`
		WindowsVSCodeShares int     `json:"windows_vscode_sessions"`
		BrowserCheCodeCount int     `json:"browser_che_code_sessions"`
		CopilotSessions     int     `json:"copilot_enterprise_sessions"`
		PrebuildHits        int     `json:"powerstore_prebuild_hits"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sum); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Deployment Insights (samples=%d, unique_users=%d, active_minutes=%.1f)\n",
		sum.TotalSamples, sum.UniqueActiveUsers, sum.TotalActiveMinutes)
	fmt.Fprintf(stdout, "  IDE Mix:   windows-vscode-ssh=%d, browser-che-code=%d\n",
		sum.WindowsVSCodeShares, sum.BrowserCheCodeCount)
	fmt.Fprintf(stdout, "  Enterprise: copilot_sessions=%d, powerstore_prebuild_hits=%d\n",
		sum.CopilotSessions, sum.PrebuildHits)
	return nil
}

// runSSH implements `che-ssh-auth ssh <workspace> [-- command...]` (parity with `coder ssh`).
func runSSH(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sshCfg := fs.String("ssh-config", "", "Optional path to OpenSSH config file (defaults to ~/.ssh/config)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("workspace name is required (usage: che-ssh-auth ssh [--ssh-config path] <workspace> [cmd...])")
	}
	wsOnly := strings.TrimPrefix(rest[0], "che.")
	if err := validateSSHWorkspace(wsOnly); err != nil {
		return err
	}
	hostAlias := "che." + wsOnly
	sshArgs := make([]string, 0, len(rest)+3)
	if strings.TrimSpace(*sshCfg) != "" {
		sshArgs = append(sshArgs, "-F", strings.TrimSpace(*sshCfg))
	}
	sshArgs = append(sshArgs, hostAlias)
	if len(rest) > 1 {
		sshArgs = append(sshArgs, rest[1:]...)
	}
	cmd := exec.Command("ssh", sshArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}
