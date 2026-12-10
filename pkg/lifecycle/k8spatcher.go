// SPDX-License-Identifier: EPL-2.0

package lifecycle

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// AnnotationStoppedBy is the standard DevWorkspace annotation recording why a workspace was stopped.
	AnnotationStoppedBy = "controller.devfile.io/stopped-by"
	// AnnotationStartedBy records why the lifecycle controller started a workspace.
	AnnotationStartedBy = "controller.devfile.io/started-by"

	inClusterTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	inClusterCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// WorkspacePatcher abstracts DevWorkspace start/stop state mutations against Kubernetes.
type WorkspacePatcher interface {
	StopWorkspace(ctx context.Context, namespace, name, reason string) error
	StartWorkspace(ctx context.Context, namespace, name, reason string) error
}

// K8sWorkspacePatcher invokes the Kubernetes API server directly using
// application/merge-patch+json against workspace.devfile.io/v1alpha2 DevWorkspaces.
type K8sWorkspacePatcher struct {
	baseURL     string
	bearerToken string
	tokenFile   string
	client      *http.Client
}

// NewK8sWorkspacePatcher constructs a K8sWorkspacePatcher targeting an explicit API server URL.
func NewK8sWorkspacePatcher(baseURL, bearerToken string, client *http.Client) (*K8sWorkspacePatcher, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, fmt.Errorf("kubernetes API baseURL must not be empty")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &K8sWorkspacePatcher{
		baseURL:     trimmed,
		bearerToken: strings.TrimSpace(bearerToken),
		client:      client,
	}, nil
}

// NewInClusterK8sPatcher builds a K8sWorkspacePatcher from standard Kubernetes
// ServiceAccount environment variables and projected token/CA files.
func NewInClusterK8sPatcher() (*K8sWorkspacePatcher, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return nil, fmt.Errorf("in-cluster Kubernetes environment variables KUBERNETES_SERVICE_HOST/KUBERNETES_SERVICE_PORT are not set")
	}

	caPEM, err := os.ReadFile(inClusterCAPath)
	if err != nil {
		return nil, fmt.Errorf("read in-cluster CA %q: %w", inClusterCAPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse in-cluster CA certificate %q", inClusterCAPath)
	}

	// Verify token file is readable at startup; re-read per request for projected token rotation.
	if _, err := os.ReadFile(inClusterTokenPath); err != nil {
		return nil, fmt.Errorf("read in-cluster ServiceAccount token %q: %w", inClusterTokenPath, err)
	}

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	return &K8sWorkspacePatcher{
		baseURL:   "https://" + net.JoinHostPort(host, port),
		tokenFile: inClusterTokenPath,
		client:    client,
	}, nil
}

// StopWorkspace patches DevWorkspace.spec.started = false and sets
// metadata.annotations["controller.devfile.io/stopped-by"] = reason.
func (p *K8sWorkspacePatcher) StopWorkspace(ctx context.Context, namespace, name, reason string) error {
	if reason == "" {
		reason = "inactivity"
	}
	patch := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				AnnotationStoppedBy: reason,
			},
		},
		"spec": map[string]any{
			"started": false,
		},
	}
	return p.mergePatch(ctx, namespace, name, patch)
}

// StartWorkspace patches DevWorkspace.spec.started = true and annotates
// metadata.annotations["controller.devfile.io/started-by"] = reason.
func (p *K8sWorkspacePatcher) StartWorkspace(ctx context.Context, namespace, name, reason string) error {
	if reason == "" {
		reason = "autostart-schedule"
	}
	patch := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				AnnotationStartedBy: reason,
			},
		},
		"spec": map[string]any{
			"started": true,
		},
	}
	return p.mergePatch(ctx, namespace, name, patch)
}

func (p *K8sWorkspacePatcher) mergePatch(ctx context.Context, namespace, name string, payload map[string]any) error {
	if strings.TrimSpace(namespace) == "" || strings.TrimSpace(name) == "" {
		return fmt.Errorf("namespace and workspace name are required")
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal devworkspace merge patch: %w", err)
	}

	endpoint := fmt.Sprintf(
		"%s/apis/workspace.devfile.io/v1alpha2/namespaces/%s/devworkspaces/%s",
		p.baseURL,
		url.PathEscape(namespace),
		url.PathEscape(name),
	)

	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create patch request: %w", err)
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	req.Header.Set("Accept", "application/json")

	token := p.bearerToken
	if p.tokenFile != "" {
		raw, err := os.ReadFile(p.tokenFile)
		if err != nil {
			return fmt.Errorf("read service account token: %w", err)
		}
		token = strings.TrimSpace(string(raw))
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("execute devworkspace patch %s/%s: %w", namespace, name, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("kubernetes API patch %s/%s returned HTTP %d: %s", namespace, name, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return nil
}

// DryRunPatcher logs StopWorkspace/StartWorkspace calls without modifying a cluster.
type DryRunPatcher struct {
	Logger *log.Logger
}

// StopWorkspace logs a dry-run stop action.
func (d *DryRunPatcher) StopWorkspace(_ context.Context, namespace, name, reason string) error {
	l := d.Logger
	if l == nil {
		l = log.Default()
	}
	l.Printf("[dry-run] StopWorkspace %s/%s (stopped-by=%s)", namespace, name, reason)
	return nil
}

// StartWorkspace logs a dry-run start action.
func (d *DryRunPatcher) StartWorkspace(_ context.Context, namespace, name, reason string) error {
	l := d.Logger
	if l == nil {
		l = log.Default()
	}
	l.Printf("[dry-run] StartWorkspace %s/%s (started-by=%s)", namespace, name, reason)
	return nil
}
