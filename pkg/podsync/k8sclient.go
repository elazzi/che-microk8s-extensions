// SPDX-License-Identifier: EPL-2.0

package podsync

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	serviceAccountCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// K8sRESTClient implements ClusterClient over the standard Kubernetes REST API.
type K8sRESTClient struct {
	baseURL     string
	bearerToken string
	httpClient  *http.Client
}

// NewK8sRESTClient constructs a K8sRESTClient targeting baseURL with bearerToken.
func NewK8sRESTClient(baseURL, bearerToken string, httpClient *http.Client) (*K8sRESTClient, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("kubernetes API baseURL is required")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &K8sRESTClient{
		baseURL:     baseURL,
		bearerToken: strings.TrimSpace(bearerToken),
		httpClient:  httpClient,
	}, nil
}

// NewInClusterK8sClient constructs a K8sRESTClient from standard Kubernetes in-cluster env and service account files.
func NewInClusterK8sClient() (*K8sRESTClient, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" || port == "" {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be set")
	}
	tokenBytes, err := os.ReadFile(serviceAccountTokenPath)
	if err != nil {
		return nil, fmt.Errorf("read service account token: %w", err)
	}
	caBytes, err := os.ReadFile(serviceAccountCAPath)
	if err != nil {
		return nil, fmt.Errorf("read service account CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("failed to parse cluster CA certificate")
	}
	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}
	return NewK8sRESTClient(fmt.Sprintf("https://%s:%s", host, port), string(tokenBytes), httpClient)
}

type podListResponse struct {
	Items []K8sPod `json:"items"`
}

// ListDevWorkspacePods lists all Pods carrying the controller.devfile.io/devworkspace_id label.
func (c *K8sRESTClient) ListDevWorkspacePods(ctx context.Context) ([]K8sPod, error) {
	endpoint := fmt.Sprintf("%s/api/v1/pods?labelSelector=%s", c.baseURL, url.QueryEscape(LabelDevWorkspaceID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("list pods returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var list podListResponse
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("decode pod list: %w", err)
	}
	return list.Items, nil
}

// PatchDevWorkspaceAnnotations merge-patches ssh.che.eclipse.org/* annotations onto a DevWorkspace CR.
func (c *K8sRESTClient) PatchDevWorkspaceAnnotations(ctx context.Context, namespace, name string, annotations map[string]string) error {
	endpoint := fmt.Sprintf(
		"%s/apis/workspace.devfile.io/v1alpha2/namespaces/%s/devworkspaces/%s",
		c.baseURL,
		url.PathEscape(namespace),
		url.PathEscape(name),
	)
	patchBody := map[string]any{
		"metadata": map[string]any{
			"annotations": annotations,
		},
	}
	raw, err := json.Marshal(patchBody)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPatch, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/merge-patch+json")
	c.applyAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("patch DevWorkspace %s/%s returned %d: %s", namespace, name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// UpsertHostsConfigMap creates or updates the CoreDNS hosts ConfigMap with a `workspace.hosts` data key.
func (c *K8sRESTClient) UpsertHostsConfigMap(ctx context.Context, namespace, name, hostsContent string) error {
	cm := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      name,
			"namespace": namespace,
			"labels": map[string]string{
				"app.kubernetes.io/part-of":    "che-microk8s-extensions",
				"app.kubernetes.io/managed-by": "che-pod-sync",
			},
		},
		"data": map[string]string{
			"workspace.hosts": hostsContent,
		},
	}
	raw, err := json.Marshal(cm)
	if err != nil {
		return err
	}

	updateURL := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps/%s", c.baseURL, url.PathEscape(namespace), url.PathEscape(name))
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, updateURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c.applyAuth(req)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("PUT ConfigMap %s/%s returned %d: %s", namespace, name, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	createURL := fmt.Sprintf("%s/api/v1/namespaces/%s/configmaps", c.baseURL, url.PathEscape(namespace))
	createReq, err := http.NewRequestWithContext(ctx, http.MethodPost, createURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	createReq.Header.Set("Content-Type", "application/json")
	c.applyAuth(createReq)
	createResp, err := c.httpClient.Do(createReq)
	if err != nil {
		return err
	}
	defer createResp.Body.Close()
	if createResp.StatusCode < 200 || createResp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
		return fmt.Errorf("POST ConfigMap %s/%s returned %d: %s", namespace, name, createResp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *K8sRESTClient) applyAuth(req *http.Request) {
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	req.Header.Set("Accept", "application/json")
}
