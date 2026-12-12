// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
)

var nonDNSLabelRe = regexp.MustCompile(`[^a-z0-9-]+`)

// UserNamespaceForUPN deterministically maps a corporate UPN (e.g. "ubuntu@corp.internal")
// to a dedicated per-user Kubernetes namespace ("ubuntu-corp-internal-che"), matching
// CheCluster defaultNamespace.template: <username>-che.
func UserNamespaceForUPN(upn string) string {
	clean := strings.ToLower(strings.TrimSpace(upn))
	clean = nonDNSLabelRe.ReplaceAllString(clean, "-")
	clean = strings.Trim(clean, "-")
	if clean == "" {
		clean = "developer"
	}
	if len(clean) > 55 {
		clean = strings.Trim(clean[:55], "-")
	}
	return clean + "-che"
}

// K8sVolumeSpec describes a dedicated per-workspace Kubernetes PVC + Pod + per-user ResourceQuota.
type K8sVolumeSpec struct {
	Namespace      string
	OwnerUPN       string
	Workspace      string
	PVCName        string
	StorageClass   string
	StorageGiB     int
	CPU            int
	MemoryGiB      int
	ContainerImage string
	EffectiveQuota quotas.GroupQuota
}

// K8sStorageProvisioner provisions per-user Kubernetes Namespaces, ResourceQuotas,
// dedicated per-workspace ReadWriteOnce PersistentVolumeClaims, and isolated non-root Pods.
type K8sStorageProvisioner interface {
	EnsureWorkspaceVolumeAndPod(ctx context.Context, spec K8sVolumeSpec) error
	StopWorkspacePodKeepPVC(ctx context.Context, namespace, workspace string) error
	DeleteWorkspacePodAndPVC(ctx context.Context, namespace, workspace, pvcName string) error
}

// HTTPK8sStorageProvisioner talks directly to the Kubernetes REST API using zero external Go deps.
type HTTPK8sStorageProvisioner struct {
	baseURL     string
	bearerToken string
	client      *http.Client
}

// NewHTTPK8sStorageProvisioner creates a Kubernetes REST storage provisioner.
func NewHTTPK8sStorageProvisioner(baseURL, bearerToken string, insecureSkipTLSVerify bool, caFile string) (*HTTPK8sStorageProvisioner, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, fmt.Errorf("kubernetes API URL is required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if insecureSkipTLSVerify {
		tlsCfg.InsecureSkipVerify = true
	} else if strings.TrimSpace(caFile) != "" {
		caPEM, err := os.ReadFile(strings.TrimSpace(caFile))
		if err != nil {
			return nil, fmt.Errorf("read kube CA %q: %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("invalid PEM in kube CA %q", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	return &HTTPK8sStorageProvisioner{
		baseURL:     trimmed,
		bearerToken: strings.TrimSpace(bearerToken),
		client: &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
		},
	}, nil
}

func (p *HTTPK8sStorageProvisioner) doJSON(ctx context.Context, method, path, contentType string, payload any) (int, []byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, body)
	if err != nil {
		return 0, nil, err
	}
	if p.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+p.bearerToken)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	} else if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, nil
}

// EnsureWorkspaceVolumeAndPod guarantees:
//  1. Per-user Namespace <user>-che (PodSecurity=restricted)
//  2. Per-user Kubernetes ResourceQuota ("user-storage-quota") enforcing MaxStorageGiB & MaxWorkspaces PVCs
//  3. Dedicated per-workspace ReadWriteOnce PersistentVolumeClaim (ws-<name>-pvc)
//  4. Isolated non-root Pod (ws-<name>) mounting ws-<name>-pvc at /projects
func (p *HTTPK8sStorageProvisioner) EnsureWorkspaceVolumeAndPod(ctx context.Context, spec K8sVolumeSpec) error {
	if spec.Namespace == "" {
		spec.Namespace = UserNamespaceForUPN(spec.OwnerUPN)
	}
	if spec.PVCName == "" {
		spec.PVCName = "ws-" + spec.Workspace + "-pvc"
	}
	if spec.ContainerImage == "" {
		spec.ContainerImage = "busybox:1.36"
	}

	// 1. Ensure per-user Namespace (<user>-che) with PodSecurity=restricted
	nsDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name": spec.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by":         "che-microk8s-extensions",
				"pod-security.kubernetes.io/enforce":   "restricted",
				"pod-security.kubernetes.io/warn":      "restricted",
			},
			"annotations": map[string]string{
				"che.microk8s.io/owner-upn": spec.OwnerUPN,
			},
		},
	}
	code, raw, err := p.doJSON(ctx, http.MethodPost, "/api/v1/namespaces", "", nsDoc)
	if err != nil {
		return fmt.Errorf("ensure namespace %s: %w", spec.Namespace, err)
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
		return fmt.Errorf("ensure namespace %s: HTTP %d: %s", spec.Namespace, code, string(raw))
	}

	// 2. Upsert per-user Kubernetes ResourceQuota ("user-storage-quota") inside <user>-che
	maxStor := spec.EffectiveQuota.MaxStorageGiB
	if maxStor <= 0 {
		maxStor = 100
	}
	maxWS := spec.EffectiveQuota.MaxWorkspaces
	if maxWS <= 0 {
		maxWS = 3
	}
	maxCPU := spec.EffectiveQuota.MaxCPU
	if maxCPU <= 0 {
		maxCPU = 16
	}
	maxMem := spec.EffectiveQuota.MaxMemoryGiB
	if maxMem <= 0 {
		maxMem = 32
	}
	rqDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ResourceQuota",
		"metadata": map[string]any{
			"name":      "user-storage-quota",
			"namespace": spec.Namespace,
			"annotations": map[string]string{
				"che.microk8s.io/owner-upn":    spec.OwnerUPN,
				"che.microk8s.io/quota-source": spec.EffectiveQuota.EntraGroup,
			},
		},
		"spec": map[string]any{
			"hard": map[string]string{
				"requests.storage":       fmt.Sprintf("%dGi", maxStor),
				"persistentvolumeclaims": strconv.Itoa(maxWS),
				"limits.cpu":             strconv.Itoa(maxCPU),
				"limits.memory":          fmt.Sprintf("%dGi", maxMem),
			},
		},
	}
	rqPath := fmt.Sprintf("/api/v1/namespaces/%s/resourcequotas", spec.Namespace)
	code, raw, err = p.doJSON(ctx, http.MethodPost, rqPath, "", rqDoc)
	if err != nil {
		return fmt.Errorf("create ResourceQuota in %s: %w", spec.Namespace, err)
	}
	if code == http.StatusConflict {
		code, raw, err = p.doJSON(ctx, http.MethodPatch, rqPath+"/user-storage-quota", "application/merge-patch+json", rqDoc)
		if err != nil {
			return fmt.Errorf("update ResourceQuota in %s: %w", spec.Namespace, err)
		}
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return fmt.Errorf("upsert ResourceQuota in %s: HTTP %d: %s", spec.Namespace, code, string(raw))
	}

	// 3. Ensure dedicated per-workspace ReadWriteOnce PersistentVolumeClaim (ws-<name>-pvc)
	pvcSpec := map[string]any{
		"accessModes": []string{"ReadWriteOnce"},
		"resources": map[string]any{
			"requests": map[string]string{
				"storage": fmt.Sprintf("%dGi", spec.StorageGiB),
			},
		},
	}
	if strings.TrimSpace(spec.StorageClass) != "" {
		pvcSpec["storageClassName"] = strings.TrimSpace(spec.StorageClass)
	}
	pvcDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":      spec.PVCName,
			"namespace": spec.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "che-microk8s-extensions",
				"che.microk8s.io/workspace":    spec.Workspace,
			},
			"annotations": map[string]string{
				"che.microk8s.io/owner-upn": spec.OwnerUPN,
			},
		},
		"spec": pvcSpec,
	}
	pvcPath := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims", spec.Namespace)
	code, raw, err = p.doJSON(ctx, http.MethodPost, pvcPath, "", pvcDoc)
	if err != nil {
		return fmt.Errorf("create PVC %s/%s: %w", spec.Namespace, spec.PVCName, err)
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
		return fmt.Errorf("create PVC %s/%s: HTTP %d: %s", spec.Namespace, spec.PVCName, code, string(raw))
	}

	// 4. Ensure isolated non-root workspace Pod mounting the dedicated PVC at /projects
	// Note: container resource limits are capped safely for single-node clusters while preserving PVC size.
	podName := "ws-" + spec.Workspace
	podDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      podName,
			"namespace": spec.Namespace,
			"labels": map[string]string{
				"app":                          "che-workspace",
				"app.kubernetes.io/managed-by": "che-microk8s-extensions",
				"che.microk8s.io/workspace":    spec.Workspace,
			},
			"annotations": map[string]string{
				"che.microk8s.io/owner-upn": spec.OwnerUPN,
				"che.microk8s.io/pvc":       spec.PVCName,
			},
		},
		"spec": map[string]any{
			"automountServiceAccountToken": false,
			"securityContext": map[string]any{
				"runAsNonRoot": true,
				"runAsUser":    10001,
				"runAsGroup":   10001,
				"fsGroup":      10001,
				"seccompProfile": map[string]string{
					"type": "RuntimeDefault",
				},
			},
			"volumes": []map[string]any{
				{
					"name": "workspace-storage",
					"persistentVolumeClaim": map[string]string{
						"claimName": spec.PVCName,
					},
				},
			},
			"containers": []map[string]any{
				{
					"name":    "workspace",
					"image":   spec.ContainerImage,
					"command": []string{"sh", "-c", "echo WORKSPACE_DEDICATED_PVC_READY > /projects/.pvc-ready && sleep 86400"},
					"resources": map[string]any{
						"requests": map[string]string{"cpu": "50m", "memory": "64Mi"},
						"limits":   map[string]string{"cpu": "500m", "memory": "256Mi"},
					},
					"volumeMounts": []map[string]string{
						{"name": "workspace-storage", "mountPath": "/projects"},
					},
					"securityContext": map[string]any{
						"allowPrivilegeEscalation": false,
						"capabilities": map[string]any{
							"drop": []string{"ALL"},
						},
					},
				},
			},
		},
	}
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods", spec.Namespace)
	code, raw, err = p.doJSON(ctx, http.MethodPost, podPath, "", podDoc)
	if err != nil {
		return fmt.Errorf("create Pod %s/%s: %w", spec.Namespace, podName, err)
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
		return fmt.Errorf("create Pod %s/%s: HTTP %d: %s", spec.Namespace, podName, code, string(raw))
	}
	return nil
}

// StopWorkspacePodKeepPVC terminates the workspace Pod (freeing CPU/RAM) while leaving
// its dedicated PersistentVolumeClaim intact on disk so files survive Stop/Start cycles.
func (p *HTTPK8sStorageProvisioner) StopWorkspacePodKeepPVC(ctx context.Context, namespace, workspace string) error {
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/ws-%s?gracePeriodSeconds=0", namespace, workspace)
	code, raw, err := p.doJSON(ctx, http.MethodDelete, podPath, "", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusAccepted && code != http.StatusNotFound {
		return fmt.Errorf("delete Pod %s/ws-%s: HTTP %d: %s", namespace, workspace, code, string(raw))
	}
	return nil
}

// DeleteWorkspacePodAndPVC deletes both the workspace Pod and its dedicated PersistentVolumeClaim.
func (p *HTTPK8sStorageProvisioner) DeleteWorkspacePodAndPVC(ctx context.Context, namespace, workspace, pvcName string) error {
	_ = p.StopWorkspacePodKeepPVC(ctx, namespace, workspace)
	if pvcName == "" {
		pvcName = "ws-" + workspace + "-pvc"
	}
	pvcPath := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", namespace, pvcName)
	code, raw, err := p.doJSON(ctx, http.MethodDelete, pvcPath, "", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusAccepted && code != http.StatusNotFound {
		return fmt.Errorf("delete PVC %s/%s: HTTP %d: %s", namespace, pvcName, code, string(raw))
	}
	return nil
}
