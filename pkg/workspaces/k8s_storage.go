// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"hash/fnv"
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

// WorkspaceUID deterministically maps (ownerUPN, workspace) to an isolated non-root
// Linux UID/GID in [100000, 599999]. Giving every workspace pod its own kernel UID
// prevents Linux fs.inotify.max_user_watches exhaustion when multiple 50M-LOC
// workspaces run concurrently on the same MicroK8s worker node.
func WorkspaceUID(ownerUPN, workspace string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(ownerUPN))))
	_, _ = h.Write([]byte("/"))
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(workspace))))
	return 100000 + int64(h.Sum64()%500000)
}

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
	Namespace             string
	OwnerUPN              string
	Workspace             string
	PVCName               string
	StorageClass          string
	StorageGiB            int
	CPU                   int
	MemoryGiB             int
	UID                   int64
	LabResourceCap        bool
	InPodAgent            bool
	ContainerImage        string
	Command               []string
	SnapshotName          string
	SnapshotClass         string
	SnapshotContentHandle string
	EffectiveQuota        quotas.GroupQuota
}

// K8sStorageProvisioner provisions per-user Kubernetes Namespaces, ResourceQuotas,
// optional PowerStore thin-clone VolumeSnapshots, dedicated per-workspace ReadWriteOnce
// PersistentVolumeClaims, and isolated non-root Pods with unique UIDs.
type K8sStorageProvisioner interface {
	EnsureWorkspaceVolumeAndPod(ctx context.Context, spec K8sVolumeSpec) error
	GetWorkspacePodEndpoint(ctx context.Context, namespace, workspace string) (podIP string, ready bool, err error)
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

// PodContainerResources computes Kubernetes container CPU/memory requests & limits
// for 50M-LOC enterprise workspaces, or applies a small loopback lab cap when LabResourceCap is true.
func PodContainerResources(cpu, memGiB int, labCap bool) map[string]any {
	if labCap {
		return map[string]any{
			"requests": map[string]string{"cpu": "50m", "memory": "64Mi"},
			"limits":   map[string]string{"cpu": "500m", "memory": "256Mi"},
		}
	}
	if cpu <= 0 {
		cpu = 4
	}
	if memGiB <= 0 {
		memGiB = 8
	}
	reqCPU := cpu / 2
	if reqCPU < 1 {
		reqCPU = 1
	}
	reqMem := (memGiB * 3) / 4
	if reqMem < 1 {
		reqMem = 1
	}
	return map[string]any{
		"requests": map[string]string{
			"cpu":    strconv.Itoa(reqCPU),
			"memory": fmt.Sprintf("%dGi", reqMem),
		},
		"limits": map[string]string{
			"cpu":    strconv.Itoa(cpu),
			"memory": fmt.Sprintf("%dGi", memGiB),
		},
	}
}

// ensureCrossNamespaceSnapshotClone materializes a pre-bound VolumeSnapshotContent +
// same-namespace VolumeSnapshot inside <user>-che when a Dell PowerStore CSI prebuild
// snapshot handle is provided, allowing zero-copy thin-clone PVC provisioning across
// 300 per-user namespaces without alpha CrossNamespaceVolumeDataSource feature gates.
func (p *HTTPK8sStorageProvisioner) ensureCrossNamespaceSnapshotClone(ctx context.Context, spec K8sVolumeSpec) (string, error) {
	localSnap := "snap-" + spec.Workspace
	if strings.TrimSpace(spec.SnapshotContentHandle) != "" {
		vscName := fmt.Sprintf("vsc-%s-%s", spec.Namespace, spec.Workspace)
		snapClass := strings.TrimSpace(spec.SnapshotClass)
		if snapClass == "" {
			snapClass = "powerstore-snapclass"
		}
		vscDoc := map[string]any{
			"apiVersion": "snapshot.storage.k8s.io/v1",
			"kind":       "VolumeSnapshotContent",
			"metadata": map[string]any{
				"name": vscName,
				"labels": map[string]string{
					"app.kubernetes.io/managed-by": "che-microk8s-extensions",
					"che.microk8s.io/workspace":    spec.Workspace,
				},
			},
			"spec": map[string]any{
				"deletionPolicy":          "Retain",
				"driver":                  "csi-powerstore.dellemc.com",
				"volumeSnapshotClassName": snapClass,
				"source": map[string]string{
					"snapshotHandle": strings.TrimSpace(spec.SnapshotContentHandle),
				},
				"volumeSnapshotRef": map[string]string{
					"name":      localSnap,
					"namespace": spec.Namespace,
				},
			},
		}
		code, raw, err := p.doJSON(ctx, http.MethodPost, "/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents", "", vscDoc)
		if err != nil {
			return "", fmt.Errorf("create VolumeSnapshotContent %s: %w", vscName, err)
		}
		if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
			return "", fmt.Errorf("create VolumeSnapshotContent %s: HTTP %d: %s", vscName, code, string(raw))
		}

		vsDoc := map[string]any{
			"apiVersion": "snapshot.storage.k8s.io/v1",
			"kind":       "VolumeSnapshot",
			"metadata": map[string]any{
				"name":      localSnap,
				"namespace": spec.Namespace,
				"labels": map[string]string{
					"app.kubernetes.io/managed-by": "che-microk8s-extensions",
					"che.microk8s.io/workspace":    spec.Workspace,
				},
			},
			"spec": map[string]any{
				"volumeSnapshotClassName": snapClass,
				"source": map[string]string{
					"volumeSnapshotContentName": vscName,
				},
			},
		}
		vsPath := fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots", spec.Namespace)
		code, raw, err = p.doJSON(ctx, http.MethodPost, vsPath, "", vsDoc)
		if err != nil {
			return "", fmt.Errorf("create VolumeSnapshot %s/%s: %w", spec.Namespace, localSnap, err)
		}
		if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
			return "", fmt.Errorf("create VolumeSnapshot %s/%s: HTTP %d: %s", spec.Namespace, localSnap, code, string(raw))
		}
		return localSnap, nil
	}
	if strings.TrimSpace(spec.SnapshotName) != "" {
		return strings.TrimSpace(spec.SnapshotName), nil
	}
	return "", nil
}

// EnsureWorkspaceVolumeAndPod guarantees:
//  1. Per-user Namespace <user>-che (PodSecurity=restricted)
//  2. Per-user Kubernetes ResourceQuota ("user-storage-quota") enforcing MaxStorageGiB & MaxWorkspaces PVCs
//  3. Optional PowerStore CSI thin-clone VolumeSnapshotContent + VolumeSnapshot in <user>-che
//  4. Dedicated per-workspace ReadWriteOnce PersistentVolumeClaim (ws-<name>-pvc)
//  5. Isolated non-root Pod (ws-<name>) with deterministic per-workspace UID mounting /projects, ~/.vscode-server, and ~/.cache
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
	uid := spec.UID
	if uid < 10000 {
		uid = WorkspaceUID(spec.OwnerUPN, spec.Workspace)
	}

	// 1. Ensure per-user Namespace (<user>-che) with PodSecurity=restricted
	nsDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name": spec.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by":       "che-microk8s-extensions",
				"che.microk8s.io/workspace-ns":       "true",
				"pod-security.kubernetes.io/enforce": "restricted",
				"pod-security.kubernetes.io/warn":    "restricted",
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

	// 3. Optional Dell PowerStore CSI zero-copy thin-clone VolumeSnapshot dataSource
	localSnap, err := p.ensureCrossNamespaceSnapshotClone(ctx, spec)
	if err != nil {
		return err
	}

	// 4. Ensure dedicated per-workspace ReadWriteOnce PersistentVolumeClaim (ws-<name>-pvc)
	storGiB := spec.StorageGiB
	if storGiB <= 0 {
		storGiB = 30
	}
	pvcSpec := map[string]any{
		"accessModes": []string{"ReadWriteOnce"},
		"resources": map[string]any{
			"requests": map[string]string{
				"storage": fmt.Sprintf("%dGi", storGiB),
			},
		},
	}
	if strings.TrimSpace(spec.StorageClass) != "" {
		pvcSpec["storageClassName"] = strings.TrimSpace(spec.StorageClass)
	}
	if localSnap != "" {
		pvcSpec["dataSource"] = map[string]string{
			"apiGroup": "snapshot.storage.k8s.io",
			"kind":     "VolumeSnapshot",
			"name":     localSnap,
		}
	}
	pvcAnnotations := map[string]string{
		"che.microk8s.io/owner-upn": spec.OwnerUPN,
	}
	if localSnap != "" {
		pvcAnnotations["che.microk8s.io/thin-clone-snapshot"] = localSnap
	}
	pvcDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata": map[string]any{
			"name":        spec.PVCName,
			"namespace":   spec.Namespace,
			"labels":      map[string]string{"app.kubernetes.io/managed-by": "che-microk8s-extensions", "che.microk8s.io/workspace": spec.Workspace},
			"annotations": pvcAnnotations,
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

	// 5. Ensure isolated non-root workspace Pod with unique UID & persistent /projects + ~/.vscode-server + ~/.cache subpaths
	cmd := spec.Command
	if len(cmd) == 0 {
		cmd = []string{"sh", "-c", "echo WORKSPACE_DEDICATED_PVC_READY > /projects/.pvc-ready && sleep 86400"}
	}
	container := map[string]any{
		"name":      "workspace",
		"image":     spec.ContainerImage,
		"command":   cmd,
		"resources": PodContainerResources(spec.CPU, spec.MemoryGiB, spec.LabResourceCap),
		"env": []map[string]string{
			{"name": "HOME", "value": "/home/dev"},
			{"name": "CHE_WORKSPACE_NAME", "value": spec.Workspace},
			{"name": "CHE_WORKSPACE_OWNER_UPN", "value": spec.OwnerUPN},
			{"name": "CHE_IDE_BASE_PATH", "value": "/ide/" + spec.Workspace},
		},
		"volumeMounts": []map[string]string{
			{"name": "workspace-storage", "mountPath": "/projects", "subPath": "projects"},
			{"name": "workspace-storage", "mountPath": "/home/dev/.vscode-server", "subPath": "vscode-server"},
			{"name": "workspace-storage", "mountPath": "/home/dev/.cache", "subPath": "cache"},
		},
		"securityContext": map[string]any{
			"allowPrivilegeEscalation": false,
			"capabilities": map[string]any{
				"drop": []string{"ALL"},
			},
		},
	}
	if spec.InPodAgent {
		container["ports"] = []map[string]any{
			{"name": "ssh", "containerPort": 2222, "protocol": "TCP"},
			{"name": "ide", "containerPort": 3100, "protocol": "TCP"},
		}
	}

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
				"che.microk8s.io/uid":       strconv.FormatInt(uid, 10),
			},
		},
		"spec": map[string]any{
			"automountServiceAccountToken": false,
			"securityContext": map[string]any{
				"runAsNonRoot": true,
				"runAsUser":    uid,
				"runAsGroup":   uid,
				"fsGroup":      uid,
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
			"containers": []map[string]any{container},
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

// GetWorkspacePodEndpoint inspects Pod/ws-<workspace> and returns its PodIP and Ready condition.
func (p *HTTPK8sStorageProvisioner) GetWorkspacePodEndpoint(ctx context.Context, namespace, workspace string) (string, bool, error) {
	if namespace == "" {
		return "", false, fmt.Errorf("namespace required")
	}
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/ws-%s", namespace, workspace)
	code, raw, err := p.doJSON(ctx, http.MethodGet, podPath, "", nil)
	if err != nil {
		return "", false, err
	}
	if code == http.StatusNotFound {
		return "", false, nil
	}
	if code != http.StatusOK {
		return "", false, fmt.Errorf("get Pod %s/ws-%s: HTTP %d: %s", namespace, workspace, code, string(raw))
	}
	var doc struct {
		Status struct {
			PodIP      string `json:"podIP"`
			Phase      string `json:"phase"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", false, err
	}
	ready := false
	for _, c := range doc.Status.Conditions {
		if c.Type == "Ready" && c.Status == "True" {
			ready = true
			break
		}
	}
	return strings.TrimSpace(doc.Status.PodIP), ready, nil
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

// DeleteWorkspacePodAndPVC deletes the workspace Pod, any thin-clone VolumeSnapshot/Content, and its dedicated PVC.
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
	// Best-effort cleanup of per-workspace thin-clone VolumeSnapshot / VolumeSnapshotContent if created
	_, _, _ = p.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots/snap-%s", namespace, workspace), "", nil)
	_, _, _ = p.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/vsc-%s-%s", namespace, workspace), "", nil)
	return nil
}
