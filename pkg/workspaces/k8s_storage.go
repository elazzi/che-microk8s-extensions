// SPDX-License-Identifier: EPL-2.0

package workspaces

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/elazzi/che-microk8s-extensions/pkg/quotas"
)

var (
	nonDNSLabelRe  = regexp.MustCompile(`[^a-z0-9-]+`)
	validDNS1123Re = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

func validateDNS1123Label(val, field string) error {
	if !validDNS1123Re.MatchString(val) {
		return fmt.Errorf("invalid Kubernetes %s %q: must be a valid DNS-1123 label", field, val)
	}
	return nil
}

// ValidateWorkspaceNamespace enforces that workspace operations ONLY target isolated
// `<user>-che` namespaces and NEVER touch reserved system or control-plane namespaces.
func ValidateWorkspaceNamespace(ns string) error {
	if err := validateDNS1123Label(ns, "namespace"); err != nil {
		return err
	}
	if strings.HasPrefix(ns, "kube-") {
		return fmt.Errorf("refusing workspace operation in reserved system namespace %q", ns)
	}
	switch ns {
	case "default", "che-extensions", "che-templates", "eclipse-che":
		return fmt.Errorf("refusing workspace operation in reserved namespace %q", ns)
	}
	if !strings.HasSuffix(ns, "-che") {
		return fmt.Errorf("refusing workspace operation in non-workspace namespace %q (must end with -che)", ns)
	}
	return nil
}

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
// to a collision-proof per-user Kubernetes namespace ("ubuntu-corp-internal-<8hex>-che"),
// preventing punctuation-folding (`alice.smith` vs `alice-smith`) and >55-char prefix collisions.
func UserNamespaceForUPN(upn string) string {
	raw := strings.ToLower(strings.TrimSpace(upn))
	clean := nonDNSLabelRe.ReplaceAllString(raw, "-")
	clean = strings.Trim(clean, "-")
	if clean == "" {
		clean = "developer"
	}
	sum := sha256.Sum256([]byte(raw))
	suffix := hex.EncodeToString(sum[:4]) // 8 hex chars
	if len(clean) > 46 {
		clean = strings.Trim(clean[:46], "-")
	}
	return fmt.Sprintf("%s-%s-che", clean, suffix)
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
	EnforceNetworkPolicy  bool
	CAPubKeyPEM           string
	ContainerImage        string
	DotfilesRepo          string
	PostStartScript       string
	ExtraEnv              map[string]string
	Command               []string
	DataSourcePVC         string
	SnapshotName          string
	SnapshotClass         string
	SnapshotContentHandle string
	EffectiveQuota        quotas.GroupQuota
}

// K8sStorageProvisioner provisions per-user Kubernetes Namespaces, per-namespace RoleBindings,
// ResourceQuotas, optional PowerStore thin-clone VolumeSnapshots, dedicated per-workspace
// ReadWriteOnce PersistentVolumeClaims, and isolated non-root Pods with unique UIDs.
type K8sStorageProvisioner interface {
	EnsureWorkspaceVolumeAndPod(ctx context.Context, spec K8sVolumeSpec) error
	GetWorkspacePodEndpoint(ctx context.Context, namespace, workspace string) (podIP string, ready bool, err error)
	StopWorkspacePodKeepPVC(ctx context.Context, namespace, workspace string) error
	DeleteWorkspacePodAndPVC(ctx context.Context, namespace, workspace, pvcName string) error
}

// K8sQuotaSynchronizer is an optional capability on K8sStorageProvisioner that immediately
// reconciles ResourceQuota/user-storage-quota in <user>-<hash8>-che when quotas change.
type K8sQuotaSynchronizer interface {
	SyncNamespaceResourceQuota(ctx context.Context, namespace, ownerUPN string, quota quotas.GroupQuota) error
}

// HTTPK8sStorageProvisioner talks directly to the Kubernetes REST API using zero external Go deps.
type HTTPK8sStorageProvisioner struct {
	baseURL             string
	bearerToken         string
	controllerNamespace string
	client              *http.Client
}

// NewHTTPK8sStorageProvisioner creates a Kubernetes REST storage provisioner.
func NewHTTPK8sStorageProvisioner(baseURL, bearerToken string, insecureSkipTLSVerify bool, caFile string) (*HTTPK8sStorageProvisioner, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, fmt.Errorf("kubernetes API URL is required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if insecureSkipTLSVerify {
		tlsCfg.InsecureSkipVerify = true //nolint:gosec // Explicit loopback MicroK8s apiserver opt-in.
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
	ctrlNS := strings.TrimSpace(os.Getenv("POD_NAMESPACE"))
	if ctrlNS == "" {
		ctrlNS = "che-extensions"
	}
	return &HTTPK8sStorageProvisioner{
		baseURL:             trimmed,
		bearerToken:         strings.TrimSpace(bearerToken),
		controllerNamespace: ctrlNS,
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
			"requests": map[string]string{"cpu": "100m", "memory": "128Mi"},
			"limits":   map[string]string{"cpu": "2000m", "memory": "2Gi"},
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

func (p *HTTPK8sStorageProvisioner) ensureCrossNamespaceSnapshotClone(ctx context.Context, spec K8sVolumeSpec) (string, error) {
	localSnap := "snap-" + spec.Workspace
	if err := validateDNS1123Label(localSnap, "VolumeSnapshot"); err != nil {
		return "", err
	}
	if strings.TrimSpace(spec.SnapshotContentHandle) != "" {
		vscName := fmt.Sprintf("vsc-%s-%s", spec.Namespace, spec.Workspace)
		if len(vscName) > 63 {
			sum := sha256.Sum256([]byte(vscName))
			vscName = fmt.Sprintf("vsc-%s-%s", spec.Workspace, hex.EncodeToString(sum[:4]))
		}
		if err := validateDNS1123Label(vscName, "VolumeSnapshotContent"); err != nil {
			return "", err
		}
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
		vsPath := fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots", url.PathEscape(spec.Namespace))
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
		sn := strings.TrimSpace(spec.SnapshotName)
		if err := validateDNS1123Label(sn, "SnapshotName"); err != nil {
			return "", err
		}
		return sn, nil
	}
	return "", nil
}

func (p *HTTPK8sStorageProvisioner) verifyExistingNamespaceOwner(ctx context.Context, namespace, expectedOwner string) error {
	code, raw, err := p.doJSON(ctx, http.MethodGet, "/api/v1/namespaces/"+url.PathEscape(namespace), "", nil)
	if err != nil {
		return fmt.Errorf("verify existing namespace %s owner: %w", namespace, err)
	}
	if code != http.StatusOK {
		return fmt.Errorf("verify existing namespace %s owner: HTTP %d: %s", namespace, code, string(raw))
	}
	var nsObj struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &nsObj); err != nil {
		return fmt.Errorf("decode namespace %s metadata: %w", namespace, err)
	}
	actualOwner := strings.TrimSpace(nsObj.Metadata.Annotations["che.microk8s.io/owner-upn"])
	if actualOwner == "" || !strings.EqualFold(actualOwner, strings.TrimSpace(expectedOwner)) {
		return fmt.Errorf("namespace %q ownership mismatch: existing owner=%q, caller=%q", namespace, actualOwner, expectedOwner)
	}
	return nil
}

// EnsureWorkspaceVolumeAndPod guarantees:
//  1. Per-user Namespace <user>-<hash>-che (PodSecurity=restricted, refusing reserved namespaces, verifying owner-upn on conflict)
//  2. Per-namespace RoleBinding binding ClusterRole/che-workspace-manager strictly within <user>-<hash>-che
//  3. Per-user Kubernetes ResourceQuota ("user-storage-quota")
//  4. Optional PowerStore CSI thin-clone VolumeSnapshotContent + VolumeSnapshot
//  5. Dedicated per-workspace ReadWriteOnce PersistentVolumeClaim (ws-<name>-pvc)
//  6. Isolated non-root Pod (ws-<name>, automountServiceAccountToken=false, app=che-workspace, busybox:1.37.0 default)
func (p *HTTPK8sStorageProvisioner) EnsureWorkspaceVolumeAndPod(ctx context.Context, spec K8sVolumeSpec) error {
	spec.Workspace = strings.ToLower(strings.TrimSpace(spec.Workspace))
	if err := validateDNS1123Label(spec.Workspace, "workspace"); err != nil {
		return err
	}
	if spec.Namespace == "" {
		spec.Namespace = UserNamespaceForUPN(spec.OwnerUPN)
	}
	if err := ValidateWorkspaceNamespace(spec.Namespace); err != nil {
		return err
	}
	if spec.PVCName == "" {
		spec.PVCName = "ws-" + spec.Workspace + "-pvc"
	}
	if err := validateDNS1123Label(spec.PVCName, "PVCName"); err != nil {
		return err
	}
	if spec.ContainerImage == "" {
		spec.ContainerImage = "busybox:1.37.0"
	}
	uid := spec.UID
	if uid < 10000 {
		uid = WorkspaceUID(spec.OwnerUPN, spec.Workspace)
	}

	escNS := url.PathEscape(spec.Namespace)

	// 1. Ensure per-user Namespace (<user>-<hash>-che) with PodSecurity=restricted
	nsDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Namespace",
		"metadata": map[string]any{
			"name": spec.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by":       "che-microk8s-extensions",
				"app.kubernetes.io/part-of":          "che.eclipse.org",
				"app.kubernetes.io/component":        "workspaces-namespace",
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
	if code == http.StatusConflict {
		if err := p.verifyExistingNamespaceOwner(ctx, spec.Namespace, spec.OwnerUPN); err != nil {
			return err
		}
	} else if code != http.StatusCreated && code != http.StatusOK {
		return fmt.Errorf("ensure namespace %s: HTTP %d: %s", spec.Namespace, code, string(raw))
	}

	// 1b. Bind workspace-scoped ClusterRole/che-workspace-manager strictly inside <user>-che
	rbDoc := map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "RoleBinding",
		"metadata": map[string]any{
			"name":      "che-workspace-manager",
			"namespace": spec.Namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "che-microk8s-extensions",
			},
		},
		"roleRef": map[string]string{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "che-workspace-manager",
		},
		"subjects": []map[string]string{
			{
				"kind":      "ServiceAccount",
				"name":      "che-lifecycle-controller",
				"namespace": p.controllerNamespace,
			},
		},
	}
	rbPath := fmt.Sprintf("/apis/rbac.authorization.k8s.io/v1/namespaces/%s/rolebindings", escNS)
	code, raw, err = p.doJSON(ctx, http.MethodPost, rbPath, "", rbDoc)
	if err != nil {
		return fmt.Errorf("bind RoleBinding che-workspace-manager in %s: %w", spec.Namespace, err)
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
		return fmt.Errorf("bind RoleBinding che-workspace-manager in %s: HTTP %d: %s", spec.Namespace, code, string(raw))
	}

	// 2. Upsert per-user Kubernetes ResourceQuota ("user-storage-quota") inside <user>-che
	if err := p.upsertUserResourceQuota(ctx, spec.Namespace, spec.OwnerUPN, spec.EffectiveQuota); err != nil {
		return err
	}

	// 2b. Optional Zero-Trust Kubernetes NetworkPolicy isolating workspace pods from lateral movement & Cloud IMDS
	if spec.EnforceNetworkPolicy {
		if err := p.ensureWorkspaceNetworkPolicy(ctx, spec.Namespace); err != nil {
			return err
		}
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
	} else if dsPVC := strings.TrimSpace(spec.DataSourcePVC); dsPVC != "" {
		if err := validateDNS1123Label(dsPVC, "DataSourcePVC"); err != nil {
			return err
		}
		pvcSpec["dataSource"] = map[string]string{
			"kind": "PersistentVolumeClaim",
			"name": dsPVC,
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
	pvcPath := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims", escNS)
	code, raw, err = p.doJSON(ctx, http.MethodPost, pvcPath, "", pvcDoc)
	if err != nil {
		return fmt.Errorf("create PVC %s/%s: %w", spec.Namespace, spec.PVCName, err)
	}
	if code != http.StatusCreated && code != http.StatusOK && code != http.StatusConflict {
		return fmt.Errorf("create PVC %s/%s: HTTP %d: %s", spec.Namespace, spec.PVCName, code, string(raw))
	}

	// 5. Ensure isolated non-root workspace Pod with unique UID & automountServiceAccountToken=false
	cmd := spec.Command
	if len(cmd) == 0 {
		if spec.InPodAgent && strings.TrimSpace(spec.CAPubKeyPEM) != "" {
			cmd = []string{
				"sh", "-c",
				`if ! grep -q ":$(id -u):" /etc/passwd 2>/dev/null; then echo "che:x:$(id -u):$(id -g):Che Workspace:/projects/.home:/bin/bash" >> /etc/passwd 2>/dev/null || true; fi && mkdir -p /projects /projects/.home /tmp/che && printf '%s\n' "$CHE_SSH_CA_PUBKEY" > /tmp/che/ca_ed25519.pub && if [ -x /opt/openvscode-server/bin/openvscode-server ]; then /opt/openvscode-server/bin/openvscode-server --host 0.0.0.0 --port 3100 --without-connection-token --server-base-path "$CHE_IDE_BASE_PATH" --default-folder /projects >/tmp/che/openvscode.log 2>&1 & fi && exec /usr/local/bin/che-agent --ssh-addr 0.0.0.0:2222 --http-addr 0.0.0.0:13333 --ca-pubkey-file /tmp/che/ca_ed25519.pub --host-key-file /projects/.home/ssh_host_ed25519 --owner-upn "$CHE_WORKSPACE_OWNER_UPN" --workspace "$CHE_WORKSPACE_NAME" --namespace "$CHE_WORKSPACE_NAMESPACE" --workdir /projects`,
			}
		} else {
			cmd = []string{"sh", "-c", "echo WORKSPACE_DEDICATED_PVC_READY > /projects/.pvc-ready && sleep 86400"}
		}
	}
	envVars := []map[string]string{
		{"name": "HOME", "value": "/projects/.home"},
		{"name": "CHE_WORKSPACE_NAME", "value": spec.Workspace},
		{"name": "CHE_WORKSPACE_NAMESPACE", "value": spec.Namespace},
		{"name": "CHE_WORKSPACE_OWNER_UPN", "value": spec.OwnerUPN},
		{"name": "CHE_IDE_BASE_PATH", "value": "/ide/" + spec.Workspace},
	}
	if pub := strings.TrimSpace(spec.CAPubKeyPEM); pub != "" {
		envVars = append(envVars, map[string]string{"name": "CHE_SSH_CA_PUBKEY", "value": pub})
	}
	if df := strings.TrimSpace(spec.DotfilesRepo); df != "" {
		envVars = append(envVars, map[string]string{"name": "CHE_DOTFILES_REPO", "value": df})
	}
	if ps := strings.TrimSpace(spec.PostStartScript); ps != "" {
		envVars = append(envVars, map[string]string{"name": "CHE_POST_START_SCRIPT", "value": ps})
	}
	if len(spec.ExtraEnv) > 0 {
		for _, k := range sortedMapKeys(spec.ExtraEnv) {
			if !isReservedEnvKey(k) {
				envVars = append(envVars, map[string]string{"name": k, "value": spec.ExtraEnv[k]})
			}
		}
	}
	container := map[string]any{
		"name":            "workspace",
		"image":           spec.ContainerImage,
		"imagePullPolicy": "IfNotPresent",
		"command":         cmd,
		"resources":       PodContainerResources(spec.CPU, spec.MemoryGiB, spec.LabResourceCap),
		"env":             envVars,
		"volumeMounts": []map[string]string{
			{"name": "workspace-storage", "mountPath": "/projects"},
		},
		"securityContext": map[string]any{
			"runAsNonRoot":             true,
			"allowPrivilegeEscalation": false,
			"capabilities": map[string]any{
				"drop": []string{"ALL"},
			},
			"seccompProfile": map[string]string{
				"type": "RuntimeDefault",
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
	if err := validateDNS1123Label(podName, "pod"); err != nil {
		return err
	}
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
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods", escNS)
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
	namespace = strings.TrimSpace(namespace)
	workspace = strings.ToLower(strings.TrimSpace(workspace))
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return "", false, err
	}
	podName := "ws-" + workspace
	if err := validateDNS1123Label(podName, "pod"); err != nil {
		return "", false, err
	}
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(podName))
	code, raw, err := p.doJSON(ctx, http.MethodGet, podPath, "", nil)
	if err != nil {
		return "", false, err
	}
	if code == http.StatusNotFound {
		return "", false, nil
	}
	if code != http.StatusOK {
		return "", false, fmt.Errorf("get Pod %s/%s: HTTP %d: %s", namespace, podName, code, string(raw))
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
	namespace = strings.TrimSpace(namespace)
	workspace = strings.ToLower(strings.TrimSpace(workspace))
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return err
	}
	podName := "ws-" + workspace
	if err := validateDNS1123Label(podName, "pod"); err != nil {
		return err
	}
	podPath := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s?gracePeriodSeconds=0", url.PathEscape(namespace), url.PathEscape(podName))
	code, raw, err := p.doJSON(ctx, http.MethodDelete, podPath, "", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusAccepted && code != http.StatusNotFound {
		return fmt.Errorf("delete Pod %s/%s: HTTP %d: %s", namespace, podName, code, string(raw))
	}
	return nil
}

// DeleteWorkspacePodAndPVC deletes the workspace Pod, any thin-clone VolumeSnapshot/Content, and its dedicated PVC.
func (p *HTTPK8sStorageProvisioner) DeleteWorkspacePodAndPVC(ctx context.Context, namespace, workspace, pvcName string) error {
	namespace = strings.TrimSpace(namespace)
	workspace = strings.ToLower(strings.TrimSpace(workspace))
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return err
	}
	if err := validateDNS1123Label(workspace, "workspace"); err != nil {
		return err
	}
	_ = p.StopWorkspacePodKeepPVC(ctx, namespace, workspace)
	if pvcName == "" {
		pvcName = "ws-" + workspace + "-pvc"
	}
	if err := validateDNS1123Label(pvcName, "PVCName"); err != nil {
		return err
	}
	escNS := url.PathEscape(namespace)
	pvcPath := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", escNS, url.PathEscape(pvcName))
	code, raw, err := p.doJSON(ctx, http.MethodDelete, pvcPath, "", nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusAccepted && code != http.StatusNotFound {
		return fmt.Errorf("delete PVC %s/%s: HTTP %d: %s", namespace, pvcName, code, string(raw))
	}
	localSnap := "snap-" + workspace
	vscName := fmt.Sprintf("vsc-%s-%s", namespace, workspace)
	if len(vscName) > 63 {
		sum := sha256.Sum256([]byte(vscName))
		vscName = fmt.Sprintf("vsc-%s-%s", workspace, hex.EncodeToString(sum[:4]))
	}
	_, _, _ = p.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/namespaces/%s/volumesnapshots/%s", escNS, url.PathEscape(localSnap)), "", nil)
	_, _, _ = p.doJSON(ctx, http.MethodDelete, fmt.Sprintf("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/%s", url.PathEscape(vscName)), "", nil)
	return nil
}

func (p *HTTPK8sStorageProvisioner) upsertUserResourceQuota(ctx context.Context, namespace, ownerUPN string, effQuota quotas.GroupQuota) error {
	maxStor := effQuota.MaxStorageGiB
	if maxStor <= 0 {
		maxStor = 100
	}
	maxWS := effQuota.MaxWorkspaces
	if maxWS <= 0 {
		maxWS = 3
	}
	maxCPU := effQuota.MaxCPU
	if maxCPU <= 0 {
		maxCPU = 16
	}
	maxMem := effQuota.MaxMemoryGiB
	if maxMem <= 0 {
		maxMem = 32
	}
	rqDoc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ResourceQuota",
		"metadata": map[string]any{
			"name":      "user-storage-quota",
			"namespace": namespace,
			"annotations": map[string]string{
				"che.microk8s.io/owner-upn":    ownerUPN,
				"che.microk8s.io/quota-source": effQuota.EntraGroup,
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
	rqPath := fmt.Sprintf("/api/v1/namespaces/%s/resourcequotas", url.PathEscape(namespace))
	code, raw, err := p.doJSON(ctx, http.MethodPost, rqPath, "", rqDoc)
	if err != nil {
		return fmt.Errorf("create ResourceQuota in %s: %w", namespace, err)
	}
	if code == http.StatusConflict {
		code, raw, err = p.doJSON(ctx, http.MethodPatch, rqPath+"/user-storage-quota", "application/merge-patch+json", rqDoc)
		if err != nil {
			return fmt.Errorf("update ResourceQuota in %s: %w", namespace, err)
		}
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return fmt.Errorf("upsert ResourceQuota in %s: HTTP %d: %s", namespace, code, string(raw))
	}
	return nil
}

// SyncNamespaceResourceQuota reconciles ResourceQuota/user-storage-quota in an existing
// <user>-<hash8>-che namespace (returning nil if the namespace has not been created yet).
func (p *HTTPK8sStorageProvisioner) SyncNamespaceResourceQuota(ctx context.Context, namespace, ownerUPN string, quota quotas.GroupQuota) error {
	ownerUPN = strings.TrimSpace(ownerUPN)
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		if ownerUPN == "" {
			return nil
		}
		namespace = UserNamespaceForUPN(ownerUPN)
	}
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return err
	}
	code, raw, err := p.doJSON(ctx, http.MethodGet, "/api/v1/namespaces/"+url.PathEscape(namespace), "", nil)
	if err != nil {
		return fmt.Errorf("inspect namespace %s: %w", namespace, err)
	}
	if code == http.StatusNotFound {
		return nil
	}
	if code != http.StatusOK {
		return fmt.Errorf("inspect namespace %s: HTTP %d: %s", namespace, code, string(raw))
	}
	if ownerUPN != "" {
		var nsObj struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(raw, &nsObj); err == nil {
			if actual := strings.TrimSpace(nsObj.Metadata.Annotations["che.microk8s.io/owner-upn"]); actual != "" && !strings.EqualFold(actual, ownerUPN) {
				return fmt.Errorf("namespace %q ownership mismatch: existing owner=%q, target=%q", namespace, actual, ownerUPN)
			}
		}
	}
	return p.upsertUserResourceQuota(ctx, namespace, ownerUPN, quota)
}

// ensureWorkspaceNetworkPolicy reconciles a Zero-Trust NetworkPolicy in <user>-<hash8>-che
// that blocks cross-namespace lateral movement and Cloud IMDS (169.254.169.254/32) while
// permitting SSH (:2222) / IDE (:3100) ingress and DNS + non-IMDS egress.
func (p *HTTPK8sStorageProvisioner) ensureWorkspaceNetworkPolicy(ctx context.Context, namespace string) error {
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return err
	}
	escNS := url.PathEscape(namespace)
	npDoc := map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      "che-workspace-isolation",
			"namespace": namespace,
			"labels": map[string]string{
				"app.kubernetes.io/managed-by": "che-microk8s-extensions",
				"app.kubernetes.io/part-of":    "che-microk8s-extensions",
			},
		},
		"spec": map[string]any{
			"podSelector": map[string]any{
				"matchLabels": map[string]string{"app": "che-workspace"},
			},
			"policyTypes": []string{"Ingress", "Egress"},
			"ingress": []map[string]any{
				{
					"ports": []map[string]any{
						{"protocol": "TCP", "port": 2222},
						{"protocol": "TCP", "port": 3100},
						{"protocol": "TCP", "port": 13333},
						{"protocol": "TCP", "port": 3000, "endPort": 9999},
					},
				},
			},
			"egress": []map[string]any{
				{
					"ports": []map[string]any{
						{"protocol": "UDP", "port": 53},
						{"protocol": "TCP", "port": 53},
					},
				},
				{
					"to": []map[string]any{
						{
							"ipBlock": map[string]any{
								"cidr":   "0.0.0.0/0",
								"except": []string{"169.254.169.254/32"},
							},
						},
					},
				},
			},
		},
	}
	npPath := fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies", escNS)
	code, raw, err := p.doJSON(ctx, http.MethodPost, npPath, "", npDoc)
	if err != nil {
		return fmt.Errorf("create NetworkPolicy che-workspace-isolation in %s: %w", namespace, err)
	}
	if code == http.StatusConflict {
		putPath := npPath + "/che-workspace-isolation"
		code, raw, err = p.doJSON(ctx, http.MethodPut, putPath, "", npDoc)
		if err != nil {
			return fmt.Errorf("update NetworkPolicy che-workspace-isolation in %s: %w", namespace, err)
		}
	}
	if code != http.StatusCreated && code != http.StatusOK {
		return fmt.Errorf("reconcile NetworkPolicy che-workspace-isolation in %s: HTTP %d: %s", namespace, code, string(raw))
	}
	return nil
}

// PodHealth summarizes live Kubernetes Pod diagnostics including OOMKilled,
// ImagePullBackOff, CrashLoopBackOff, and container restart counts.
type PodHealth struct {
	Workspace    string `json:"workspace"`
	Namespace    string `json:"namespace"`
	PodName      string `json:"pod_name,omitempty"`
	Phase        string `json:"phase"`
	Ready        bool   `json:"ready"`
	RestartCount int    `json:"restart_count"`
	OOMKilled    bool   `json:"oom_killed"`
	Reason       string `json:"reason,omitempty"`
	Message      string `json:"message,omitempty"`
	Healthy      bool   `json:"healthy"`
}

// K8sPodHealthInspector is an optional interface implemented by K8s storage provisioners
// that support live Pod health and OOMKilled diagnostics.
type K8sPodHealthInspector interface {
	GetWorkspacePodHealth(ctx context.Context, namespace, workspace string) (PodHealth, error)
}

// K8sPVCResizer is an optional interface implemented by K8s storage provisioners
// that support online/offline grow-only PVC storage expansion.
type K8sPVCResizer interface {
	ResizeWorkspacePVC(ctx context.Context, namespace, pvcName string, newStorageGiB int) error
}

// ResizeWorkspacePVC patches spec.resources.requests.storage on an existing dedicated workspace PVC.
func (p *HTTPK8sStorageProvisioner) ResizeWorkspacePVC(ctx context.Context, namespace, pvcName string, newStorageGiB int) error {
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return err
	}
	if err := validateDNS1123Label(pvcName, "pvc"); err != nil {
		return err
	}
	if newStorageGiB < 1 {
		return fmt.Errorf("new storage size %d GiB must be >= 1", newStorageGiB)
	}
	patchDoc := map[string]any{
		"spec": map[string]any{
			"resources": map[string]any{
				"requests": map[string]string{
					"storage": fmt.Sprintf("%dGi", newStorageGiB),
				},
			},
		},
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/persistentvolumeclaims/%s", url.PathEscape(namespace), url.PathEscape(pvcName))
	code, raw, err := p.doJSON(ctx, http.MethodPatch, path, "application/merge-patch+json", patchDoc)
	if err != nil {
		return fmt.Errorf("patch PVC %s/%s: %w", namespace, pvcName, err)
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return fmt.Errorf("patch PVC %s/%s: HTTP %d: %s", namespace, pvcName, code, string(raw))
	}
	return nil
}

// GetWorkspacePodHealth queries the Kubernetes API for ws-<workspace> status and extracts
// OOMKilled, ImagePullBackOff, CrashLoopBackOff, and container restart diagnostics.
func (p *HTTPK8sStorageProvisioner) GetWorkspacePodHealth(ctx context.Context, namespace, workspace string) (PodHealth, error) {
	if err := ValidateWorkspaceNamespace(namespace); err != nil {
		return PodHealth{}, err
	}
	podName := "ws-" + workspace
	if err := validateDNS1123Label(podName, "pod"); err != nil {
		return PodHealth{}, err
	}
	out := PodHealth{
		Workspace: workspace,
		Namespace: namespace,
		PodName:   podName,
		Phase:     "Unknown",
	}
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s", url.PathEscape(namespace), url.PathEscape(podName))
	code, raw, err := p.doJSON(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return out, fmt.Errorf("get pod health %s/%s: %w", namespace, podName, err)
	}
	if code == http.StatusNotFound {
		out.Phase = "Stopped"
		out.Reason = "NotRunning"
		out.Healthy = true
		return out, nil
	}
	if code != http.StatusOK {
		return out, fmt.Errorf("get pod health %s/%s: HTTP %d: %s", namespace, podName, code, string(raw))
	}
	var podDoc struct {
		Status struct {
			Phase             string `json:"phase"`
			Reason            string `json:"reason"`
			Message           string `json:"message"`
			ContainerStatuses []struct {
				Ready        bool `json:"ready"`
				RestartCount int  `json:"restartCount"`
				State        struct {
					Waiting *struct {
						Reason  string `json:"reason"`
						Message string `json:"message"`
					} `json:"waiting"`
					Terminated *struct {
						Reason  string `json:"reason"`
						Message string `json:"message"`
					} `json:"terminated"`
				} `json:"state"`
				LastState struct {
					Terminated *struct {
						Reason  string `json:"reason"`
						Message string `json:"message"`
					} `json:"terminated"`
				} `json:"lastState"`
			} `json:"containerStatuses"`
		} `json:"status"`
	}
	if err := json.Unmarshal(raw, &podDoc); err != nil {
		return out, fmt.Errorf("decode pod health %s/%s: %w", namespace, podName, err)
	}
	out.Phase = podDoc.Status.Phase
	if out.Phase == "" {
		out.Phase = "Unknown"
	}
	out.Reason = podDoc.Status.Reason
	out.Message = podDoc.Status.Message
	allReady := len(podDoc.Status.ContainerStatuses) > 0
	for _, cs := range podDoc.Status.ContainerStatuses {
		out.RestartCount += cs.RestartCount
		if !cs.Ready {
			allReady = false
		}
		if cs.LastState.Terminated != nil && strings.EqualFold(cs.LastState.Terminated.Reason, "OOMKilled") {
			out.OOMKilled = true
			if out.Reason == "" {
				out.Reason = "OOMKilled"
				out.Message = cs.LastState.Terminated.Message
			}
		}
		if cs.State.Terminated != nil {
			if strings.EqualFold(cs.State.Terminated.Reason, "OOMKilled") {
				out.OOMKilled = true
			}
			if cs.State.Terminated.Reason != "" && out.Reason == "" {
				out.Reason = cs.State.Terminated.Reason
				out.Message = cs.State.Terminated.Message
			}
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
			out.Reason = cs.State.Waiting.Reason
			out.Message = cs.State.Waiting.Message
		}
	}
	out.Ready = allReady
	out.Healthy = strings.EqualFold(out.Phase, "Running") && out.Ready && !out.OOMKilled && out.Reason == ""
	return out, nil
}
