<!-- SPDX-License-Identifier: EPL-2.0 -->

# External 3-Node NVMe `etcd` Cutover for 300-User MicroK8s Scale

MicroK8s's default embedded **dqlite** datastore is suitable up to ~100–150 pods, after which high lease/event/PVC churn across **300 developers (`~1,000` pods, `~600` RWO PVCs, `300` user namespaces)** increases apiserver p99 latency.

## 1. Provision 3 Dedicated `etcd` Control-Plane Nodes (`16 vCPU`, `64 GiB RAM`, Local NVMe)

1. Install `etcd` (`v3.5+`) with mTLS peer and client certificates on 3 dedicated control-plane hosts (`etcd-1`, `etcd-2`, `etcd-3`).
2. Configure `/var/snap/microk8s/current/args/kube-apiserver` on each MicroK8s API server node to point directly to the external `etcd` quorum:
   ```text
   --etcd-servers=https://10.50.1.11:2379,https://10.50.1.12:2379,https://10.50.1.13:2379
   --etcd-cafile=/var/snap/microk8s/current/certs/etcd-ca.crt
   --etcd-certfile=/var/snap/microk8s/current/certs/apiserver-etcd-client.crt
   --etcd-keyfile=/var/snap/microk8s/current/certs/apiserver-etcd-client.key
   ```
3. Restart `microk8s.daemon-kubelite` and disable `dqlite` writes (`sudo snap stop microk8s.daemon-k8s-dqlite`).
4. Apply `deploy/microk8s/99-che-50mloc-sysctl.yaml` and `deploy/networking/calico-global-workspace-netpol.yaml`, and verify readiness with:
   ```bash
   ./scripts/microk8s-preflight.sh --scale-300
   ```
