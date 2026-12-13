// SPDX-License-Identifier: EPL-2.0
//
// Zero-dependency Kubernetes CSI v1 driver (nfs-ext4.che.eclipse.org) that maps
// each ReadWriteOnce workspace PVC to a dedicated sparse ext4 disk image
// (<nfs-root>/disks/<volume-id>.img) loop-mounted directly on the worker node.
//
// Benefits over direct NFS folder mapping:
//   - Local Linux VFS & ext4 page-cache for metadata-heavy dev workloads
//     (VS Code Server extraction, Maven ~/.m2, node_modules, git, IntelliJ indexing)
//   - Hard filesystem-level disk quota equal to the PVC size (sparse on NFS)
//   - Seamless cross-node workspace mobility (umount on stop, loop-mount on start)
//   - Keeps per-user <user>-<hash8>-che namespaces 100% PodSecurity=restricted!

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	driverName    = "nfs-ext4.che.eclipse.org"
	driverVersion = "v2.0.2"
	defaultSizeB  = 10 << 30 // 10 GiB
	minSizeB      = 1 << 30  // 1 GiB
)

var validVolID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

type cmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

type csiDriver struct {
	nodeID      string
	nfsSource   string // e.g. "10.50.10.121:/srv/che-shared-nfs"
	nfsMountDir string // e.g. "/var/lib/che-nfs-ext4/nfs"
	runner      cmdRunner
	mu          sync.Mutex
}

func (d *csiDriver) disksDir() string {
	return filepath.Join(d.nfsMountDir, "disks")
}

func (d *csiDriver) imgPath(volID string) (string, error) {
	volID = strings.TrimSpace(volID)
	if !validVolID.MatchString(volID) || strings.Contains(volID, "..") {
		return "", fmt.Errorf("invalid volume_id %q", volID)
	}
	return filepath.Join(d.disksDir(), volID+".img"), nil
}

func isMounted(target string) bool {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return false
	}
	clean := filepath.Clean(target)
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && filepath.Clean(fields[1]) == clean {
			return true
		}
	}
	return false
}

func (d *csiDriver) ensureNFSMounted(ctx context.Context) error {
	if err := os.MkdirAll(d.nfsMountDir, 0o755); err != nil {
		return fmt.Errorf("mkdir nfs mount dir: %w", err)
	}
	if d.nfsSource != "" && !isMounted(d.nfsMountDir) {
		out, err := d.runner.Run(ctx, "mount", "-t", "nfs4", "-o", "rw,hard,timeo=300,retrans=3,noatime", d.nfsSource, d.nfsMountDir)
		if err != nil && !isMounted(d.nfsMountDir) {
			return fmt.Errorf("mount nfs4 %s -> %s: %v: %s", d.nfsSource, d.nfsMountDir, err, strings.TrimSpace(string(out)))
		}
	}
	return os.MkdirAll(d.disksDir(), 0o755)
}

func (d *csiDriver) ensureExt4Image(ctx context.Context, volID string, sizeBytes int64) (string, error) {
	if sizeBytes < minSizeB {
		sizeBytes = defaultSizeB
	}
	if err := d.ensureNFSMounted(ctx); err != nil {
		return "", err
	}
	img, err := d.imgPath(volID)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(img); err == nil {
		return img, nil
	}

	tmpImg := img + ".creating"
	_ = os.Remove(tmpImg)
	f, err := os.OpenFile(tmpImg, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return "", fmt.Errorf("create sparse disk image: %w", err)
	}
	if err := f.Truncate(sizeBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpImg)
		return "", fmt.Errorf("truncate sparse disk image: %w", err)
	}
	_ = f.Close()

	// Format sparse ext4 with 0% reserved blocks and root dir owned/writable by arbitrary non-root UIDs [100000, 599999].
	out, err := d.runner.Run(ctx, "mkfs.ext4", "-F", "-m", "0", "-q", "-E", "root_owner=0:0", tmpImg)
	if err != nil {
		_ = os.Remove(tmpImg)
		return "", fmt.Errorf("mkfs.ext4 %s: %v: %s", tmpImg, err, strings.TrimSpace(string(out)))
	}

	// Briefly loop-mount to chmod 0777 root directory so non-root restricted pods can write immediately.
	initMnt, err := os.MkdirTemp("", "che-ext4-init-*")
	if err == nil {
		if mOut, mErr := d.runner.Run(ctx, "mount", "-t", "ext4", "-o", "loop", tmpImg, initMnt); mErr == nil {
			_ = os.Chmod(initMnt, 0o777)
			_, _ = d.runner.Run(ctx, "umount", initMnt)
		} else {
			log.Printf("che-nfs-ext4-csi: init chmod mount warning for %s: %v (%s)", volID, mErr, strings.TrimSpace(string(mOut)))
		}
		_ = os.RemoveAll(initMnt)
	}

	if err := os.Rename(tmpImg, img); err != nil {
		_ = os.Remove(tmpImg)
		return "", fmt.Errorf("finalize disk image %s: %w", img, err)
	}
	log.Printf("che-nfs-ext4-csi: created sparse ext4 disk image %s (%d GiB)", img, sizeBytes>>30)
	return img, nil
}

func (d *csiDriver) deleteExt4Image(ctx context.Context, volID string) error {
	if err := d.ensureNFSMounted(ctx); err != nil {
		return err
	}
	img, err := d.imgPath(volID)
	if err != nil {
		return err
	}
	if err := os.Remove(img); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove disk image %s: %w", img, err)
	}
	log.Printf("che-nfs-ext4-csi: deleted ext4 disk image %s", img)
	return nil
}

func (d *csiDriver) publishVolume(ctx context.Context, volID, targetPath string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if strings.TrimSpace(targetPath) == "" {
		return errors.New("target_path is required")
	}
	img, err := d.ensureExt4Image(ctx, volID, defaultSizeB)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(targetPath, 0o777); err != nil {
		return fmt.Errorf("mkdir target_path %s: %w", targetPath, err)
	}
	if isMounted(targetPath) {
		return nil
	}
	out, err := d.runner.Run(ctx, "mount", "-t", "ext4", "-o", "loop,noatime", img, targetPath)
	if err != nil {
		return fmt.Errorf("loop-mount %s -> %s: %v: %s", img, targetPath, err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(targetPath, 0o777)
	log.Printf("che-nfs-ext4-csi: mounted ext4 image %s -> %s", img, targetPath)
	return nil
}

func (d *csiDriver) unpublishVolume(ctx context.Context, volID, targetPath string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if strings.TrimSpace(targetPath) == "" {
		return errors.New("target_path is required")
	}
	if isMounted(targetPath) {
		out, err := d.runner.Run(ctx, "umount", targetPath)
		if err != nil && isMounted(targetPath) {
			return fmt.Errorf("umount %s: %v: %s", targetPath, err, strings.TrimSpace(string(out)))
		}
		log.Printf("che-nfs-ext4-csi: unmounted %s (volume=%s)", targetPath, volID)
	}
	_ = os.Remove(targetPath)
	return nil
}

// --- Minimal Zero-Dependency Protobuf Wire Helpers ---

func appendVarint(b []byte, v uint64) []byte {
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendTag(b []byte, field uint64, wireType uint64) []byte {
	return appendVarint(b, (field<<3)|wireType)
}

func appendBytesField(b []byte, field uint64, data []byte) []byte {
	if len(data) == 0 {
		return b
	}
	b = appendTag(b, field, 2)
	b = appendVarint(b, uint64(len(data)))
	return append(b, data...)
}

func appendStringField(b []byte, field uint64, s string) []byte {
	return appendBytesField(b, field, []byte(s))
}

func appendInt64Field(b []byte, field uint64, v int64) []byte {
	if v == 0 {
		return b
	}
	b = appendTag(b, field, 0)
	return appendVarint(b, uint64(v))
}

type pbField struct {
	num      uint64
	wireType uint64
	varint   uint64
	bytes    []byte
}

func decodeFields(data []byte) ([]pbField, error) {
	var out []pbField
	for len(data) > 0 {
		tag, n := binary.Uvarint(data)
		if n <= 0 {
			return nil, errors.New("malformed protobuf tag")
		}
		data = data[n:]
		f := pbField{num: tag >> 3, wireType: tag & 7}
		switch f.wireType {
		case 0:
			v, m := binary.Uvarint(data)
			if m <= 0 {
				return nil, errors.New("malformed varint")
			}
			f.varint = v
			data = data[m:]
		case 2:
			l, m := binary.Uvarint(data)
			if m <= 0 || int(l) > len(data[m:]) {
				return nil, errors.New("malformed length-delimited field")
			}
			f.bytes = data[m : m+int(l)]
			data = data[m+int(l):]
		case 1:
			if len(data) < 8 {
				return nil, errors.New("truncated fixed64")
			}
			data = data[8:]
		case 5:
			if len(data) < 4 {
				return nil, errors.New("truncated fixed32")
			}
			data = data[4:]
		default:
			return nil, fmt.Errorf("unsupported wire type %d", f.wireType)
		}
		out = append(out, f)
	}
	return out, nil
}

// --- Zero-Dependency gRPC over HTTP/2 (h2c) CSI v1 Handler ---

func writeGRPCResponse(w http.ResponseWriter, payload []byte, grpcCode int, grpcMsg string) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
	w.WriteHeader(http.StatusOK)
	if grpcCode == 0 {
		var hdr [5]byte
		hdr[0] = 0
		binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
		_, _ = w.Write(hdr[:])
		if len(payload) > 0 {
			_, _ = w.Write(payload)
		}
	}
	w.Header().Set("Grpc-Status", fmt.Sprintf("%d", grpcCode))
	if grpcMsg != "" {
		w.Header().Set("Grpc-Message", strings.ReplaceAll(grpcMsg, "\n", " "))
	}
}

func readGRPCFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, nil
		}
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, errors.New("compressed gRPC frames unsupported")
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	if n > 4<<20 {
		return nil, errors.New("gRPC frame too large")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (d *csiDriver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqBytes, err := readGRPCFrame(r.Body)
	if err != nil {
		writeGRPCResponse(w, nil, 3, err.Error())
		return
	}
	fields, err := decodeFields(reqBytes)
	if err != nil {
		writeGRPCResponse(w, nil, 3, err.Error())
		return
	}

	switch r.URL.Path {
	case "/csi.v1.Identity/GetPluginInfo":
		var resp []byte
		resp = appendStringField(resp, 1, driverName)
		resp = appendStringField(resp, 2, driverVersion)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Identity/GetPluginCapabilities":
		// PluginCapability { service: Service { type: CONTROLLER_SERVICE(1) } }
		svc := appendInt64Field(nil, 1, 1)
		capMsg := appendBytesField(nil, 1, svc)
		resp := appendBytesField(nil, 1, capMsg)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Identity/Probe":
		// BoolValue { value: true }
		bv := appendInt64Field(nil, 1, 1)
		resp := appendBytesField(nil, 1, bv)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Controller/ControllerGetCapabilities":
		// ControllerServiceCapability { rpc: RPC { type: CREATE_DELETE_VOLUME(1) } }
		rpc := appendInt64Field(nil, 1, 1)
		capMsg := appendBytesField(nil, 1, rpc)
		resp := appendBytesField(nil, 1, capMsg)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Controller/CreateVolume":
		var name string
		var capBytes int64 = defaultSizeB
		for _, f := range fields {
			if f.num == 1 && f.wireType == 2 {
				name = string(f.bytes)
			} else if f.num == 2 && f.wireType == 2 {
				if sub, err := decodeFields(f.bytes); err == nil {
					for _, sf := range sub {
						if sf.num == 1 && sf.wireType == 0 && int64(sf.varint) > 0 {
							capBytes = int64(sf.varint)
						}
					}
				}
			}
		}
		if name == "" {
			writeGRPCResponse(w, nil, 3, "volume name required")
			return
		}
		if _, err := d.ensureExt4Image(r.Context(), name, capBytes); err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		var vol []byte
		vol = appendInt64Field(vol, 1, capBytes)
		vol = appendStringField(vol, 2, name)
		resp := appendBytesField(nil, 1, vol)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Controller/DeleteVolume":
		var volID string
		for _, f := range fields {
			if f.num == 1 && f.wireType == 2 {
				volID = string(f.bytes)
			}
		}
		if err := d.deleteExt4Image(r.Context(), volID); err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		writeGRPCResponse(w, nil, 0, "")

	case "/csi.v1.Node/NodeGetInfo":
		resp := appendStringField(nil, 1, d.nodeID)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Node/NodeGetCapabilities":
		writeGRPCResponse(w, nil, 0, "")

	case "/csi.v1.Node/NodePublishVolume":
		var volID, targetPath string
		for _, f := range fields {
			if f.num == 1 && f.wireType == 2 {
				volID = string(f.bytes)
			} else if f.num == 4 && f.wireType == 2 {
				targetPath = string(f.bytes)
			}
		}
		if err := d.publishVolume(r.Context(), volID, targetPath); err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		writeGRPCResponse(w, nil, 0, "")

	case "/csi.v1.Node/NodeUnpublishVolume":
		var volID, targetPath string
		for _, f := range fields {
			if f.num == 1 && f.wireType == 2 {
				volID = string(f.bytes)
			} else if f.num == 2 && f.wireType == 2 {
				targetPath = string(f.bytes)
			}
		}
		if err := d.unpublishVolume(r.Context(), volID, targetPath); err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		writeGRPCResponse(w, nil, 0, "")

	default:
		writeGRPCResponse(w, nil, 12, "unimplemented CSI method: "+r.URL.Path)
	}
}

func main() {
	var endpoint, nodeID, nfsSource, nfsMountDir string
	flag.StringVar(&endpoint, "endpoint", "/csi/csi.sock", "CSI Unix domain socket path")
	flag.StringVar(&nodeID, "node-id", os.Getenv("NODE_NAME"), "Kubernetes node name")
	flag.StringVar(&nfsSource, "nfs-source", os.Getenv("CHE_NFS_SOURCE"), "NFSv4 export (e.g. 10.50.10.121:/srv/che-shared-nfs)")
	flag.StringVar(&nfsMountDir, "nfs-mount-dir", "/var/lib/che-nfs-ext4/nfs", "Local node mountpoint for NFSv4 export")
	flag.Parse()

	sockPath := strings.TrimPrefix(endpoint, "unix://")
	if nodeID == "" {
		nodeID, _ = os.Hostname()
	}
	_ = os.MkdirAll(filepath.Dir(sockPath), 0o755)
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		log.Fatalf("che-nfs-ext4-csi: listen unix %s: %v", sockPath, err)
	}
	_ = os.Chmod(sockPath, 0o660)

	drv := &csiDriver{
		nodeID:      nodeID,
		nfsSource:   nfsSource,
		nfsMountDir: nfsMountDir,
		runner:      execRunner{},
	}

	var protos http.Protocols
	protos.SetUnencryptedHTTP2(true)
	protos.SetHTTP1(true)
	srv := &http.Server{
		Handler:           drv,
		Protocols:         &protos,
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	log.Printf("che-nfs-ext4-csi %s listening on unix://%s (node=%s nfs=%s)", driverVersion, sockPath, nodeID, nfsSource)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("che-nfs-ext4-csi: serve: %v", err)
	}
}
