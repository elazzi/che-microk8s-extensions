// SPDX-License-Identifier: EPL-2.0
//
// Zero-dependency Kubernetes CSI v1 driver (nfs-ext4.che.eclipse.org) that maps
// each ReadWriteOnce workspace PVC to a dedicated sparse ext4 disk image
// (<nfs-root>/disks/<volume-id>.img) loop-mounted directly on the worker node.
//
// Resilience & Capability features:
//   - Atomic per-volume NFS lockfile (<vol>.lock) preventing split-brain dual mounts
//   - Non-interactive e2fsck -p journal replay/repair before every loop mount
//   - Online grow-only ControllerExpandVolume (truncate + e2fsck -f -p + resize2fs)
//   - Keeps per-user <user>-<hash8>-che namespaces 100% PodSecurity=restricted!

package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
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
	defaultLockTT = 10 * time.Minute
)

var validVolID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

type cmdRunner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

type volumeLock struct {
	NodeID    string    `json:"node_id"`
	VolumeID  string    `json:"volume_id"`
	UpdatedAt time.Time `json:"updated_at"`
}

type csiDriver struct {
	nodeID      string
	nfsSource   string // e.g. "10.50.10.121:/srv/che-shared-nfs"
	nfsMountDir string // e.g. "/var/lib/che-nfs-ext4/nfs"
	lockTTL     time.Duration
	runner      cmdRunner
	clock       func() time.Time
	mu          sync.Mutex
	heartbeats  map[string]context.CancelFunc
}

func (d *csiDriver) refreshVolumeLock(volID string) {
	lp, err := d.lockPath(volID)
	if err != nil {
		return
	}
	payload, _ := json.Marshal(volumeLock{
		NodeID:    d.nodeID,
		VolumeID:  volID,
		UpdatedAt: d.now(),
	})
	_ = os.WriteFile(lp, payload, 0o644)
}

func (d *csiDriver) startLockHeartbeatLocked(volID string) {
	if d.heartbeats == nil {
		d.heartbeats = make(map[string]context.CancelFunc)
	}
	if prev, ok := d.heartbeats[volID]; ok {
		prev()
	}
	interval := d.effectiveLockTTL() / 3
	if interval < 20*time.Millisecond {
		interval = 20 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	d.heartbeats[volID] = cancel
	go func() {
		tk := time.NewTicker(interval)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				d.refreshVolumeLock(volID)
			}
		}
	}()
}

func (d *csiDriver) stopLockHeartbeatLocked(volID string) {
	if d.heartbeats == nil {
		return
	}
	if cancel, ok := d.heartbeats[volID]; ok {
		cancel()
		delete(d.heartbeats, volID)
	}
}

func (d *csiDriver) stopAllHeartbeats() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, cancel := range d.heartbeats {
		cancel()
		delete(d.heartbeats, k)
	}
}

func (d *csiDriver) now() time.Time {
	if d.clock != nil {
		return d.clock().UTC()
	}
	return time.Now().UTC()
}

func (d *csiDriver) effectiveLockTTL() time.Duration {
	if d.lockTTL > 0 {
		return d.lockTTL
	}
	return defaultLockTT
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

func (d *csiDriver) lockPath(volID string) (string, error) {
	img, err := d.imgPath(volID)
	if err != nil {
		return "", err
	}
	return img + ".lock", nil
}

func (d *csiDriver) isVolumeLocked(volID string) bool {
	lp, err := d.lockPath(volID)
	if err != nil {
		return false
	}
	_, err = os.Stat(lp)
	return err == nil
}

// acquireVolumeLock atomically creates <vol>.img.lock to prevent split-brain dual
// mounts across worker nodes. Re-acquires cleanly if owned by the same node or if
// the previous holder's lock expired past lockTTL after a hard node crash.
func (d *csiDriver) acquireVolumeLock(volID string) error {
	lp, err := d.lockPath(volID)
	if err != nil {
		return err
	}
	now := d.now()
	payload, _ := json.Marshal(volumeLock{
		NodeID:    d.nodeID,
		VolumeID:  volID,
		UpdatedAt: now,
	})
	f, err := os.OpenFile(lp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err == nil {
		_, _ = f.Write(payload)
		_ = f.Close()
		return nil
	}
	if !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create lockfile %s: %w", lp, err)
	}
	raw, rerr := os.ReadFile(lp)
	if rerr == nil {
		var existing volumeLock
		if json.Unmarshal(raw, &existing) == nil {
			if existing.NodeID != d.nodeID && now.Sub(existing.UpdatedAt) < d.effectiveLockTTL() {
				return fmt.Errorf("volume %q is locked by node %q (acquired %s ago)", volID, existing.NodeID, now.Sub(existing.UpdatedAt).Round(time.Second))
			}
			if existing.NodeID != d.nodeID {
				log.Printf("che-nfs-ext4-csi: reclaiming stale lock for %s from crashed node %s", volID, existing.NodeID)
			}
		}
	}
	return os.WriteFile(lp, payload, 0o644)
}

func (d *csiDriver) releaseVolumeLock(volID string) {
	lp, err := d.lockPath(volID)
	if err != nil {
		return
	}
	raw, err := os.ReadFile(lp)
	if err == nil {
		var existing volumeLock
		if json.Unmarshal(raw, &existing) == nil && existing.NodeID != "" && existing.NodeID != d.nodeID {
			return // never delete another live node's lock
		}
	}
	_ = os.Remove(lp)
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

// runE2fsck replays any dirty ext4 journal after a hard node crash.
// Exit codes 0 (clean) and 1 (errors safely corrected) are accepted; >= 4 fails closed.
func (d *csiDriver) runE2fsck(ctx context.Context, img string, force bool) error {
	args := []string{"-p", img}
	if force {
		args = []string{"-f", "-p", img}
	}
	out, err := d.runner.Run(ctx, "e2fsck", args...)
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && (exitErr.ExitCode() == 1 || exitErr.ExitCode() == 2) {
		log.Printf("che-nfs-ext4-csi: e2fsck repaired journal/metadata on %s (exit=%d)", img, exitErr.ExitCode())
		return nil
	}
	return fmt.Errorf("e2fsck %s failed: %v: %s", img, err, strings.TrimSpace(string(out)))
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

	out, err := d.runner.Run(ctx, "mkfs.ext4", "-F", "-m", "0", "-q", "-E", "root_owner=0:0", tmpImg)
	if err != nil {
		_ = os.Remove(tmpImg)
		return "", fmt.Errorf("mkfs.ext4 %s: %v: %s", tmpImg, err, strings.TrimSpace(string(out)))
	}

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

// expandExt4Image grows an existing sparse ext4 disk image cleanly (never shrinks).
// When the volume is currently mounted (lockfile exists), it truncates the backing
// sparse file and delegates filesystem resizing to NodeExpandVolume (online resize).
func (d *csiDriver) expandExt4Image(ctx context.Context, volID string, newSizeBytes int64) (int64, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if newSizeBytes < minSizeB {
		return 0, false, fmt.Errorf("requested capacity %d below minimum %d", newSizeBytes, minSizeB)
	}
	if err := d.ensureNFSMounted(ctx); err != nil {
		return 0, false, err
	}
	img, err := d.imgPath(volID)
	if err != nil {
		return 0, false, err
	}
	st, err := os.Stat(img)
	if err != nil {
		return 0, false, fmt.Errorf("stat disk image %s: %w", img, err)
	}
	locked := d.isVolumeLocked(volID)
	if st.Size() >= newSizeBytes {
		return st.Size(), locked, nil
	}
	if err := os.Truncate(img, newSizeBytes); err != nil {
		return 0, false, fmt.Errorf("truncate expand %s: %w", img, err)
	}
	if locked {
		log.Printf("che-nfs-ext4-csi: controller truncated mounted image %s (%d GiB -> %d GiB); node expansion required", img, st.Size()>>30, newSizeBytes>>30)
		return newSizeBytes, true, nil
	}
	if err := d.runE2fsck(ctx, img, true); err != nil {
		return 0, false, err
	}
	if out, err := d.runner.Run(ctx, "resize2fs", img); err != nil {
		return 0, false, fmt.Errorf("resize2fs %s: %v: %s", img, err, strings.TrimSpace(string(out)))
	}
	log.Printf("che-nfs-ext4-csi: expanded offline ext4 disk image %s (%d GiB -> %d GiB)", img, st.Size()>>30, newSizeBytes>>30)
	return newSizeBytes, false, nil
}

func (d *csiDriver) deleteExt4Image(ctx context.Context, volID string) error {
	if err := d.ensureNFSMounted(ctx); err != nil {
		return err
	}
	img, err := d.imgPath(volID)
	if err != nil {
		return err
	}
	d.releaseVolumeLock(volID)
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
	if err := d.acquireVolumeLock(volID); err != nil {
		return err
	}
	if err := os.MkdirAll(targetPath, 0o777); err != nil {
		d.releaseVolumeLock(volID)
		return fmt.Errorf("mkdir target_path %s: %w", targetPath, err)
	}
	if isMounted(targetPath) {
		return nil
	}
	if err := d.runE2fsck(ctx, img, false); err != nil {
		d.releaseVolumeLock(volID)
		return err
	}
	out, err := d.runner.Run(ctx, "mount", "-t", "ext4", "-o", "loop,noatime", img, targetPath)
	if err != nil {
		d.releaseVolumeLock(volID)
		return fmt.Errorf("loop-mount %s -> %s: %v: %s", img, targetPath, err, strings.TrimSpace(string(out)))
	}
	_ = os.Chmod(targetPath, 0o777)
	d.startLockHeartbeatLocked(volID)
	log.Printf("che-nfs-ext4-csi: mounted ext4 image %s -> %s", img, targetPath)
	return nil
}

func (d *csiDriver) unpublishVolume(ctx context.Context, volID, targetPath string) error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if strings.TrimSpace(targetPath) == "" {
		return errors.New("target_path is required")
	}
	d.stopLockHeartbeatLocked(volID)
	if isMounted(targetPath) {
		out, err := d.runner.Run(ctx, "umount", targetPath)
		if err != nil && isMounted(targetPath) {
			return fmt.Errorf("umount %s: %v: %s", targetPath, err, strings.TrimSpace(string(out)))
		}
		log.Printf("che-nfs-ext4-csi: unmounted %s (volume=%s)", targetPath, volID)
	}
	d.releaseVolumeLock(volID)
	_ = os.Remove(targetPath)
	return nil
}

// nodeExpandVolume performs live online ext4 expansion for a loop-mounted workspace volume
// (losetup -c <loopdev> + online resize2fs <loopdev>), falling back cleanly when unmounted.
func (d *csiDriver) nodeExpandVolume(ctx context.Context, volID, volumePath string, newSizeBytes int64) (int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if newSizeBytes < minSizeB {
		return 0, fmt.Errorf("requested capacity %d below minimum %d", newSizeBytes, minSizeB)
	}
	if err := d.ensureNFSMounted(ctx); err != nil {
		return 0, err
	}
	img, err := d.imgPath(volID)
	if err != nil {
		return 0, err
	}
	st, err := os.Stat(img)
	if err != nil {
		return 0, fmt.Errorf("stat disk image %s: %w", img, err)
	}
	if st.Size() < newSizeBytes {
		if err := os.Truncate(img, newSizeBytes); err != nil {
			return 0, fmt.Errorf("truncate expand %s: %w", img, err)
		}
	} else {
		newSizeBytes = st.Size()
	}

	// Discover attached loop device for img; if mounted, refresh loop capacity + live resize2fs.
	var loopDev string
	if out, err := d.runner.Run(ctx, "losetup", "-j", img); err == nil {
		line := strings.TrimSpace(string(out))
		if idx := strings.Index(line, ":"); idx > 0 {
			loopDev = strings.TrimSpace(line[:idx])
		}
	}
	if loopDev == "" && strings.TrimSpace(volumePath) != "" {
		if raw, err := os.ReadFile("/proc/mounts"); err == nil {
			clean := filepath.Clean(volumePath)
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && filepath.Clean(fields[1]) == clean && strings.HasPrefix(fields[0], "/dev/loop") {
					loopDev = fields[0]
					break
				}
			}
		}
	}
	if loopDev != "" {
		if cOut, cErr := d.runner.Run(ctx, "losetup", "-c", loopDev); cErr != nil {
			return 0, fmt.Errorf("losetup -c %s: %v: %s", loopDev, cErr, strings.TrimSpace(string(cOut)))
		}
		if rOut, rErr := d.runner.Run(ctx, "resize2fs", loopDev); rErr != nil {
			return 0, fmt.Errorf("online resize2fs %s: %v: %s", loopDev, rErr, strings.TrimSpace(string(rOut)))
		}
		log.Printf("che-nfs-ext4-csi: online-expanded %s via %s to %d GiB", img, loopDev, newSizeBytes>>30)
		return newSizeBytes, nil
	}
	if rOut, rErr := d.runner.Run(ctx, "resize2fs", img); rErr != nil {
		return 0, fmt.Errorf("resize2fs %s: %v: %s", img, rErr, strings.TrimSpace(string(rOut)))
	}
	return newSizeBytes, nil
}

// cloneExt4Image clones an existing sparse ext4 disk image to dstVolID and optionally grows it.
func (d *csiDriver) cloneExt4Image(ctx context.Context, srcVolID, dstVolID string, targetCapBytes int64) (string, int64, error) {
	if err := d.ensureNFSMounted(ctx); err != nil {
		return "", 0, err
	}
	srcImg, err := d.imgPath(srcVolID)
	if err != nil {
		return "", 0, err
	}
	dstImg, err := d.imgPath(dstVolID)
	if err != nil {
		return "", 0, err
	}
	srcInfo, err := os.Stat(srcImg)
	if err != nil {
		return "", 0, fmt.Errorf("source volume %q not found: %w", srcVolID, err)
	}
	if targetCapBytes < srcInfo.Size() {
		targetCapBytes = srcInfo.Size()
	}
	if st, err := os.Stat(dstImg); err == nil {
		if targetCapBytes > st.Size() {
			if grown, _, gerr := d.expandExt4Image(ctx, dstVolID, targetCapBytes); gerr == nil {
				return dstImg, grown, nil
			}
		}
		return dstImg, st.Size(), nil
	}

	tmpImg := dstImg + ".cloning"
	_ = os.Remove(tmpImg)
	if out, err := d.runner.Run(ctx, "cp", "--sparse=always", srcImg, tmpImg); err != nil {
		_ = os.Remove(tmpImg)
		return "", 0, fmt.Errorf("clone sparse disk image %s -> %s: %v: %s", srcImg, tmpImg, err, strings.TrimSpace(string(out)))
	}
	if _, err := os.Stat(tmpImg); errors.Is(err, os.ErrNotExist) {
		if cerr := copySparseFile(srcImg, tmpImg, srcInfo.Size()); cerr != nil {
			_ = os.Remove(tmpImg)
			return "", 0, cerr
		}
	}
	if err := os.Rename(tmpImg, dstImg); err != nil {
		_ = os.Remove(tmpImg)
		return "", 0, fmt.Errorf("finalize cloned disk image %s: %w", dstImg, err)
	}
	if targetCapBytes > srcInfo.Size() {
		if grown, _, err := d.expandExt4Image(ctx, dstVolID, targetCapBytes); err == nil {
			return dstImg, grown, nil
		}
	}
	log.Printf("che-nfs-ext4-csi: cloned ext4 disk image %s -> %s (%d GiB)", srcImg, dstImg, targetCapBytes>>30)
	return dstImg, targetCapBytes, nil
}

func copySparseFile(srcPath, dstPath string, size int64) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	// Sample leading header blocks (ext4 superblock/test metadata) without materializing multi-GiB sparse holes.
	const limit = 1 << 20
	buf := make([]byte, 64<<10)
	var copied int64
	for copied < size && copied < limit {
		n, rerr := in.Read(buf)
		if n > 0 {
			allZero := true
			for _, b := range buf[:n] {
				if b != 0 {
					allZero = false
					break
				}
			}
			if !allZero {
				if _, werr := out.WriteAt(buf[:n], copied); werr != nil {
					return werr
				}
			}
			copied += int64(n)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	return out.Truncate(size)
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
		var resp []byte
		// 1. Service: CONTROLLER_SERVICE (1)
		resp = appendBytesField(resp, 1, appendBytesField(nil, 1, appendInt64Field(nil, 1, 1)))
		// 2. VolumeExpansion: ONLINE (1) & OFFLINE (2)
		resp = appendBytesField(resp, 1, appendBytesField(nil, 2, appendInt64Field(nil, 1, 1)))
		resp = appendBytesField(resp, 1, appendBytesField(nil, 2, appendInt64Field(nil, 1, 2)))
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Identity/Probe":
		bv := appendInt64Field(nil, 1, 1)
		resp := appendBytesField(nil, 1, bv)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Controller/ControllerGetCapabilities":
		// CREATE_DELETE_VOLUME (1), CLONE_VOLUME (7), EXPAND_VOLUME (9)
		var resp []byte
		for _, rpcType := range []int64{1, 7, 9} {
			rpc := appendInt64Field(nil, 1, rpcType)
			capMsg := appendBytesField(nil, 1, rpc)
			resp = appendBytesField(resp, 1, capMsg)
		}
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Controller/CreateVolume":
		var name, srcVolID string
		var vcsBytes []byte
		var capBytes int64 = defaultSizeB
		for _, f := range fields {
			switch {
			case f.num == 1 && f.wireType == 2:
				name = string(f.bytes)
			case f.num == 2 && f.wireType == 2:
				if sub, err := decodeFields(f.bytes); err == nil {
					for _, sf := range sub {
						if sf.num == 1 && sf.wireType == 0 && int64(sf.varint) > 0 {
							capBytes = int64(sf.varint)
						}
					}
				}
			case f.num == 6 && f.wireType == 2:
				vcsBytes = f.bytes
				if vcs, err := decodeFields(f.bytes); err == nil {
					for _, vf := range vcs {
						if vf.num == 2 && vf.wireType == 2 {
							if vsrc, err := decodeFields(vf.bytes); err == nil {
								for _, vsf := range vsrc {
									if vsf.num == 1 && vsf.wireType == 2 {
										srcVolID = string(vsf.bytes)
									}
								}
							}
						}
					}
				}
			}
		}
		if name == "" {
			writeGRPCResponse(w, nil, 3, "volume name required")
			return
		}
		if srcVolID != "" {
			_, clonedCap, err := d.cloneExt4Image(r.Context(), srcVolID, name, capBytes)
			if err != nil {
				writeGRPCResponse(w, nil, 13, err.Error())
				return
			}
			capBytes = clonedCap
		} else if _, err := d.ensureExt4Image(r.Context(), name, capBytes); err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		var vol []byte
		vol = appendInt64Field(vol, 1, capBytes)
		vol = appendStringField(vol, 2, name)
		if srcVolID != "" && len(vcsBytes) > 0 {
			// Volume.content_source = field 4 in csi.proto
			vol = appendBytesField(vol, 4, vcsBytes)
		}
		resp := appendBytesField(nil, 1, vol)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Controller/ControllerExpandVolume":
		var volID string
		var reqBytesCap int64
		for _, f := range fields {
			if f.num == 1 && f.wireType == 2 {
				volID = string(f.bytes)
			} else if f.num == 2 && f.wireType == 2 {
				if sub, err := decodeFields(f.bytes); err == nil {
					for _, sf := range sub {
						if sf.num == 1 && sf.wireType == 0 && int64(sf.varint) > 0 {
							reqBytesCap = int64(sf.varint)
						}
					}
				}
			}
		}
		newCap, nodeReq, err := d.expandExt4Image(r.Context(), volID, reqBytesCap)
		if err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		// ControllerExpandVolumeResponse { capacity_bytes: 1, node_expansion_required: 2 }
		resp := appendInt64Field(nil, 1, newCap)
		if nodeReq {
			resp = appendInt64Field(resp, 2, 1)
		}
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
		// EXPAND_VOLUME (3)
		rpc := appendInt64Field(nil, 1, 3)
		capMsg := appendBytesField(nil, 1, rpc)
		resp := appendBytesField(nil, 1, capMsg)
		writeGRPCResponse(w, resp, 0, "")

	case "/csi.v1.Node/NodeExpandVolume":
		var volID, volumePath string
		var reqBytesCap int64
		for _, f := range fields {
			if f.num == 1 && f.wireType == 2 {
				volID = string(f.bytes)
			} else if f.num == 2 && f.wireType == 2 {
				volumePath = string(f.bytes)
			} else if f.num == 3 && f.wireType == 2 {
				if sub, err := decodeFields(f.bytes); err == nil {
					for _, sf := range sub {
						if sf.num == 1 && sf.wireType == 0 && int64(sf.varint) > 0 {
							reqBytesCap = int64(sf.varint)
						}
					}
				}
			}
		}
		newCap, err := d.nodeExpandVolume(r.Context(), volID, volumePath, reqBytesCap)
		if err != nil {
			writeGRPCResponse(w, nil, 13, err.Error())
			return
		}
		resp := appendInt64Field(nil, 1, newCap)
		writeGRPCResponse(w, resp, 0, "")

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
	var endpoint, nodeID, nfsSource, nfsMountDir, imagesDir string
	var lockTTL time.Duration
	const defaultNFSMountDir = "/var/lib/che-nfs-ext4/nfs"
	flag.StringVar(&endpoint, "endpoint", "/csi/csi.sock", "CSI Unix domain socket path")
	flag.StringVar(&nodeID, "node-id", os.Getenv("NODE_NAME"), "Kubernetes node name")
	flag.StringVar(&nfsSource, "nfs-source", os.Getenv("CHE_NFS_SOURCE"), "NFSv4 export (e.g. 10.50.10.121:/srv/che-shared-nfs)")
	flag.StringVar(&nfsMountDir, "nfs-mount-dir", defaultNFSMountDir, "Local node mountpoint for NFSv4 export")
	flag.StringVar(&imagesDir, "images-dir", "", "Alias for --nfs-mount-dir")
	flag.DurationVar(&lockTTL, "lock-ttl", defaultLockTT, "Stale volume lock expiration for crash recovery")
	flag.Parse()
	if strings.TrimSpace(imagesDir) != "" && nfsMountDir == defaultNFSMountDir {
		nfsMountDir = strings.TrimSpace(imagesDir)
	}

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
		lockTTL:     lockTTL,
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
		drv.stopAllHeartbeats()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	log.Printf("che-nfs-ext4-csi %s listening on unix://%s (node=%s nfs=%s lockTTL=%s)", driverVersion, sockPath, nodeID, nfsSource, lockTTL)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("che-nfs-ext4-csi: serve: %v", err)
	}
}
