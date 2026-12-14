// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu   sync.Mutex
	cmds []string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	f.mu.Unlock()
	if name == "losetup" && len(args) >= 2 && args[0] == "-j" {
		return []byte("/dev/loop7: [0042]:123 (" + args[1] + ")\n"), nil
	}
	return []byte("ok"), nil
}

func (f *fakeRunner) hasCmd(substr string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.Contains(c, substr) {
			return true
		}
	}
	return false
}

func grpcFrame(payload []byte) *bytes.Reader {
	var buf bytes.Buffer
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	buf.Write(hdr[:])
	buf.Write(payload)
	return bytes.NewReader(buf.Bytes())
}

func TestCSIDriver_FullLifecycleLockingE2fsckAndExpand(t *testing.T) {
	tmp := t.TempDir()
	now := time.Date(2026, 12, 13, 20, 0, 0, 0, time.UTC)
	fr := &fakeRunner{}
	drv := &csiDriver{
		nodeID:      "worker-node-1",
		nfsMountDir: tmp,
		lockTTL:     5 * time.Minute,
		runner:      fr,
		clock:       func() time.Time { return now },
	}

	call := func(d *csiDriver, method string, reqPayload []byte) (*httptest.ResponseRecorder, []pbField) {
		req := httptest.NewRequest(http.MethodPost, method, grpcFrame(reqPayload))
		rec := httptest.NewRecorder()
		d.ServeHTTP(rec, req)
		if rec.Header().Get("Grpc-Status") != "0" {
			t.Fatalf("%s failed: status=%s msg=%s", method, rec.Header().Get("Grpc-Status"), rec.Header().Get("Grpc-Message"))
		}
		body, err := readGRPCFrame(rec.Body)
		if err != nil {
			t.Fatalf("%s readGRPCFrame: %v", method, err)
		}
		fields, err := decodeFields(body)
		if err != nil {
			t.Fatalf("%s decodeFields: %v", method, err)
		}
		return rec, fields
	}

	// 1. Identity & Capabilities
	_, info := call(drv, "/csi.v1.Identity/GetPluginInfo", nil)
	if len(info) < 2 || string(info[0].bytes) != driverName {
		t.Fatalf("unexpected GetPluginInfo: %+v", info)
	}
	_, caps := call(drv, "/csi.v1.Identity/GetPluginCapabilities", nil)
	if len(caps) != 3 {
		t.Fatalf("expected 3 plugin capabilities (CONTROLLER_SERVICE, ONLINE, OFFLINE), got %d", len(caps))
	}
	call(drv, "/csi.v1.Identity/Probe", nil)
	call(drv, "/csi.v1.Controller/ControllerGetCapabilities", nil)

	// 2. CreateVolume (2 GiB sparse ext4 image)
	var createReq []byte
	createReq = appendStringField(createReq, 1, "pvc-ws-java-1")
	createReq = appendBytesField(createReq, 2, appendInt64Field(nil, 1, 2<<30))
	call(drv, "/csi.v1.Controller/CreateVolume", createReq)
	imgFile := filepath.Join(tmp, "disks", "pvc-ws-java-1.img")
	if st, err := os.Stat(imgFile); err != nil || st.Size() != 2<<30 {
		t.Fatalf("expected 2GiB sparse image, stat=%v err=%v", st, err)
	}

	// 3. Online ControllerExpandVolume (2 GiB -> 5 GiB, runs e2fsck -f -p + resize2fs)
	var expReq []byte
	expReq = appendStringField(expReq, 1, "pvc-ws-java-1")
	expReq = appendBytesField(expReq, 2, appendInt64Field(nil, 1, 5<<30))
	call(drv, "/csi.v1.Controller/ControllerExpandVolume", expReq)
	if st, err := os.Stat(imgFile); err != nil || st.Size() != 5<<30 {
		t.Fatalf("expected expanded 5GiB image, stat=%v err=%v", st, err)
	}
	if !fr.hasCmd("resize2fs") || !fr.hasCmd("e2fsck -f -p") {
		t.Fatalf("expected e2fsck -f -p and resize2fs invoked, cmds=%v", fr.cmds)
	}

	// 4. NodePublishVolume acquires lockfile + runs e2fsck -p + mounts
	call(drv, "/csi.v1.Node/NodeGetInfo", nil)
	call(drv, "/csi.v1.Node/NodeGetCapabilities", nil)
	target := filepath.Join(tmp, "pod-mount")
	var pubReq []byte
	pubReq = appendStringField(pubReq, 1, "pvc-ws-java-1")
	pubReq = appendStringField(pubReq, 4, target)
	call(drv, "/csi.v1.Node/NodePublishVolume", pubReq)
	if !fr.hasCmd("e2fsck -p") {
		t.Fatalf("expected e2fsck -p before mount, cmds=%v", fr.cmds)
	}

	// 5. Split-brain protection: Node 2 MUST be rejected while Node 1 holds active lock!
	drv2 := &csiDriver{
		nodeID:      "worker-node-2",
		nfsMountDir: tmp,
		lockTTL:     5 * time.Minute,
		runner:      fr,
		clock:       func() time.Time { return now },
	}
	recConflict := httptest.NewRecorder()
	drv2.ServeHTTP(recConflict, httptest.NewRequest(http.MethodPost, "/csi.v1.Node/NodePublishVolume", grpcFrame(pubReq)))
	if recConflict.Header().Get("Grpc-Status") == "0" {
		t.Fatalf("expected Node 2 publish rejected while Node 1 holds active volume lock")
	}

	// 6. Crash recovery: after lockTTL expires (6m > 5m), Node 2 cleanly reclaims stale lock!
	now = now.Add(6 * time.Minute)
	call(drv2, "/csi.v1.Node/NodePublishVolume", pubReq)

	// 7. Unpublish + DeleteVolume cleans up .img and .lock
	var unpubReq []byte
	unpubReq = appendStringField(unpubReq, 1, "pvc-ws-java-1")
	unpubReq = appendStringField(unpubReq, 2, target)
	call(drv2, "/csi.v1.Node/NodeUnpublishVolume", unpubReq)

	delReq := appendStringField(nil, 1, "pvc-ws-java-1")
	call(drv, "/csi.v1.Controller/DeleteVolume", delReq)
	if _, err := os.Stat(imgFile); !os.IsNotExist(err) {
		t.Fatalf("expected disk image deleted")
	}

	// 8. Error paths: unimplemented method & path traversal rejected
	recUnimpl := httptest.NewRecorder()
	drv.ServeHTTP(recUnimpl, httptest.NewRequest(http.MethodPost, "/csi.v1.Node/Unknown", grpcFrame(nil)))
	if recUnimpl.Header().Get("Grpc-Status") != "12" {
		t.Fatalf("expected Grpc-Status 12 for unimplemented, got %s", recUnimpl.Header().Get("Grpc-Status"))
	}
	badReq := appendStringField(nil, 1, "../../etc/passwd")
	recBad := httptest.NewRecorder()
	drv.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/csi.v1.Controller/DeleteVolume", grpcFrame(badReq)))
	if recBad.Header().Get("Grpc-Status") == "0" {
		t.Fatalf("expected path traversal volume_id rejected")
	}
	drv.stopAllHeartbeats()
	drv2.stopAllHeartbeats()
}

func TestCSIDriver_LockHeartbeatAndNodeExpandVolume(t *testing.T) {
	nfsDir := t.TempDir()
	runner := &fakeRunner{}
	drv := &csiDriver{
		nodeID:      "node-hb",
		nfsMountDir: nfsDir,
		lockTTL:     90 * time.Millisecond,
		runner:      runner,
	}
	defer drv.stopAllHeartbeats()

	var createReq []byte
	createReq = appendStringField(createReq, 1, "pvc-hb-1")
	createReq = appendBytesField(createReq, 2, appendInt64Field(nil, 1, 2<<30))
	rec := httptest.NewRecorder()
	drv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/csi.v1.Controller/CreateVolume", grpcFrame(createReq)))
	if rec.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("CreateVolume failed: %s", rec.Header().Get("Grpc-Message"))
	}

	target := filepath.Join(t.TempDir(), "mnt")
	var pubReq []byte
	pubReq = appendStringField(pubReq, 1, "pvc-hb-1")
	pubReq = appendStringField(pubReq, 4, target)
	recPub := httptest.NewRecorder()
	drv.ServeHTTP(recPub, httptest.NewRequest(http.MethodPost, "/csi.v1.Node/NodePublishVolume", grpcFrame(pubReq)))
	if recPub.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("NodePublishVolume failed: %s", recPub.Header().Get("Grpc-Message"))
	}

	// Wait longer than lockTTL (90ms): heartbeat (30ms) must keep the lock alive so node-other is still rejected!
	time.Sleep(140 * time.Millisecond)
	drvOther := &csiDriver{
		nodeID:      "node-other",
		nfsMountDir: nfsDir,
		lockTTL:     90 * time.Millisecond,
		runner:      &fakeRunner{},
	}
	recOther := httptest.NewRecorder()
	drvOther.ServeHTTP(recOther, httptest.NewRequest(http.MethodPost, "/csi.v1.Node/NodePublishVolume", grpcFrame(pubReq)))
	if recOther.Header().Get("Grpc-Status") == "0" {
		t.Fatal("expected active heartbeat lock to prevent node-other from stealing mount")
	}

	// Online ControllerExpandVolume while published/locked MUST skip e2fsck on mounted file and request node expansion!
	var ctrlExpOnline []byte
	ctrlExpOnline = appendStringField(ctrlExpOnline, 1, "pvc-hb-1")
	ctrlExpOnline = appendBytesField(ctrlExpOnline, 2, appendInt64Field(nil, 1, 5<<30))
	recCtrlOnline := httptest.NewRecorder()
	drv.ServeHTTP(recCtrlOnline, httptest.NewRequest(http.MethodPost, "/csi.v1.Controller/ControllerExpandVolume", grpcFrame(ctrlExpOnline)))
	if recCtrlOnline.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("ControllerExpandVolume (online) failed: %s", recCtrlOnline.Header().Get("Grpc-Message"))
	}
	ctrlBody, err := readGRPCFrame(recCtrlOnline.Body)
	if err != nil {
		t.Fatalf("readGRPCFrame(ControllerExpandVolume): %v", err)
	}
	ctrlFields, err := decodeFields(ctrlBody)
	if err != nil {
		t.Fatalf("decodeFields(ControllerExpandVolume): %v", err)
	}
	var gotNodeReq bool
	for _, cf := range ctrlFields {
		if cf.num == 2 && cf.wireType == 0 && cf.varint == 1 {
			gotNodeReq = true
		}
	}
	if !gotNodeReq {
		t.Fatalf("expected ControllerExpandVolume node_expansion_required=true while locked, got fields=%+v", ctrlFields)
	}
	if runner.hasCmd("e2fsck -f -p") {
		t.Fatalf("must NOT run e2fsck -f -p on mounted/locked volume, cmds=%v", runner.cmds)
	}

	// Online NodeExpandVolume -> losetup -c /dev/loop7 + resize2fs /dev/loop7
	var nodeExpReq []byte
	nodeExpReq = appendStringField(nodeExpReq, 1, "pvc-hb-1")
	nodeExpReq = appendStringField(nodeExpReq, 2, target)
	nodeExpReq = appendBytesField(nodeExpReq, 3, appendInt64Field(nil, 1, 6<<30))
	recExp := httptest.NewRecorder()
	drv.ServeHTTP(recExp, httptest.NewRequest(http.MethodPost, "/csi.v1.Node/NodeExpandVolume", grpcFrame(nodeExpReq)))
	if recExp.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("NodeExpandVolume failed: %s", recExp.Header().Get("Grpc-Message"))
	}
	if !runner.hasCmd("losetup -c /dev/loop7") || !runner.hasCmd("resize2fs /dev/loop7") {
		t.Fatalf("expected online losetup -c and resize2fs on /dev/loop7, got cmds=%v", runner.cmds)
	}

	// Clone volume via volume_content_source (field 6 -> field 2 VolumeSource -> field 1 volume_id)
	vsrc := appendStringField(nil, 1, "pvc-hb-1")
	vcs := appendBytesField(nil, 2, vsrc)
	var cloneReq []byte
	cloneReq = appendStringField(cloneReq, 1, "pvc-hb-clone")
	cloneReq = appendBytesField(cloneReq, 2, appendInt64Field(nil, 1, 7<<30))
	cloneReq = appendBytesField(cloneReq, 6, vcs)
	recClone := httptest.NewRecorder()
	drv.ServeHTTP(recClone, httptest.NewRequest(http.MethodPost, "/csi.v1.Controller/CreateVolume", grpcFrame(cloneReq)))
	if recClone.Header().Get("Grpc-Status") != "0" {
		t.Fatalf("CreateVolume clone failed: %s", recClone.Header().Get("Grpc-Message"))
	}
	cloneBody, err := readGRPCFrame(recClone.Body)
	if err != nil {
		t.Fatalf("readGRPCFrame(clone): %v", err)
	}
	cloneFields, err := decodeFields(cloneBody)
	if err != nil || len(cloneFields) == 0 {
		t.Fatalf("decodeFields(clone) failed: %v", err)
	}
	volFields, err := decodeFields(cloneFields[0].bytes)
	if err != nil {
		t.Fatalf("decodeFields(clone volume): %v", err)
	}
	var gotContentSource bool
	for _, vf := range volFields {
		if vf.num == 4 && vf.wireType == 2 && bytes.Equal(vf.bytes, vcs) {
			gotContentSource = true
		}
	}
	if !gotContentSource {
		t.Fatalf("expected cloned Volume field 4 (content_source) echoed in CreateVolumeResponse, got %+v", volFields)
	}
	cloneInfo, err := os.Stat(filepath.Join(nfsDir, "disks", "pvc-hb-clone.img"))
	if err != nil {
		t.Fatalf("expected cloned image file: %v", err)
	}
	if cloneInfo.Size() != 7<<30 {
		t.Fatalf("expected cloned image expanded to 7 GiB, got %d", cloneInfo.Size())
	}
	if !runner.hasCmd("cp --sparse=always") {
		t.Fatalf("expected cp --sparse=always invoked during clone, got %v", runner.cmds)
	}
}
