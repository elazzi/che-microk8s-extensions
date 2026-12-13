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
	call(drv, "/csi.v1.Identity/GetPluginCapabilities", nil)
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
}
