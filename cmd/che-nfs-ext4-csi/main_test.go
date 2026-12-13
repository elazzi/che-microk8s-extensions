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

func grpcFrame(payload []byte) *bytes.Reader {
	var buf bytes.Buffer
	var hdr [5]byte
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)))
	buf.Write(hdr[:])
	buf.Write(payload)
	return bytes.NewReader(buf.Bytes())
}

func TestCSIDriver_IdentityControllerAndNodeLifecycle(t *testing.T) {
	tmp := t.TempDir()
	fr := &fakeRunner{}
	drv := &csiDriver{
		nodeID:      "worker-node-1",
		nfsSource:   "", // skip actual nfs4 mount in unit test
		nfsMountDir: tmp,
		runner:      fr,
	}

	call := func(method string, reqPayload []byte) (*httptest.ResponseRecorder, []pbField) {
		req := httptest.NewRequest(http.MethodPost, method, grpcFrame(reqPayload))
		rec := httptest.NewRecorder()
		drv.ServeHTTP(rec, req)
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

	// 1. Identity
	_, info := call("/csi.v1.Identity/GetPluginInfo", nil)
	if len(info) < 2 || string(info[0].bytes) != driverName {
		t.Fatalf("unexpected GetPluginInfo: %+v", info)
	}
	call("/csi.v1.Identity/GetPluginCapabilities", nil)
	call("/csi.v1.Identity/Probe", nil)

	// 2. Controller CreateVolume (sparse ext4 disk image)
	call("/csi.v1.Controller/ControllerGetCapabilities", nil)
	var createReq []byte
	createReq = appendStringField(createReq, 1, "pvc-ws-java-1")
	capRange := appendInt64Field(nil, 1, 2<<30)
	createReq = appendBytesField(createReq, 2, capRange)
	_, created := call("/csi.v1.Controller/CreateVolume", createReq)
	if len(created) == 0 {
		t.Fatalf("expected Volume in CreateVolume response")
	}
	imgFile := filepath.Join(tmp, "disks", "pvc-ws-java-1.img")
	st, err := os.Stat(imgFile)
	if err != nil {
		t.Fatalf("expected sparse ext4 image at %s: %v", imgFile, err)
	}
	if st.Size() != 2<<30 {
		t.Fatalf("expected 2GiB sparse size, got %d", st.Size())
	}

	// 3. Node GetInfo + PublishVolume + UnpublishVolume
	_, ninfo := call("/csi.v1.Node/NodeGetInfo", nil)
	if len(ninfo) == 0 || string(ninfo[0].bytes) != "worker-node-1" {
		t.Fatalf("unexpected NodeGetInfo: %+v", ninfo)
	}
	call("/csi.v1.Node/NodeGetCapabilities", nil)

	target := filepath.Join(tmp, "pod-mount")
	var pubReq []byte
	pubReq = appendStringField(pubReq, 1, "pvc-ws-java-1")
	pubReq = appendStringField(pubReq, 4, target)
	call("/csi.v1.Node/NodePublishVolume", pubReq)

	var unpubReq []byte
	unpubReq = appendStringField(unpubReq, 1, "pvc-ws-java-1")
	unpubReq = appendStringField(unpubReq, 2, target)
	call("/csi.v1.Node/NodeUnpublishVolume", unpubReq)

	// 4. DeleteVolume removes the .img file
	delReq := appendStringField(nil, 1, "pvc-ws-java-1")
	call("/csi.v1.Controller/DeleteVolume", delReq)
	if _, err := os.Stat(imgFile); !os.IsNotExist(err) {
		t.Fatalf("expected disk image deleted, stat err=%v", err)
	}

	// 5. Path traversal volume_id rejected
	badReq := appendStringField(nil, 1, "../../etc/passwd")
	recBad := httptest.NewRecorder()
	drv.ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/csi.v1.Controller/DeleteVolume", grpcFrame(badReq)))
	if recBad.Header().Get("Grpc-Status") == "0" {
		t.Fatalf("expected path traversal volume_id to fail")
	}
}
