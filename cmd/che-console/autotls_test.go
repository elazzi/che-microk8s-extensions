// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/tls"
	"os"
	"testing"
)

func TestEnsureSelfSignedTLSCert_GenerateAndReuse(t *testing.T) {
	dir := t.TempDir()
	cert1, key1, err := ensureSelfSignedTLSCert(dir)
	if err != nil {
		t.Fatalf("ensureSelfSignedTLSCert: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(cert1, key1); err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	fi, err := os.Stat(key1)
	if err != nil {
		t.Fatalf("Stat key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key permissions, got %o", fi.Mode().Perm())
	}
	raw1, _ := os.ReadFile(cert1)

	// Calling again must reuse the existing valid certificate without regenerating.
	cert2, key2, err := ensureSelfSignedTLSCert(dir)
	if err != nil {
		t.Fatalf("ensureSelfSignedTLSCert reuse: %v", err)
	}
	if cert2 != cert1 || key2 != key1 {
		t.Fatalf("expected same paths, got %s %s", cert2, key2)
	}
	raw2, _ := os.ReadFile(cert2)
	if string(raw1) != string(raw2) {
		t.Fatal("expected existing valid certificate to be reused")
	}
}
