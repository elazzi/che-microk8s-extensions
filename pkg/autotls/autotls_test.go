// SPDX-License-Identifier: EPL-2.0

package autotls

import (
	"crypto/tls"
	"os"
	"testing"
)

func TestEnsureSelfSignedCert_GenerateAndReuse(t *testing.T) {
	dir := t.TempDir()
	c1, k1, err := EnsureSelfSignedCert(dir, "Test Auto-TLS")
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(c1, k1); err != nil {
		t.Fatalf("LoadX509KeyPair: %v", err)
	}
	fi, _ := os.Stat(k1)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 key, got %o", fi.Mode().Perm())
	}
	raw1, _ := os.ReadFile(c1)
	c2, k2, err := EnsureSelfSignedCert(dir, "Test Auto-TLS")
	if err != nil || c2 != c1 || k2 != k1 {
		t.Fatalf("expected reuse, got %s %s %v", c2, k2, err)
	}
	raw2, _ := os.ReadFile(c2)
	if string(raw1) != string(raw2) {
		t.Fatal("expected existing valid cert to be reused")
	}
}
