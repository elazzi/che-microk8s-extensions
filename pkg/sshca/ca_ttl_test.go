// SPDX-License-Identifier: EPL-2.0

package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestCA_SetDefaultTTL_ClampingAndConcurrency(t *testing.T) {
	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ca, err := NewCA(CAConfig{
		AutoGenerate: true,
		DefaultTTL:   4 * time.Hour,
		MaxTTL:       10 * time.Hour,
		Now:          func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	if got := ca.DefaultTTL(); got != 4*time.Hour {
		t.Fatalf("initial DefaultTTL = %v, want 4h", got)
	}

	// Non-positive durations must be ignored.
	ca.SetDefaultTTL(0)
	ca.SetDefaultTTL(-30 * time.Minute)
	if got := ca.DefaultTTL(); got != 4*time.Hour {
		t.Fatalf("DefaultTTL after non-positive = %v, want 4h", got)
	}

	// Valid duration within (0, maxTTL] updates defaultTTL.
	ca.SetDefaultTTL(2 * time.Hour)
	if got := ca.DefaultTTL(); got != 2*time.Hour {
		t.Fatalf("DefaultTTL after 2h = %v, want 2h", got)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	claims := &Claims{PreferredUsername: "alice@corp.internal"}

	res, err := ca.SignUserCert(claims, sshPub, 0)
	if err != nil {
		t.Fatalf("SignUserCert(2h): %v", err)
	}
	if got := res.ValidBefore.Sub(fixedNow); got != 2*time.Hour {
		t.Fatalf("cert TTL = %v, want 2h", got)
	}

	// Duration exceeding maxTTL must be clamped to maxTTL.
	ca.SetDefaultTTL(24 * time.Hour)
	if got := ca.DefaultTTL(); got != 10*time.Hour {
		t.Fatalf("DefaultTTL after clamping = %v, want 10h", got)
	}
	resClamped, err := ca.SignUserCert(claims, sshPub, 0)
	if err != nil {
		t.Fatalf("SignUserCert(clamped): %v", err)
	}
	if got := resClamped.ValidBefore.Sub(fixedNow); got != 10*time.Hour {
		t.Fatalf("clamped cert TTL = %v, want 10h", got)
	}

	// Concurrent SetDefaultTTL, DefaultTTL, and SignUserCert must be race-free.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				ca.SetDefaultTTL(time.Duration(1+((idx+j)%12)) * time.Hour)
				_ = ca.DefaultTTL()
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if _, sErr := ca.SignUserCert(claims, sshPub, 0); sErr != nil {
					t.Errorf("concurrent SignUserCert: %v", sErr)
				}
			}
		}()
	}
	wg.Wait()
}
