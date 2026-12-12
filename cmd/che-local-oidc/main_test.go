// SPDX-License-Identifier: EPL-2.0

package main

import (
	"testing"
)

func TestIsLoopbackListenAddr(t *testing.T) {
	for _, okAddr := range []string{"127.0.0.1:18080", "127.0.0.53:8080", "[::1]:18080", "localhost:18080"} {
		if !isLoopbackListenAddr(okAddr) {
			t.Fatalf("expected %q to be recognized as loopback", okAddr)
		}
	}
	for _, badAddr := range []string{":18080", "0.0.0.0:18080", "[::]:18080", "10.50.10.104:18080"} {
		if isLoopbackListenAddr(badAddr) {
			t.Fatalf("expected non-loopback %q to be rejected by default", badAddr)
		}
	}
}
