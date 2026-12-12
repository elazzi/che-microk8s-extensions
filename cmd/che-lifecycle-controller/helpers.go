// SPDX-License-Identifier: EPL-2.0

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func ensureExtAuthKey(stateDir, explicitKey string) (string, error) {
	if k := strings.TrimSpace(explicitKey); k != "" {
		return k, nil
	}
	keyPath := filepath.Join(stateDir, ".extauth.key")
	if raw, err := os.ReadFile(keyPath); err == nil {
		if k := strings.TrimSpace(string(raw)); len(k) >= 32 {
			return k, nil
		}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	hexKey := hex.EncodeToString(buf)
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(hexKey), 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		return "", err
	}
	return hexKey, nil
}

func envFirstOrDefault(keys []string, fallback string) string {
	for _, key := range keys {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return fallback
}

func envFirstDuration(keys []string, fallback time.Duration) time.Duration {
	for _, key := range keys {
		if raw := os.Getenv(key); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil {
				return d
			}
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	switch os.Getenv(key) {
	case "true", "TRUE", "1":
		return true
	case "false", "FALSE", "0":
		return false
	default:
		return fallback
	}
}

func sumSHA256(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}
