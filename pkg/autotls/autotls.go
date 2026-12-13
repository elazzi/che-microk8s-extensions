// SPDX-License-Identifier: EPL-2.0

// Package autotls generates and reuses self-signed ECDSA P-256 TLS 1.3 certificates
// (with 0600 private keys and local SANs) for zero-config encrypted control-plane hops.
package autotls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// EnsureSelfSignedCert returns paths to a reusable ECDSA P-256 self-signed TLS certificate
// and 0600 private key inside dir, generating a fresh 365-day cert if missing or expiring within 7 days.
func EnsureSelfSignedCert(dir, orgName string) (certPath, keyPath string, err error) {
	if dir == "" {
		dir = "."
	}
	if orgName == "" {
		orgName = "Eclipse Che Enterprise (Auto-TLS)"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create auto-tls dir: %w", err)
	}
	certPath = filepath.Join(dir, "auto-tls.crt")
	keyPath = filepath.Join(dir, "auto-tls.key")

	if existingCert, readErr := os.ReadFile(certPath); readErr == nil {
		if _, keyErr := os.Stat(keyPath); keyErr == nil {
			if blk, _ := pem.Decode(existingCert); blk != nil {
				if parsed, parseErr := x509.ParseCertificate(blk.Bytes); parseErr == nil {
					if time.Now().Add(7 * 24 * time.Hour).Before(parsed.NotAfter) {
						return certPath, keyPath, nil
					}
				}
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", "", fmt.Errorf("generate serial: %w", err)
	}

	dnsNames := []string{"localhost"}
	if hn, hnErr := os.Hostname(); hnErr == nil && hn != "" && hn != "localhost" {
		dnsNames = append(dnsNames, hn)
	}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if ifaces, ifErr := net.InterfaceAddrs(); ifErr == nil {
		for _, a := range ifaces {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLoopback() {
				if v4 := ipNet.IP.To4(); v4 != nil {
					ipAddrs = append(ipAddrs, v4)
				}
			}
		}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{orgName},
			CommonName:   dnsNames[len(dnsNames)-1],
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", "", fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(keyPath+".tmp", keyPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write auto-tls key: %w", err)
	}
	if err := os.Rename(keyPath+".tmp", keyPath); err != nil {
		return "", "", fmt.Errorf("rename auto-tls key: %w", err)
	}
	if err := os.WriteFile(certPath+".tmp", certPEM, 0o644); err != nil {
		return "", "", fmt.Errorf("write auto-tls cert: %w", err)
	}
	if err := os.Rename(certPath+".tmp", certPath); err != nil {
		return "", "", fmt.Errorf("rename auto-tls cert: %w", err)
	}
	return certPath, keyPath, nil
}
