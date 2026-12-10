// SPDX-License-Identifier: EPL-2.0

// che-local-oidc is a lightweight local-development RS256 OIDC JWKS & token issuer
// so operators can deploy and test che-ssh-ca, che-agent, and che-ssh-auth locally
// with a local Linux user without needing an external Azure Entra ID tenant.
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	var (
		addr      = flag.String("addr", "127.0.0.1:18080", "HTTP listen address")
		issuer    = flag.String("issuer", "http://127.0.0.1:18080/local-tenant/v2.0", "OIDC issuer URL")
		audience  = flag.String("audience", "che-local-client", "OIDC audience / client ID")
		localUser = flag.String("user", defaultLocalUser(), "Default local user UPN")
		groups    = flag.String("groups", "local-devs,local-copilot", "Comma-separated default local group OIDs")
	)
	flag.Parse()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("generate RSA key: %v", err)
	}
	const kid = "local-dev-rsa-1"

	nB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.PublicKey.E)).Bytes())

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/discovery/v2.0/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": kid,
				"n":   nB64,
				"e":   eB64,
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		u := strings.TrimSpace(r.URL.Query().Get("user"))
		if u == "" {
			u = *localUser
		}
		gRaw := strings.TrimSpace(r.URL.Query().Get("groups"))
		if gRaw == "" {
			gRaw = *groups
		}
		var gList []string
		for _, g := range strings.Split(gRaw, ",") {
			if t := strings.TrimSpace(g); t != "" {
				gList = append(gList, t)
			}
		}

		hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
		now := time.Now().UTC()
		claims, _ := json.Marshal(map[string]any{
			"iss":                *issuer,
			"aud":                *audience,
			"sub":                "local-" + u,
			"oid":                "local-" + u,
			"preferred_username": u,
			"groups":             gList,
			"iat":                now.Add(-1 * time.Minute).Unix(),
			"nbf":                now.Add(-1 * time.Minute).Unix(),
			"exp":                now.Add(8 * time.Hour).Unix(),
		})
		signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(claims)
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jwt := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id_token": jwt,
			"user":     u,
			"groups":   gList,
		})
	})

	log.Printf("che-local-oidc listening on %s (issuer=%s user=%s)", *addr, *issuer, *localUser)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		log.Fatalf("listen: %v", err)
	}
}

func defaultLocalUser() string {
	u := strings.TrimSpace(os.Getenv("USER"))
	if u == "" {
		u = "dev"
	}
	return u + "@localhost"
}
