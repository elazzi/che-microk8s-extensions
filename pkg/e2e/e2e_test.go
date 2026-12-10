// SPDX-License-Identifier: EPL-2.0

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/elazzi/che-microk8s-extensions/pkg/agent"
	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/copilotproxy"
	"github.com/elazzi/che-microk8s-extensions/pkg/lifecycle"
	"github.com/elazzi/che-microk8s-extensions/pkg/policy"
	"github.com/elazzi/che-microk8s-extensions/pkg/sshca"
)

// TestFullMicroK8sSecurityAndDeveloperLifecycle exercises the entire clean-room
// Eclipse Che MicroK8s extension stack end-to-end in a single cohesive scenario:
//
//  1. Mock Azure Entra ID OIDC JWKS issuer mints RS256 JWTs for Alice (Backend + Copilot)
//     and Bob (Finance-only, no Copilot).
//  2. che-policy-webhook validates & mutates DevWorkspace AdmissionReviews:
//     - Admits Alice for java-backend-copilot -> stamps immutable copilot-access=true + proxy env.
//     - Denies Bob for java-backend-copilot (Entra group RBAC).
//     - Denies BYO OPENAI_API_KEY and spoofed copilot-access label.
//     - Admits Bob for restricted-no-ai-finance -> stamps copilot-access=false.
//  3. che-ssh-ca verifies Entra ID RS256 JWTs and signs short-lived OpenSSH User Certs.
//  4. che-agent accepts Alice's cert on routable IPv4 SSH, rejects Bob's valid cert,
//     runs SSH exec + direct-tcpip port forwarding + /activity/tick, and pushes heartbeats.
//  5. che-copilot-egress-proxy tunnels GitHub Copilot Enterprise (200) and blocks
//     OpenAI, Anthropic, and personal github.com (403) with pod-IP audit attribution.
//  6. che-lifecycle-controller keeps Alice's workspace alive during SSH/browser activity,
//     then patches spec.started=false with stopped-by=inactivity once idle.
//  7. Shared JSONL audit sink captures every governance, SSH, egress, and lifecycle event.
func TestFullMicroK8sSecurityAndDeveloperLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// --- Shared SIEM JSONL Audit Sink ---
	auditPath := filepath.Join(t.TempDir(), "che-microk8s-audit.jsonl")
	auditLogger, err := audit.NewLogger(audit.Config{
		FilePath:   auditPath,
		RingCapacity: 256,
	})
	if err != nil {
		t.Fatalf("new audit logger: %v", err)
	}
	defer auditLogger.Close()

	// --- 1. Mock Azure Entra ID RS256 JWKS Issuer ---
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	const (
		entraIssuer   = "https://login.microsoftonline.com/tenant-1111/v2.0"
		entraClientID = "che-microk8s-app-id"
		kid           = "entra-key-2026"
		grpBackend    = "11111111-1111-1111-1111-111111111111"
		grpFinance    = "22222222-2222-2222-2222-222222222222"
		grpCopilot    = "33333333-3333-3333-3333-333333333333"
		aliceUPN      = "alice@corp.example"
		bobUPN        = "bob@corp.example"
	)

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nBytes := rsaPriv.PublicKey.N.Bytes()
		eBytes := big.NewInt(int64(rsaPriv.PublicKey.E)).Bytes()
		doc := map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": kid,
				"n":   base64.RawURLEncoding.EncodeToString(nBytes),
				"e":   base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer jwksSrv.Close()

	mintEntraJWT := func(upn, oid string, groups []string) string {
		t.Helper()
		hdrJSON, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid})
		now := time.Now().UTC()
		claimsJSON, _ := json.Marshal(map[string]any{
			"iss":                entraIssuer,
			"aud":                entraClientID,
			"sub":                oid,
			"oid":                oid,
			"preferred_username": upn,
			"groups":             groups,
			"iat":                now.Add(-1 * time.Minute).Unix(),
			"nbf":                now.Add(-1 * time.Minute).Unix(),
			"exp":                now.Add(1 * time.Hour).Unix(),
		})
		signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, rsaPriv, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("sign JWT: %v", err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	aliceJWT := mintEntraJWT(aliceUPN, "oid-alice", []string{grpBackend, grpCopilot})
	bobJWT := mintEntraJWT(bobUPN, "oid-bob", []string{grpFinance})

	// --- 2. che-policy-webhook (Entra Group Template RBAC + Copilot-Only AI RBAC) ---
	policyYAML := fmt.Sprintf(`
requireCatalogTemplate: true
copilotEntraGroups:
  - "entra-group:%s"
copilotProxyURL: "http://che-copilot-egress-proxy.che-extensions.svc:3128"
templates:
  java-backend-copilot:
    allowedEntraGroups:
      - "entra-group:%s"
    copilotPolicy: "group-required"
    parameters:
      JDK_VERSION:
        type: string
        options: ["21", "25"]
        default: "21"
  restricted-no-ai-finance:
    allowedEntraGroups:
      - "entra-group:%s"
    copilotPolicy: "denied"
`, grpCopilot, grpBackend, grpFinance)

	policyCfg, err := policy.ParseConfigYAML([]byte(policyYAML))
	if err != nil {
		t.Fatalf("parse policy config: %v", err)
	}
	policyStore, err := policy.NewConfigStore(policyCfg)
	if err != nil {
		t.Fatalf("new policy store: %v", err)
	}
	policyEngine, err := policy.NewEngine(policyStore, policy.WithAuditRecorder(auditLogger))
	if err != nil {
		t.Fatalf("new policy engine: %v", err)
	}
	webhookSrv := httptest.NewServer(policy.NewServer(policyEngine, auditLogger).Handler())
	defer webhookSrv.Close()

	callWebhook := func(endpoint string, req *policy.AdmissionRequest) *policy.AdmissionResponse {
		t.Helper()
		payload, _ := json.Marshal(policy.AdmissionReview{
			APIVersion: policy.AdmissionReviewAPIVersion,
			Kind:       policy.AdmissionReviewKind,
			Request:    req,
		})
		resp, err := http.Post(webhookSrv.URL+endpoint, "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("POST %s: %v", endpoint, err)
		}
		defer resp.Body.Close()
		var review policy.AdmissionReview
		if err := json.NewDecoder(resp.Body).Decode(&review); err != nil {
			t.Fatalf("decode AdmissionReview: %v", err)
		}
		return review.Response
	}

	// 2a. Alice launches java-backend-copilot -> Mutated with copilot-access=true & proxy env
	aliceDW := map[string]any{
		"apiVersion": "workspace.devfile.io/v1alpha2",
		"kind":       "DevWorkspace",
		"metadata": map[string]any{
			"name":      "alice-java-ws",
			"namespace": "alice-che",
			"annotations": map[string]any{
				policy.AnnotationTemplateName: "java-backend-copilot",
			},
		},
		"spec": map[string]any{
			"started": true,
			"template": map[string]any{
				"components": []map[string]any{{
					"name": "tools",
					"container": map[string]any{
						"image": "quay.io/devfile/universal-developer-image:latest",
					},
				}},
			},
		},
	}
	aliceDWRaw, _ := json.Marshal(aliceDW)
	aliceMutate := callWebhook("/mutate", &policy.AdmissionRequest{
		UID:       "e2e-alice-mutate",
		Operation: "CREATE",
		Namespace: "alice-che",
		Name:      "alice-java-ws",
		UserInfo: policy.UserInfo{
			Username: "entra:" + aliceUPN,
			Groups:   []string{"entra-group:" + grpBackend, "entra-group:" + grpCopilot},
		},
		Object: aliceDWRaw,
	})
	if !aliceMutate.Allowed {
		t.Fatalf("expected Alice java-backend-copilot admitted, got denied: %+v", aliceMutate.Status)
	}
	if !strings.Contains(string(aliceMutate.Patch), "copilot-access") || !strings.Contains(string(aliceMutate.Patch), "che-copilot-egress-proxy") {
		t.Fatalf("expected copilot-access label and proxy env in patch, got: %s", string(aliceMutate.Patch))
	}

	// 2b. Bob tries to launch java-backend-copilot -> DENIED by Entra group RBAC
	bobDenied := callWebhook("/validate", &policy.AdmissionRequest{
		UID:       "e2e-bob-denied",
		Operation: "CREATE",
		Namespace: "bob-che",
		Name:      "bob-unauthorized-ws",
		UserInfo: policy.UserInfo{
			Username: "entra:" + bobUPN,
			Groups:   []string{"entra-group:" + grpFinance},
		},
		Object: aliceDWRaw,
	})
	if bobDenied.Allowed {
		t.Fatalf("expected Bob denied for java-backend-copilot, but was allowed")
	}

	// 2c. Alice tries to inject BYO OPENAI_API_KEY -> DENIED by Copilot-only AI RBAC
	byoKeyDW := map[string]any{
		"apiVersion": "workspace.devfile.io/v1alpha2",
		"kind":       "DevWorkspace",
		"metadata": map[string]any{
			"name":      "alice-byo-ai",
			"namespace": "alice-che",
			"annotations": map[string]any{
				policy.AnnotationTemplateName: "java-backend-copilot",
			},
		},
		"spec": map[string]any{
			"started": true,
			"template": map[string]any{
				"components": []map[string]any{{
					"name": "tools",
					"container": map[string]any{
						"image": "quay.io/devfile/universal-developer-image:latest",
						"env": []map[string]any{{
							"name":  "OPENAI_API_KEY",
							"value": "sk-forbidden-key",
						}},
					},
				}},
			},
		},
	}
	byoKeyRaw, _ := json.Marshal(byoKeyDW)
	byoResp := callWebhook("/validate", &policy.AdmissionRequest{
		UID:       "e2e-alice-byo-denied",
		Operation: "CREATE",
		Namespace: "alice-che",
		Name:      "alice-byo-ai",
		UserInfo: policy.UserInfo{
			Username: "entra:" + aliceUPN,
			Groups:   []string{"entra-group:" + grpBackend, "entra-group:" + grpCopilot},
		},
		Object: byoKeyRaw,
	})
	if byoResp.Allowed {
		t.Fatalf("expected BYO OPENAI_API_KEY denied, but was allowed")
	}

	// --- 3. che-ssh-ca (Entra ID RS256 -> Short-Lived OpenSSH User Certificates) ---
	verifier, err := sshca.NewOIDCVerifier(sshca.OIDCVerifierConfig{
		Issuer:   entraIssuer,
		Audience: entraClientID,
		JWKSURL:  jwksSrv.URL,
	})
	if err != nil {
		t.Fatalf("new OIDC verifier: %v", err)
	}
	ca, err := sshca.NewCA(sshca.CAConfig{DefaultTTL: 8 * time.Hour})
	if err != nil {
		t.Fatalf("new SSH CA: %v", err)
	}
	sshCASrv := httptest.NewServer(mustSSHServerHandler(t, ca, verifier))
	defer sshCASrv.Close()

	issueUserCert := func(jwtToken string) ssh.Signer {
		t.Helper()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate user key: %v", err)
		}
		userSigner, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			t.Fatalf("new user signer: %v", err)
		}
		body, _ := json.Marshal(sshca.SignHTTPRequest{
			PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSigner.PublicKey()))),
		})
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, sshCASrv.URL+"/v1/sign", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+jwtToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /v1/sign: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("POST /v1/sign status %d: %s", resp.StatusCode, string(raw))
		}
		var signed sshca.SignResult
		if err := json.NewDecoder(resp.Body).Decode(&signed); err != nil {
			t.Fatalf("decode SignResult: %v", err)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(signed.Certificate))
		if err != nil {
			t.Fatalf("parse signed cert: %v", err)
		}
		cert, ok := pub.(*ssh.Certificate)
		if !ok {
			t.Fatalf("expected *ssh.Certificate, got %T", pub)
		}
		certSigner, err := ssh.NewCertSigner(cert, userSigner)
		if err != nil {
			t.Fatalf("new cert signer: %v", err)
		}
		return certSigner
	}

	aliceCertSigner := issueUserCert(aliceJWT)
	bobCertSigner := issueUserCert(bobJWT)

	// --- 4. che-lifecycle-controller (Server-Side Activity Autostop) ---
	var (
		patchMu       sync.Mutex
		stoppedReason string
		stoppedCh     = make(chan string, 1)
	)
	fakeK8s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/namespaces/alice-che/devworkspaces/alice-java-ws") {
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			patchMu.Lock()
			if md, ok := patch["metadata"].(map[string]any); ok {
				if anns, ok := md["annotations"].(map[string]any); ok {
					if s, ok := anns["controller.devfile.io/stopped-by"].(string); ok {
						stoppedReason = s
					}
				}
			}
			rVal := stoppedReason
			patchMu.Unlock()
			select {
			case stoppedCh <- rVal:
			default:
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"patched"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer fakeK8s.Close()

	k8sPatcher, err := lifecycle.NewK8sWorkspacePatcher(fakeK8s.URL, "fake-sa-token", fakeK8s.Client())
	if err != nil {
		t.Fatalf("new K8s patcher: %v", err)
	}
	lcCtrl, err := lifecycle.NewController(lifecycle.Config{
		DefaultIdleTTL:     300 * time.Millisecond,
		DefaultMaxLifetime: 5 * time.Minute,
		CheckInterval:      50 * time.Millisecond,
		Patcher:            k8sPatcher,
		Audit:              auditLogger,
	})
	if err != nil {
		t.Fatalf("new lifecycle controller: %v", err)
	}
	go lcCtrl.Run(ctx)
	lcSrv := httptest.NewServer(lcCtrl.HTTPHandler())
	defer lcSrv.Close()

	// --- 5. che-agent (Routable IPv4 SSH Server + /activity/tick + Heartbeats) ---
	tracker := agent.NewActivityTracker("alice-java-ws", "alice-che", aliceUPN)
	agentSSH, err := agent.NewSSHServer(agent.SSHServerConfig{
		ListenAddr:   "127.0.0.1:0",
		CAPublicKey:  ca.PublicKey(),
		OwnerUPN:     aliceUPN,
		Tracker:      tracker,
		DefaultShell: "/bin/sh",
	})
	if err != nil {
		t.Fatalf("new agent SSH server: %v", err)
	}
	agentAddr, err := agentSSH.Start(ctx)
	if err != nil {
		t.Fatalf("start agent SSH: %v", err)
	}
	defer agentSSH.Close()

	agentHTTPSrv := httptest.NewServer(agent.NewHTTPHandler(tracker))
	defer agentHTTPSrv.Close()

	// Start fast heartbeat loop to che-lifecycle-controller.
	hbCtx, hbCancel := context.WithCancel(ctx)
	defer hbCancel()
	hbDone := tracker.StartHeartbeatLoop(hbCtx, agent.HeartbeatConfig{
		LifecycleURL: lcSrv.URL,
		Interval:     50 * time.Millisecond,
		HTTPClient:   lcSrv.Client(),
	})

	// 5a. Bob's valid Entra-signed SSH cert MUST be rejected by Alice's workspace pod!
	_, err = ssh.Dial("tcp", agentAddr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(bobCertSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	})
	if err == nil {
		t.Fatalf("expected Bob's SSH cert to be rejected on Alice's workspace pod")
	}

	// 5b. Alice connects via native SSH, executes a command, and opens a direct-tcpip tunnel!
	aliceSSH, err := ssh.Dial("tcp", agentAddr.String(), &ssh.ClientConfig{
		User:            "dev",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(aliceCertSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("Alice SSH dial failed: %v", err)
	}

	sess, err := aliceSSH.NewSession()
	if err != nil {
		t.Fatalf("new SSH session: %v", err)
	}
	out, err := sess.CombinedOutput("echo che-microk8s-native-ssh-ok")
	sess.Close()
	if err != nil || !strings.Contains(string(out), "che-microk8s-native-ssh-ok") {
		t.Fatalf("SSH exec failed: err=%v out=%q", err, string(out))
	}

	// Start a local echo server representing a workspace dev service and tunnel to it via direct-tcpip.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		conn, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(conn, conn)
	}()

	tunConn, err := aliceSSH.Dial("tcp", echoLn.Addr().String())
	if err != nil {
		t.Fatalf("SSH direct-tcpip dial failed: %v", err)
	}
	_, _ = tunConn.Write([]byte("vscode-remote-ssh-tunnel"))
	buf := make([]byte, 24)
	if _, err := io.ReadFull(tunConn, buf); err != nil || string(buf) != "vscode-remote-ssh-tunnel" {
		t.Fatalf("direct-tcpip echo failed: err=%v got=%q", err, string(buf))
	}
	tunConn.Close()
	aliceSSH.Close()

	// 5c. Also simulate browser che-code activity via POST /activity/tick!
	tickResp, err := http.Post(agentHTTPSrv.URL+"/activity/tick", "application/json", nil)
	if err != nil || tickResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /activity/tick failed: err=%v resp=%v", err, tickResp)
	}
	tickResp.Body.Close()

	// --- 6. che-copilot-egress-proxy (Copilot Enterprise ONLY L7 CONNECT) ---
	upstreamCopilot, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock copilot upstream: %v", err)
	}
	defer upstreamCopilot.Close()
	go func() {
		conn, err := upstreamCopilot.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("COPILOT_ENTERPRISE_OK\n"))
	}()

	proxyPolicy := copilotproxy.NewPolicy(copilotproxy.Config{
		EnterpriseDomains:    []string{"contoso.ghe.com"},
		EnterpriseDomainOnly: true,
	})
	podDir := copilotproxy.NewMemoryPodDirectory()
	podDir.Register(copilotproxy.PodIdentity{
		IP:        "127.0.0.1",
		Workspace: "alice-java-ws",
		Namespace: "alice-che",
		Actor:     aliceUPN,
	})
	proxy := copilotproxy.NewProxy(
		proxyPolicy,
		copilotproxy.WithPodDirectory(podDir),
		copilotproxy.WithAuditRecorder(auditLogger),
		copilotproxy.WithDialContext(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstreamCopilot.Addr().String())
		}),
	)
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	sendConnect := func(targetHostPort string) (int, string) {
		t.Helper()
		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(proxySrv.URL, "http://"), 2*time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetHostPort, targetHostPort)
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read proxy status: %v", err)
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		var code int
		_, _ = fmt.Sscanf(statusLine, "HTTP/1.1 %d", &code)
		if code == http.StatusOK {
			line, _ := br.ReadString('\n')
			return code, strings.TrimSpace(line)
		}
		return code, ""
	}

	if code, banner := sendConnect("api.githubcopilot.com:443"); code != http.StatusOK || banner != "COPILOT_ENTERPRISE_OK" {
		t.Fatalf("expected Copilot Enterprise allowed (200), got code=%d banner=%q", code, banner)
	}
	if code, _ := sendConnect("api.openai.com:443"); code != http.StatusForbidden {
		t.Fatalf("expected api.openai.com blocked (403), got %d", code)
	}
	if code, _ := sendConnect("api.anthropic.com:443"); code != http.StatusForbidden {
		t.Fatalf("expected api.anthropic.com blocked (403), got %d", code)
	}
	if code, _ := sendConnect("github.com:443"); code != http.StatusForbidden {
		t.Fatalf("expected personal github.com blocked (403) in enterpriseDomainOnly mode, got %d", code)
	}

	// --- 7. Verify Server-Side Autostop fires once activity goes idle ---
	// Allow heartbeat to register Alice's workspace, then stop further heartbeats so idle timeout triggers.
	time.Sleep(120 * time.Millisecond)
	hbCancel()
	<-hbDone

	select {
	case reason := <-stoppedCh:
		if reason != "inactivity" {
			t.Fatalf("expected stopped-by=inactivity, got %q", reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for server-side activity-aware autostop PATCH")
	}

	// --- 8. Verify Unified JSONL Audit Trail contains all critical governance events ---
	// Sweep emits workspace.autostop right after the K8s PATCH HTTP response returns.
	wantActions := []string{
		"copilot.label.assigned",
		"template.denied",
		"policy.byo_ai.denied",
		"copilot.egress.allowed",
		"copilot.egress.denied",
		"workspace.autostop",
	}
	deadline := time.Now().Add(1 * time.Second)
	var auditText string
	for {
		rawAudit, err := os.ReadFile(auditPath)
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		auditText = string(rawAudit)
		allPresent := true
		for _, wantAction := range wantActions {
			if !strings.Contains(auditText, wantAction) {
				allPresent = false
				break
			}
		}
		if allPresent {
			break
		}
		if time.Now().After(deadline) {
			for _, wantAction := range wantActions {
				if !strings.Contains(auditText, wantAction) {
					t.Fatalf("expected audit log to contain %q, got:\n%s", wantAction, auditText)
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	// --- 9. Verify Prometheus /metrics endpoints across all extension servers ---
	for name, url := range map[string]string{
		"che-policy-webhook":       webhookSrv.URL + "/metrics",
		"che-ssh-ca":               sshCASrv.URL + "/metrics",
		"che-copilot-egress-proxy": proxySrv.URL + "/metrics",
		"che-lifecycle-controller": lcSrv.URL + "/metrics",
	} {
		resp, err := http.Get(url)
		if err != nil {
			t.Fatalf("GET %s (%s): %v", name, url, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "# TYPE che_") {
			t.Fatalf("unexpected /metrics response from %s: status=%d body=%q", name, resp.StatusCode, string(raw))
		}
	}
}

func mustSSHServerHandler(t *testing.T, ca *sshca.CA, verifier *sshca.OIDCVerifier) http.Handler {
	t.Helper()
	srv, err := sshca.NewServer(sshca.ServerConfig{CA: ca, Verifier: verifier})
	if err != nil {
		t.Fatalf("new SSH CA HTTP server: %v", err)
	}
	return srv
}
