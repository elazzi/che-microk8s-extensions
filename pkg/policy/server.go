// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
	"github.com/elazzi/che-microk8s-extensions/pkg/metrics"
)

const maxAdmissionBodyBytes = 4 << 20 // 4 MiB

// Server exposes Kubernetes admission.k8s.io/v1 /validate and /mutate HTTP endpoints.
type Server struct {
	engine  *Engine
	audit   *audit.Logger
	metrics *metrics.Registry
}

// NewServer constructs an HTTP admission webhook Server.
func NewServer(engine *Engine, auditLogger *audit.Logger) *Server {
	reg := metrics.NewRegistry()
	reg.RegisterHelp("che_policy_admissions_total", "counter", "Total DevWorkspace admission decisions by phase and outcome.")
	return &Server{
		engine:  engine,
		audit:   auditLogger,
		metrics: reg,
	}
}

// Handler returns the configured http.Handler serving /validate, /mutate, /healthz, /readyz,
// /metrics, and (when an audit logger is attached) /v1/audit.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/validate", s.handleValidate)
	mux.HandleFunc("/mutate", s.handleMutate)
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleHealth)
	mux.Handle("/metrics", s.metrics)
	if s.audit != nil {
		mux.HandleFunc("/v1/audit", func(w http.ResponseWriter, r *http.Request) {
			if expected := strings.TrimSpace(os.Getenv("CHE_INTERNAL_API_TOKEN")); expected != "" {
				cand := strings.TrimSpace(r.Header.Get("X-Che-Internal-Token"))
				if cand == "" {
					auth := strings.TrimSpace(r.Header.Get("Authorization"))
					if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
						cand = strings.TrimSpace(auth[7:])
					}
				}
				if cand == "" || subtle.ConstantTimeCompare([]byte(cand), []byte(expected)) != 1 {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			s.audit.HandleAudit(w, r)
		})
	}
	return mux
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	s.serveAdmission(w, r, false)
}

func (s *Server) handleMutate(w http.ResponseWriter, r *http.Request) {
	s.serveAdmission(w, r, true)
}

func (s *Server) serveAdmission(w http.ResponseWriter, r *http.Request, mutate bool) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	defer r.Body.Close()

	body, err := io.ReadAll(io.LimitReader(r.Body, maxAdmissionBodyBytes+1))
	if err != nil {
		http.Error(w, fmt.Sprintf("read body: %v", err), http.StatusBadRequest)
		return
	}
	if len(body) > maxAdmissionBodyBytes {
		http.Error(w, "admission review payload too large", http.StatusRequestEntityTooLarge)
		return
	}

	var review AdmissionReview
	if err := json.Unmarshal(body, &review); err != nil {
		http.Error(w, fmt.Sprintf("decode AdmissionReview: %v", err), http.StatusBadRequest)
		return
	}
	if review.Request == nil {
		http.Error(w, "AdmissionReview.request is required", http.StatusBadRequest)
		return
	}

	var resp *AdmissionResponse
	phase := "validate"
	if mutate {
		phase = "mutate"
		resp = s.engine.Mutate(review.Request)
	} else {
		resp = s.engine.Validate(review.Request)
	}
	decision := "denied"
	if resp != nil && resp.Allowed {
		decision = "allowed"
	}
	s.metrics.IncCounter("che_policy_admissions_total", map[string]string{"phase": phase, "decision": decision})

	apiVersion := review.APIVersion
	if apiVersion == "" {
		apiVersion = AdmissionReviewAPIVersion
	}
	kind := review.Kind
	if kind == "" {
		kind = AdmissionReviewKind
	}

	out := AdmissionReview{
		APIVersion: apiVersion,
		Kind:       kind,
		Response:   resp,
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(out)
}
