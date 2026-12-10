// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/elazzi/che-microk8s-extensions/pkg/audit"
)

const maxAdmissionBodyBytes = 4 << 20 // 4 MiB

// Server exposes Kubernetes admission.k8s.io/v1 /validate and /mutate HTTP endpoints.
type Server struct {
	engine *Engine
	audit  *audit.Logger
}

// NewServer constructs an HTTP admission webhook Server.
func NewServer(engine *Engine, auditLogger *audit.Logger) *Server {
	return &Server{
		engine: engine,
		audit:  auditLogger,
	}
}

// Handler returns the configured http.Handler serving /validate, /mutate, /healthz, /readyz,
// and (when an audit logger is attached) /v1/audit.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/validate", s.handleValidate)
	mux.HandleFunc("/mutate", s.handleMutate)
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleHealth)
	if s.audit != nil {
		mux.HandleFunc("/v1/audit", s.audit.HandleAudit)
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
	if mutate {
		resp = s.engine.Mutate(review.Request)
	} else {
		resp = s.engine.Validate(review.Request)
	}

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
