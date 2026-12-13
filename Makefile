# SPDX-License-Identifier: EPL-2.0

GO      ?= go
PYTHON3 ?= python3
BIN_DIR ?= bin
LDFLAGS ?= -s -w
COVERAGE_MIN ?= 85.0

BINARIES := \
	che-agent \
	che-ssh-ca \
	che-ssh-auth \
	che-policy-webhook \
	che-copilot-egress-proxy \
	che-lifecycle-controller \
	che-pod-sync \
	che-console \
	che-ssh-relay \
	che-local-oidc \
	che-nfs-ext4-csi

.PHONY: all build build-windows test coverage-gate e2e vet validate-yaml lint-scripts check clean

all: check build build-windows

check: vet test validate-yaml lint-scripts

e2e:
	$(GO) test -v -race ./pkg/e2e/...

lint-scripts:
	@for s in scripts/*.sh; do bash -n "$$s"; done && echo "Shell scripts syntax OK"

build:
	@mkdir -p $(BIN_DIR)
	@for bin in $(BINARIES); do \
		echo "Building $(BIN_DIR)/$$bin..."; \
		CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/$$bin ./cmd/$$bin; \
	done

build-windows:
	@mkdir -p $(BIN_DIR)
	@echo "Cross-compiling $(BIN_DIR)/che-ssh-auth.exe (windows/amd64)..."
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN_DIR)/che-ssh-auth.exe ./cmd/che-ssh-auth

test:
	$(GO) test -v -race ./...

coverage-gate:
	@set -e; \
	trap 'rm -f coverage.out' EXIT; \
	$(GO) test -race -count=1 -coverprofile=coverage.out ./...; \
	total=$$($(GO) tool cover -func=coverage.out | awk '/^total:/ {gsub(/%/, "", $$NF); print $$NF}'); \
	if [ -z "$$total" ]; then echo "ERROR: failed to parse total statement coverage"; exit 1; fi; \
	echo "Total statement coverage: $${total}% (required >= $(COVERAGE_MIN)%)"; \
	awk -v cov="$$total" -v min="$(COVERAGE_MIN)" 'BEGIN { if (cov + 0.0 < min + 0.0) { printf "ERROR: total statement coverage %.1f%% is below %.1f%% gate\n", cov, min; exit 1 } printf "OK: total statement coverage %.1f%% >= %.1f%% gate\n", cov, min }'

vet:
	$(GO) vet ./...

validate-yaml:
	$(PYTHON3) scripts/validate-manifests.py deploy

clean:
	rm -rf $(BIN_DIR) dist coverage.out coverage.txt coverage.html
