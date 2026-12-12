# SPDX-License-Identifier: EPL-2.0
#
# Multi-stage Dockerfile building all 9 clean-room EPL-2.0 Go binaries and 8
# hardened runtime container targets for Eclipse Che on Ubuntu MicroK8s:
#   - che-agent
#   - che-ssh-ca
#   - che-ssh-auth (CLI / Windows cross-compile artifact)
#   - che-policy-webhook
#   - che-copilot-egress-proxy
#   - che-lifecycle-controller
#   - che-pod-sync
#   - che-console
#   - che-ssh-relay
#
# Build individual runtime images via --target with an immutable version tag:
#   docker build --target che-agent -t ghcr.io/elazzi/che-agent:v2.0.1 .
#   docker build --target che-ssh-ca -t ghcr.io/elazzi/che-ssh-ca:v2.0.1 .
#   docker build --target che-policy-webhook -t ghcr.io/elazzi/che-policy-webhook:v2.0.1 .
#   docker build --target che-copilot-egress-proxy -t ghcr.io/elazzi/che-copilot-egress-proxy:v2.0.1 .
#   docker build --target che-lifecycle-controller -t ghcr.io/elazzi/che-lifecycle-controller:v2.0.1 .
#   docker build --target che-pod-sync -t ghcr.io/elazzi/che-pod-sync:v2.0.1 .
#   docker build --target che-console -t ghcr.io/elazzi/che-console:v2.0.1 .
#   docker build --target che-ssh-relay -t ghcr.io/elazzi/che-ssh-relay:v2.0.1 .

FROM golang:1.26.12-alpine3.25@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY pkg/ ./pkg/

ARG TARGETOS=linux
ARG TARGETARCH=amd64

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-agent ./cmd/che-agent \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-ssh-ca ./cmd/che-ssh-ca \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-ssh-auth ./cmd/che-ssh-auth \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-policy-webhook ./cmd/che-policy-webhook \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-copilot-egress-proxy ./cmd/che-copilot-egress-proxy \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-lifecycle-controller ./cmd/che-lifecycle-controller \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-pod-sync ./cmd/che-pod-sync \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-console ./cmd/che-console \
 && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/che-ssh-relay ./cmd/che-ssh-relay

# Minimal initContainer image for injecting static che-agent into workspace pods
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc AS che-agent
RUN apk --no-cache upgrade && adduser -D -u 65532 nonroot
COPY --from=builder /out/che-agent /usr/local/bin/che-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/che-agent"]

# Minimal distroless runtime for che-ssh-ca
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-ssh-ca
COPY --from=builder /out/che-ssh-ca /usr/local/bin/che-ssh-ca
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/che-ssh-ca"]

# Minimal distroless runtime for che-policy-webhook
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-policy-webhook
COPY --from=builder /out/che-policy-webhook /usr/local/bin/che-policy-webhook
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/che-policy-webhook"]

# Minimal distroless runtime for che-copilot-egress-proxy
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-copilot-egress-proxy
COPY --from=builder /out/che-copilot-egress-proxy /usr/local/bin/che-copilot-egress-proxy
USER 65532:65532
EXPOSE 3128
ENTRYPOINT ["/usr/local/bin/che-copilot-egress-proxy"]

# Minimal distroless runtime for che-lifecycle-controller
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-lifecycle-controller
COPY --from=builder /out/che-lifecycle-controller /usr/local/bin/che-lifecycle-controller
USER 65532:65532
EXPOSE 8090
ENTRYPOINT ["/usr/local/bin/che-lifecycle-controller"]

# Minimal distroless runtime for che-pod-sync
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-pod-sync
COPY --from=builder /out/che-pod-sync /usr/local/bin/che-pod-sync
USER 65532:65532
EXPOSE 8095
ENTRYPOINT ["/usr/local/bin/che-pod-sync"]

# Minimal distroless runtime for che-console
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-console
COPY --from=builder /out/che-console /usr/local/bin/che-console
USER 65532:65532
EXPOSE 18088
ENTRYPOINT ["/usr/local/bin/che-console"]

# Minimal distroless runtime for che-ssh-relay
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS che-ssh-relay
COPY --from=builder /out/che-ssh-relay /usr/local/bin/che-ssh-relay
USER 65532:65532
EXPOSE 8092
ENTRYPOINT ["/usr/local/bin/che-ssh-relay"]

# Combined image containing all 9 binaries (default build target)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS all
COPY --from=builder /out/ /usr/local/bin/
USER 65532:65532
