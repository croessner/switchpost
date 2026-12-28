# syntax=docker/dockerfile:1
#
# The SwitchPost container image: every program of the module, built
# without cgo, on a small base with one user per role. One container runs
# one role; the deployment chooses the program as the command and the role's
# user (docs/deployment.md). The image holds no configuration, keys or maps.
#
# Build with `make image VERSION=<version>`; the base images are pinned by
# index digest (docs/developers/toolchain.md).

ARG GO_IMAGE=golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
ARG BASE_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf

FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOTOOLCHAIN=local \
	go build -trimpath \
	-ldflags "-X github.com/croessner/switchpost/internal/buildinfo.Version=${VERSION}" \
	-o /out/ ./cmd/...

FROM ${BASE_IMAGE}
ARG VERSION=dev
# One user per role in the instance group (ARCHITECTURE "Process model"):
# the deployment runs each role as its user, so the roles keep the operating
# system's separation inside containers too.
RUN addgroup -g 2000 switchpost \
	&& for u in receive:2001 cleanup:2002 queue:2003 deliver:2004 lookup:2005 tlsrpt:2006 mcp:2007 jmap:2008; do \
		adduser -D -H -s /sbin/nologin -u "${u#*:}" -G switchpost "sp-${u%%:*}"; \
	done \
	&& apk add --no-cache ca-certificates
COPY --from=build /out/ /usr/local/bin/
LABEL org.opencontainers.image.title="SwitchPost" \
	org.opencontainers.image.source="https://github.com/croessner/switchpost" \
	org.opencontainers.image.licenses="GPL-3.0-only" \
	org.opencontainers.image.version="${VERSION}"
USER 65534:65534
CMD ["switchpost-receive", "--version"]
