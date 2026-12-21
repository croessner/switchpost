# Pinned engineering tool versions. CI installs exactly these versions and
# `make check-tools` refuses to run guardrails with any other version.
# Update a version only in a reviewed change of its own.
GO_VERSION            := 1.27.5
GOLANGCI_LINT_VERSION := v2.16.0
GOVULNCHECK_VERSION   := v1.7.0
SYFT_VERSION          := v1.57.2
ACTIONLINT_VERSION    := v1.7.12
SHELLCHECK_VERSION    := v0.12.0

# Protobuf generators for internal/nauthilus (make generate-proto). The
# guardrails check the generated code against these versions.
PROTOC_VERSION             := 37.0
PROTOC_GEN_GO_VERSION      := v1.36.11
PROTOC_GEN_GO_GRPC_VERSION := v1.5.1

# PlantUML renderer for docs/developers/uml. The image is pinned by its
# multi-architecture index digest so that local runs and CI render the same
# SVG bytes. The tracked SVGs must be rendered with exactly this image.
PLANTUML_IMAGE        := plantuml/plantuml:1.2025.4@sha256:227c418ce3811b3bfd48e022922af35839914d606d5ea1c8a4137d77d58d482c

# SHA-256 of the pinned Syft release archives. `go install` builds of Syft do
# not report a version, so CI installs the release archive with
# scripts/install-syft.sh and verifies it against these digests.
SYFT_SHA256_LINUX_AMD64  := ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
SYFT_SHA256_LINUX_ARM64  := 8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
SYFT_SHA256_DARWIN_ARM64 := 38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224

# SHA-256 of the pinned ShellCheck release archives (.tar.xz), equal to the
# digests GitHub reports for the release assets. CI installs the archive with
# scripts/install-shellcheck.sh and verifies it against these digests.
SHELLCHECK_SHA256_LINUX_AMD64  := 28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754
SHELLCHECK_SHA256_LINUX_ARM64  := ce1d8583a588c1065afc6808ee2d80746d463228323281e625300b3c5df35491
SHELLCHECK_SHA256_DARWIN_ARM64 := 4ea9ce683eb2a3350fb87940161b0c2c15e5d98dff3f410860401c9c9664c11a
