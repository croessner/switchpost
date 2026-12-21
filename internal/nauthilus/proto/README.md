# Nauthilus API definitions

Copies of the Nauthilus gRPC definitions that SwitchPost calls, unchanged.

- Source: the Nauthilus repository (GPL-3.0), commit `9a100b2611775deb5cded2ec88e3d3b29a140d7e` (2026-12-17), files `api/auth/v1/auth.proto`, `api/common/v1/common.proto` and `api/policy/v1/policy.proto` (M3.3 WP-3).
- Generated Go code: `internal/nauthilus/authv1`, `internal/nauthilus/commonv1` and `internal/nauthilus/policyv1`, with `make generate-proto` and the pinned generators in `tools/versions.mk` (protoc 37.0, protoc-gen-go v1.36.11, protoc-gen-go-grpc v1.5.1).
- `make check-proto` (part of the guardrails) checks the SHA-256 of these files and of the generated code (`SHA256SUMS`), the generator versions named in the generated code and, with the pinned generators installed, regenerates and compares. `make generate-proto` regenerates and records the sums. Update the copies only in a change of their own, together with the commit above.

SwitchPost does not depend on the Nauthilus module.
x
