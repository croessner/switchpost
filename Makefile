# SwitchPost engineering toolchain. See docs/developers/toolchain.md.
#
# Read-only checks never modify tracked files. Only `make fix` and
# `make generate-uml` rewrite files.

include tools/versions.mk

SHELL := /bin/bash

# -i (ignore errors) would turn a failed check into a pass, so refuse it.
# GNU Make 4 lists single-letter flags as the first word of MAKEFLAGS
# ("is"), GNU Make 3.81 as a dash word (" --no-print-directory -si").
# GNU Make 3.81 uses the bare first word too unless a long option is present.
MAKEFLAGS_SHORT := $(filter-out -% %=%,$(firstword $(MAKEFLAGS)))
ifneq (,$(filter 3.%,$(MAKE_VERSION)))
MAKEFLAGS_SHORT += $(filter-out --%,$(filter -%,$(MAKEFLAGS)))
endif
ifneq (,$(findstring i,$(MAKEFLAGS_SHORT)))
$(error make -i is not supported: it would turn failed checks into a pass)
endif

GO            ?= go
GOLANGCI_LINT ?= golangci-lint
GOVULNCHECK   ?= govulncheck
SYFT          ?= syft
DOCKER        ?= docker
ACTIONLINT    ?= actionlint
SHELLCHECK    ?= shellcheck

# VERSION is supplied externally. Empty means a local build that reports "dev".
VERSION ?=
MODULE  := github.com/croessner/switchpost
BIN_DIR ?= bin
# DIST_DIR is deleted by release-guardrails, so it must be a plain directory
# name inside the repository.
DIST_DIR ?= dist

ALL_ROLES := $(sort $(patsubst cmd/%/,%,$(wildcard cmd/switchpost-*/)))
ROLES     ?= $(ALL_ROLES)
# The only place that injects VERSION. Every build path goes through `build`.
LDFLAGS   := $(if $(VERSION),-X $(MODULE)/internal/buildinfo.Version=$(VERSION))

export GOFLAGS := -mod=readonly
export CGO_ENABLED ?= 0

TOOL_ENV = GO="$(GO)" GOLANGCI_LINT="$(GOLANGCI_LINT)" GOVULNCHECK="$(GOVULNCHECK)" SYFT="$(SYFT)" \
	ACTIONLINT="$(ACTIONLINT)" SHELLCHECK="$(SHELLCHECK)" SHELLCHECK_VERSION="$(SHELLCHECK_VERSION)" GO_VERSION="$(GO_VERSION)" GOLANGCI_LINT_VERSION="$(GOLANGCI_LINT_VERSION)" \
	GOVULNCHECK_VERSION="$(GOVULNCHECK_VERSION)" SYFT_VERSION="$(SYFT_VERSION)" ACTIONLINT_VERSION="$(ACTIONLINT_VERSION)"

.DEFAULT_GOAL := build

.PHONY: help build build-check fix fmt-check vet lint-config lint test race fuzz e2e pgtest alert-rules otlp-qual nauthilus-qual lookup-qual postfix-qual pfxhttp-qual milter-qual dkim2-qual shardpost-qual skew-qual lua-jit-qual sign-qual image image-smoke image-rehearsal image-memory image-hostrun \
	check-tools check-docs check-uml generate-uml check-openapi check-proto generate-proto check-cli generate-cli generate-config-reference man check-generate check-workflows check-scripts \
	guardrails guardrails-run govulncheck sbom release-artifacts release-archives release-guardrails \
	release-verify toolchain-selftest check-dist-dir install-hooks clean

help:
	@echo "Targets: build build-check fix fmt-check vet lint test race e2e pgtest check-generate"
	@echo "         guardrails govulncheck sbom release-guardrails install-hooks clean"
	@echo "Roles:   $(ALL_ROLES)"

## build: build the roles (default: all) into $(BIN_DIR) with one VERSION.
build:
	@test -n "$(ROLES)" || { echo "build: no role programs under cmd/"; exit 1; }
	@for role in $(ROLES); do \
		case " $(ALL_ROLES) " in (*" $$role "*) ;; (*) echo "build: unknown role $$role"; exit 1;; esac; \
	done
	@mkdir -p "$(BIN_DIR)"
	@set -e; for role in $(ROLES); do \
		echo "==> go build $$role"; \
		$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o "$(BIN_DIR)/$$role" "./cmd/$$role"; \
	done

## build-check: one total and one build per role through `make build`, shared VERSION,
## --version without configuration, the dev fallback and import boundaries.
build-check:
	@GO="$(GO)" MAKE="$(MAKE)" ./scripts/build-check.sh $(ALL_ROLES)

## fix: apply Go fixes, formatting and module tidying. Never part of guardrails.
fix:
	$(GO) fix ./...
	"$$($(GO) env GOROOT)/bin/gofmt" -w $$(git ls-files --cached --others --exclude-standard '*.go')
	$(GO) mod tidy

## fmt-check: fail on unformatted or unparsable Go files or an untidy go.mod, without changing them.
fmt-check:
	@GO="$(GO)" ./scripts/fmt-check.sh

vet:
	$(GO) vet ./...

lint-config:
	$(GOLANGCI_LINT) config verify

lint: lint-config
	$(GOLANGCI_LINT) run ./...

test:
	$(GO) test -count=1 ./...

race:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

## fuzz: run every fuzz target for FUZZTIME (default 10s) each.
fuzz:
	GO=$(GO) FUZZTIME=$(or $(FUZZTIME),10s) scripts/fuzz.sh

## e2e: small Docker mail path under contrib/. Required for M1 closure.
e2e:
	@if [ -e contrib/e2e ]; then \
		[ -f contrib/e2e/run.sh ] && [ -x contrib/e2e/run.sh ] || { echo "e2e: FAIL: contrib/e2e exists but contrib/e2e/run.sh is missing or not executable"; exit 1; }; \
		contrib/e2e/run.sh; \
	else \
		echo "e2e: NOT APPLICABLE: no local mail path yet (contrib/e2e absent). Required before M1 closes."; \
	fi

## alert-rules: check and unit-test the Prometheus alert rules in
## contrib/prometheus with promtool from the pinned Prometheus image (no
## network). M4.5 WP-4c.
PROMETHEUS_IMAGE ?= quay.io/prometheus/prometheus:v3.16.0
alert-rules:
	docker run --rm --network none -v "$(CURDIR)/contrib/prometheus:/rules:ro" -w /rules --entrypoint /bin/promtool $(PROMETHEUS_IMAGE) check rules switchpost-alerts.yml
	docker run --rm --network none -v "$(CURDIR)/contrib/prometheus:/rules:ro" -w /rules --entrypoint /bin/promtool $(PROMETHEUS_IMAGE) test rules switchpost-alerts_test.yml

## otlp-qual: export a role registry over OTLP/HTTP with Protobuf, client
## TLS and a bearer token to the OTLP receiver of the pinned Prometheus
## image (published on 127.0.0.1 only) and query what arrived. M4.5 WP-4d.
otlp-qual:
	PROMETHEUS_IMAGE=$(PROMETHEUS_IMAGE) go test -tags otlpqual -count=1 -run TestOTLPQual -v ./internal/scrape/

## pgtest: PostgreSQLQueueStore tests and the e2e suite against an isolated
## PostgreSQL in Docker (no network, socket only). Required for M2.1.
pgtest:
	@[ -x contrib/pgtest/run.sh ] || { echo "pgtest: FAIL: contrib/pgtest/run.sh is missing or not executable"; exit 1; }
	contrib/pgtest/run.sh

## nauthilus-qual: M3.1 WP-6 and M3.3 WP-3, SMTP AUTH and the Generic Policy
## API client against a real Nauthilus built from
## NAUTHILUS_SRC at NAUTHILUS_REV on an internal Docker network. On demand,
## not part of guardrails: it needs a Nauthilus checkout.
nauthilus-qual:
	@[ -x contrib/nauthilus-qual/run.sh ] || { echo "nauthilus-qual: FAIL: contrib/nauthilus-qual/run.sh is missing or not executable"; exit 1; }
	contrib/nauthilus-qual/run.sh

## lookup-qual: M10.5, the lookup helper's LDAP, MySQL, MariaDB and Redis
## maps against real servers on an internal Docker network. On demand, not
## part of guardrails: it builds an OpenLDAP image.
lookup-qual:
	@[ -x contrib/lookup-qual/run.sh ] || { echo "lookup-qual: FAIL: contrib/lookup-qual/run.sh is missing or not executable"; exit 1; }
	contrib/lookup-qual/run.sh

## postfix-qual: M11, BDAT, session reuse, XCLIENT and XFORWARD against a real
## Postfix on an internal Docker network. On demand, not part of guardrails:
## it builds a Postfix image.
postfix-qual:
	@[ -x contrib/postfix-qual/run.sh ] || { echo "postfix-qual: FAIL: contrib/postfix-qual/run.sh is missing or not executable"; exit 1; }
	contrib/postfix-qual/run.sh

## pfxhttp-qual: M3.2 WP-2, the Socketmap client against a real pfxhttp built
## from PFXHTTP_SRC at PFXHTTP_REV without network. On demand, not part of
## guardrails: it needs a pfxhttp checkout.
pfxhttp-qual:
	@[ -x contrib/pfxhttp-qual/run.sh ] || { echo "pfxhttp-qual: FAIL: contrib/pfxhttp-qual/run.sh is missing or not executable"; exit 1; }
	contrib/pfxhttp-qual/run.sh

## milter-qual: M3.3 WP-4, the Milter adapter against OpenDKIM 2.11
## (libmilter 1.0.1) from the local image MILTER_QUAL_IMAGE, pinned by
## image ID, without network. On demand, not part of guardrails.
milter-qual:
	@[ -x contrib/milter-qual/run.sh ] || { echo "milter-qual: FAIL: contrib/milter-qual/run.sh is missing or not executable"; exit 1; }
	contrib/milter-qual/run.sh

## lua-jit-qual: M17.3, every Lua test with native code (lua.jit) in a Linux
## container without network, for PLATFORM (default: this machine's).
lua-jit-qual:
	@[ -x contrib/lua-jit-qual/run.sh ] || { echo "lua-jit-qual: FAIL: contrib/lua-jit-qual/run.sh is missing or not executable"; exit 1; }
	contrib/lua-jit-qual/run.sh

## sign-qual: M17.4, dkimpy verifies the DKIM signatures and ARC chains of
## cleanup.signing, in a container without network.
sign-qual:
	@[ -x contrib/sign-qual/run.sh ] || { echo "sign-qual: FAIL: contrib/sign-qual/run.sh is missing or not executable"; exit 1; }
	contrib/sign-qual/run.sh

## skew-qual: release gate 10, the management program and the roles of
## this checkout against those of SKEW_REV. On demand, not part of
## guardrails.
skew-qual:
	@[ -x contrib/skew-qual/run.sh ] || { echo "skew-qual: FAIL: contrib/skew-qual/run.sh is missing or not executable"; exit 1; }
	contrib/skew-qual/run.sh

## dkim2-qual: M3.5 WP-7c5a, the dkim2d client against dkim2d DKIM2_REV
## (default v0.5.0) built from DKIM2_SRC without network. On demand, not
## part of guardrails.
dkim2-qual:
	@[ -x contrib/dkim2-qual/run.sh ] || { echo "dkim2-qual: FAIL: contrib/dkim2-qual/run.sh is missing or not executable"; exit 1; }
	contrib/dkim2-qual/run.sh

## shardpost-qual: M4.1 WP-2, LMTP delivery against ShardPost's LMTP
## front-end built from SHARDPOST_SRC at SHARDPOST_REV (default HEAD)
## without network. On demand, not part of guardrails.
shardpost-qual:
	@[ -x contrib/shardpost-qual/run.sh ] || { echo "shardpost-qual: FAIL: contrib/shardpost-qual/run.sh is missing or not executable"; exit 1; }
	contrib/shardpost-qual/run.sh

## check-tools: require the pinned tool versions and print them.
check-tools:
	@$(TOOL_ENV) ./scripts/check-tools.sh $(TOOLS)

check-docs:
	$(GO) run ./tools/checklinks .
	@$(MAKE) --no-print-directory check-uml

## check-uml: render the PlantUML sources in a temporary directory and compare the SVGs.
check-uml:
	@DOCKER="$(DOCKER)" PLANTUML_IMAGE="$(PLANTUML_IMAGE)" ./scripts/check-uml.sh

## generate-uml: re-render the tracked SVGs with the pinned PlantUML image.
generate-uml:
	@DOCKER="$(DOCKER)" PLANTUML_IMAGE="$(PLANTUML_IMAGE)" ./scripts/check-uml.sh --write

## check-openapi: compare the OpenAPI contracts with their reviewed baselines (record with: go run ./tools/openapicheck -write).
check-openapi:
	@./scripts/check-contract.sh openapi
	@$(GO) run ./tools/openapicheck

PROTO_ENV = PROTOC_VERSION="$(PROTOC_VERSION)" PROTOC_GEN_GO_VERSION="$(PROTOC_GEN_GO_VERSION)" PROTOC_GEN_GO_GRPC_VERSION="$(PROTOC_GEN_GO_GRPC_VERSION)"

check-proto:
	@$(PROTO_ENV) ./scripts/check-proto.sh

## generate-proto: regenerate internal/nauthilus with the pinned generators and record the sums.
generate-proto:
	@$(PROTO_ENV) ./scripts/check-proto.sh --write

## check-cli: compare docs/cli with the command reference of every role program.
check-cli:
	@./scripts/check-cli.sh

## generate-cli: regenerate docs/cli from the command trees.
generate-cli:
	@./scripts/check-cli.sh --write

## generate-config-reference: write docs/configuration-reference.md and the names of the Vim
## syntax (contrib/vim) from the configuration schema. The tests of internal/config compare them.
generate-config-reference:
	go run ./tools/configref

## man: write the manual pages of every program with a command tree and of the configuration
## file to $(DIST_DIR)/man.
man: check-dist-dir
	@DIST_DIR="$(DIST_DIR)" ./scripts/man.sh

check-generate: check-docs check-openapi check-proto check-cli

## check-workflows: validate the GitHub Actions workflows with the pinned actionlint.
check-workflows:
	$(ACTIONLINT)

## check-scripts: run the pinned ShellCheck on every tracked shell script.
check-scripts:
	@git ls-files -z -- '*.sh' | xargs -0 $(SHELLCHECK) -x

## guardrails: the read-only CI gate. Fails if any tracked or untracked file changes.
## MAKEFLAGS is cleared for the inner run so that -i or -k cannot turn failures into a pass.
guardrails:
	@before="$$(./scripts/tree-snapshot.sh)" || exit 1; \
	env -u MAKEFLAGS -u MFLAGS $(MAKE) --no-print-directory guardrails-run TOOLS="go golangci-lint actionlint" \
		$(foreach v,GO GOLANGCI_LINT ACTIONLINT DOCKER,$(v)="$($(v))") || exit 1; \
	after="$$(./scripts/tree-snapshot.sh)" || exit 1; \
	if [ "$$before" != "$$after" ]; then echo "guardrails: checks modified the working tree"; \
		diff <(echo "$$before") <(echo "$$after"); exit 1; fi; \
	echo "guardrails: PASSED"

guardrails-run: check-tools fmt-check vet lint check-workflows check-scripts build-check test race e2e pgtest check-generate

check-dist-dir:
	@[[ "$(DIST_DIR)" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$$ ]] || { echo "DIST_DIR must be a plain directory name, got '$(DIST_DIR)'"; exit 1; }

## govulncheck: scan code and tests with the pinned scanner and record the database snapshot.
govulncheck:
	@$(MAKE) --no-print-directory check-tools TOOLS="go govulncheck"
	@mkdir -p "$(DIST_DIR)"
	@$(GOVULNCHECK) -test -format json ./... > "$(DIST_DIR)/govulncheck.json"
	@{ echo "revision $$(git rev-parse HEAD)"; \
		if DIST_DIR="$(DIST_DIR)" ./scripts/release-preflight.sh --tree-only >/dev/null 2>&1; then echo "clean true"; else echo "clean false"; fi; \
	} > "$(DIST_DIR)/govulncheck.revision"
	@./scripts/govulncheck-report.sh "$(DIST_DIR)/govulncheck.json"

## image: the container image of every program (contrib/image/Dockerfile) as
## $(IMAGE):$(VERSION), for the local Docker daemon. Publishes nothing.
IMAGE ?= switchpost
image:
	@test -n "$(VERSION)" || { echo "image: VERSION is required"; exit 1; }
	@grep -q '^ARG GO_IMAGE=golang:$(GO_VERSION)-' contrib/image/Dockerfile || { echo "image: FAIL: contrib/image/Dockerfile does not build with Go $(GO_VERSION)"; exit 1; }
	$(DOCKER) build -f contrib/image/Dockerfile --build-arg VERSION="$(VERSION)" -t "$(IMAGE):$(VERSION)" .

## image-smoke: run the container example with synthetic traffic against
## $(IMAGE):$(VERSION) (contrib/image/smoke.sh): delivery and a drain.
image-smoke:
	@test -n "$(VERSION)" || { echo "image-smoke: VERSION is required"; exit 1; }
	SWITCHPOST_IMAGE="$(IMAGE):$(VERSION)" DOCKER="$(DOCKER)" contrib/image/smoke.sh

## image-rehearsal: rehearse a cutover and a rollback between two owners
## with synthetic traffic against $(IMAGE):$(VERSION) (contrib/image/rehearsal.sh).
image-rehearsal:
	@test -n "$(VERSION)" || { echo "image-rehearsal: VERSION is required"; exit 1; }
	SWITCHPOST_IMAGE="$(IMAGE):$(VERSION)" DOCKER="$(DOCKER)" contrib/image/rehearsal.sh

## image-memory: exhaust the memory of one tenant beside another with synthetic
## traffic against $(IMAGE):$(VERSION) (contrib/image/memory.sh).
image-memory:
	@test -n "$(VERSION)" || { echo "image-memory: VERSION is required"; exit 1; }
	SWITCHPOST_IMAGE="$(IMAGE):$(VERSION)" DOCKER="$(DOCKER)" contrib/image/memory.sh

## image-hostrun: a short run with synthetic load, messages at the size limit
## and a killed queue against $(IMAGE):$(VERSION) (contrib/image/hostrun.sh).
image-hostrun:
	@test -n "$(VERSION)" || { echo "image-hostrun: VERSION is required"; exit 1; }
	SWITCHPOST_IMAGE="$(IMAGE):$(VERSION)" DOCKER="$(DOCKER)" contrib/image/hostrun.sh

## release-artifacts: build candidate binaries from a clean commit with an explicit VERSION.
release-artifacts: check-dist-dir
	@VERSION="$(VERSION)" DIST_DIR="$(DIST_DIR)" ./scripts/release-preflight.sh
	@$(MAKE) --no-print-directory build ROLES="$(ALL_ROLES)" BIN_DIR="$(DIST_DIR)/bin" VERSION="$(VERSION)"
	@VERSION="$(VERSION)" DIST_DIR="$(DIST_DIR)" ./scripts/release-artifacts.sh $(ALL_ROLES)

## release-archives: the files of a GitHub release in $(DIST_DIR)/archives: programs and manual
## pages per platform, the source SBOM and the digests. Publishes nothing.
release-archives: release-artifacts
	@$(MAKE) --no-print-directory man
	@$(MAKE) --no-print-directory sbom
	@VERSION="$(VERSION)" DIST_DIR="$(DIST_DIR)" MAKE="$(MAKE)" ./scripts/release-archives.sh $(ALL_ROLES)

## sbom: source and per-binary SBOMs for the candidate in $(DIST_DIR).
sbom:
	@$(MAKE) --no-print-directory check-tools TOOLS="syft"
	@SYFT="$(SYFT)" DIST_DIR="$(DIST_DIR)" ./scripts/sbom.sh

## release-guardrails: local release dry run. Publishes nothing and grants no deployment authority.
release-guardrails: check-dist-dir
	@VERSION="$(VERSION)" DIST_DIR="$(DIST_DIR)" ./scripts/release-preflight.sh
	rm -rf -- "./$(DIST_DIR)"
	$(MAKE) --no-print-directory guardrails
	$(MAKE) --no-print-directory govulncheck
	$(MAKE) --no-print-directory release-artifacts
	$(MAKE) --no-print-directory man VERSION="$(VERSION)"
	$(MAKE) --no-print-directory sbom
	@$(MAKE) --no-print-directory release-verify

## release-verify: verify an existing candidate in $(DIST_DIR) against HEAD and VERSION.
release-verify: check-dist-dir
	@VERSION="$(VERSION)" DIST_DIR="$(DIST_DIR)" ./scripts/verify-release.sh $(ALL_ROLES)

## toolchain-selftest: inject one defect per case into a temporary copy and expect each check to fail.
toolchain-selftest:
	@./scripts/toolchain-selftest.sh

install-hooks:
	@./scripts/install-hooks.sh

clean: check-dist-dir
	@[[ "$(BIN_DIR)" =~ ^[A-Za-z0-9_][A-Za-z0-9_-]*$$ ]] || { echo "BIN_DIR must be a plain directory name"; exit 1; }
	rm -rf -- "./$(BIN_DIR)" "./$(DIST_DIR)"
