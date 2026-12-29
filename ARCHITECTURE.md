# SwitchPost architecture

[Documentation](docs/README.md) · [Developer guide and UML](docs/developers/README.md) · [Proposed milestones](#proposed-development-milestones)

Implementation baseline 0.2 · December 17, 2026. Built and compared with the program in December 2026: the [conformance page](docs/developers/conformance.md) names code and evidence for every section, what is deferred, and where the program deliberately differs. An *Implementation status* paragraph below records its milestone; where it and that page differ, that page is right.

SwitchPost is designed as a standalone mail transfer agent written in Go. It is not a replacement for Postfix. Many of its ideas proved themselves there first, and the project owes much to that work. SwitchPost has its own architecture and configuration, and feature parity is not a goal. Its sister project, ShardPost, handles mailbox storage. SwitchPost is responsible for transport and queueing up to confirmed handoff. ShardPost decides how to store a message after that.

For each recipient, operators need to know who is currently responsible for the message and what may happen next. These questions define the boundaries between inbound processing, the queue and outbound delivery.

**Iterative development.** Confirmed functional commitments and safeguards remain in force. Implementation and testing may lead to changes in the details of YAML, Protobuf and the implementation itself. Update documentation and tests in the same step. Keep published contracts backward compatible or introduce a new version.

[Joining an existing mail system](#joining-an-existing-mail-system) covers the additional integration work a site with running mail services needs.

## 1. Requirements

**Core SMTP features for the first production release.** Both inbound and outbound SMTP must support SIZE, 8BITMIME, PIPELINING, ENHANCEDSTATUSCODES, SMTPUTF8, DSN, STARTTLS, REQUIRETLS and LIMITS. EHLO advertises only the capabilities actually available on that listener in its current TLS state. After STARTTLS, the SMTP client evaluates the new set of EHLO capabilities.

**Required transport security.** SwitchPost must support DANE for SMTP according to [RFC 7672](https://www.rfc-editor.org/rfc/rfc7672.html) and MTA-STS according to [RFC 8461](https://www.rfc-editor.org/rfc/rfc8461.html) as a sending SMTP client and evaluate applicable policies for every delivery attempt. As a receiving MX, it must support the necessary TLS configuration including certificate rotations. DNS publication and HTTPS provision are separate operational tasks. For TLS-RPT, a [separate report service](#separate-tls-rpt-service) is required.

Submission uses AUTH over TLS with Nauthilus. The public MX does not advertise AUTH. Connections on port 465 start with implicit TLS. Port 587 requires STARTTLS before AUTH or message submission.

Plan for CHUNKING with BDAT early on. Enable BINARYMIME separately, only once filters, queue and the entire delivery path have demonstrated binary safety. XCLIENT and XFORWARD remain optional and restricted to explicitly authorized internal connections. TURN, ETRN, ATRN and EXPN are out of scope.

VRFY is a basic SMTP command. On public listeners, SwitchPost responds to every syntactically valid VRFY request with 252, without querying the directory or disclosing address information. Recipient validation takes place at RCPT TO. See [RFC 5321 §7.3](https://www.rfc-editor.org/rfc/rfc5321.html#section-7.3).

- **Independent architecture.** A dedicated cleanup step prepares each submission for the queue. The queue manager owns acceptance, scheduling, recovery and completion of delivery jobs.
- **Extensible protocol processing.** Use small, task-specific Go interfaces and composition to separate protocol engines, processing stages and decision policies. Each engine retains its own state machine and response semantics. Shared policies must not assume events that the protocol does not support.
- **Multi-domain, multi-listener and multi-instance.** An instance can serve multiple domains and listeners. The mapping must be unique before startup.
- **Inbound mail and submission** have separate access rules. Each SMTP phase supports ordered rules and maps inspired by Postfix.
- **Outbound delivery** is equally important to the MTA. Routing, connection setup, SMTP dialogue, transmission and result processing each need their own intervention points. Decisions must be traceable per recipient.
- **One program per role.** Each role has a separate executable in the same repository and Go module. A single Make invocation builds all programs. Each program can also be built, installed and started independently. There is no single binary with a role selector. Operators select packaging and deployment independently per role. Build and verify all role binaries at one version before publishing any subset.
- **Common version number.** A single Make invocation passes the externally supplied `VERSION` to all programs. Individual builds use the same mechanism. Each binary reports the embedded version consistently through `--version`.
- **In-house SMTP implementation.** SwitchPost implements its own SMTP server, SMTP client and LMTP client. It will not use a third-party SMTP engine such as `go-smtp`. SwitchPost generates and processes bounces and DSNs, including the special return paths used by DKIM2.
- **Choosing dependencies.** The Go standard library and the libraries already selected form the basis for development. Choose additional dependencies based on their benefits, maintainability and integration cost. Use established implementations such as `crypto/tls` and `crypto/x509` for TLS, certificate validation and cryptographic operations. Do not implement custom cryptography.
- **JMAP** is to be considered as a possible submission path from the beginning. All submission paths share authorization, acceptance guarantees, and delivery status.
- **Horizontal scalability** is a core goal. Reception, queue capacity, and outbound delivery must be able to expand independently across multiple nodes.
- **Multiple instances** must be able to run securely side by side on one host. An instance must not access another instance’s messages or credentials, adopt its decisions or take over its delivery jobs.
- **Submission authentication** relies exclusively on Nauthilus. SwitchPost handles SMTP AUTH with the submitting client. As an outbound SMTP client it can separately [authenticate to a fixed relay host](#outbound-smtp-auth-for-a-fixed-relay-host). Cyrus SASL and Dovecot SASL are excluded.
- **Maps** include Socketmap and LMDB as the first local format. Berkeley DB and the Postfix map type `hash:` are excluded.
- **Integration** with Postfix Policy Service, Milter, and MTA Hooks is mandatory. An installation can specifically activate the services per instance and phase.
- **Nauthilus Generic Policy API.** SwitchPost integrates the authorization decision in addition to the previous interfaces. gRPC is preferred, alternatively HTTP is available. Each selected stage begins in observation mode. Enforcement is explicitly activated per stage. Authentication via Nauthilus remains a separate process.
- **Operation and documentation.** A modern CLI client for local map work and server queries is mandatory. It explains decisions of all phases and separates side-effect-free simulation from historical information. Each own HTTP API receives a versioned OpenAPI contract. The documentation is maintained starting from the first change.
- **Unit tests from the outset.** Across the project, add unit tests for every affected role when implementing a protocol feature. The protocol core must be testable in isolation without a network, running services, a queue or Fx. Cover normal and invalid exchanges, boundary values and both permitted and forbidden state transitions.
- **End-to-end Docker stack under `contrib/`.** Starting with the first development iteration, maintain a small, reproducible test environment with our own lightweight Go test client covering the entire mail path. External test suites are optional. Update end-to-end tests alongside any changes to the protocol exchanges and queue paths they cover.
- **Traceability.** The operational logging captures the complete request and delivery metadata in the original format by default. JSON and text are selectable and content-equivalent. Secrets, AUTH data, and mail contents are excluded. Each submission carries its session ID as the origin across the queue. The queue ID is created with the decision to store on disk and remains stable across retries. Each delivery attempt receives its own ID.
- **Status catalog.** SMTP replies, including intermediate replies, Enhanced Status Codes and DSN mappings follow a [shared catalog](docs/status.md). Operators may configure [reject footers](#smtp-reject-footers-and-soft-bounce) for eligible replies. Original diagnostics and protocol semantics are preserved.
- **Measurability from the first development step.** Detailed times in the operational log and configurable Prometheus and OpenTelemetry instrumentation are required for all areas. The [measurement contract](docs/telemetry.md) separates queue wait time, scheduler delay, active attempts, and total runtime. Sampling and limited metric labels do not change the complete operational log.
- **Proxy operation.** Each listener can be configured independently for the HAProxy PROXY Protocol. The trust boundary lies at the immediately connected proxy.
- **Full support for [draft-degennaro-mta-hooks-03](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03).** The development target for the MTA role covers all nine stages and every requirement, recommendation, option and permitted variant of this revision. This includes all direct routing fields with and without named routes. Section 6 illustrates selected parts of this scope. Operators configure which features an instance enables and which permissions each service receives independently of that scope.
- **Reliable delivery** requires durable acceptance, separate results per recipient, retries and delivery reports. A restart must never reschedule confirmed successes.
- **Confirmed configuration model.** A single YAML file is sufficient. SwitchPost follows the current Nauthilus model. Operators can split the configuration into required, optional and environment-specific includes and apply targeted patches. Kubernetes distributes the same application configuration. SwitchPost does not define a separate Kubernetes manifest format. XACML applies to the policy model. Before startup, the CLI validates each effective value and explains its origin and reload behavior. A generated field reference documents this contract.
- **Confirmed reload contract.** A new TLS certificate takes effect at the next handshake. Rules, maps and scripts change at the next mail transaction or delivery attempt. Work in progress retains its generation. Removed listeners stop accepting connections and drain within a bounded period. Invalid scripts prevent activation of the candidate configuration. Switching between FileQueueStore, PostgreSQLQueueStore and RedisQueueStore requires a planned migration. Roll out new binaries by replacing processes in stages.
- **Built-in Gopher Lua JIT support.** Our fork `github.com/croessner/gopher-lua-jit` is required for interventions at protocol stages. Operators can enable scripts per stage. No Lua VM needs to run when no scripts are active. The [Lua policy API v1](#10-switchpost-lua-policy-api-v1) defines the stage functions, typed results and execution boundaries. Active scripts run in separate Lua worker processes.
- **Effect of scripts.** SwitchPost enforces authorized Lua decisions at inbound and outbound protocol stages. Lua may also suggest a delivery class, a temporary rate limit per destination, an error classification and retry profile, pre-reload checks and operational diagnostics. Each suggestion must include a reason. Go checks the limits, logs the decision and retains sole control of queue state. See [five additional use cases](docs/reload-lua.md#five-additional-use-cases).
- **Finite limits throughout the project.** Every limit has a documented finite default, unit and valid range. An omitted value uses the default. An explicit zero never silently means unlimited. Zero is valid only where its limiting effect is documented, such as allowing zero additional retries. Otherwise it is invalid. Effective local limits apply to optional and external components as well.
- **Mandatory queue rules.** Operators configure the limits. Code defines valid state transitions, retry calculations, protection against tight retry loops and checks on deadlines and reservations. These invariants apply to all three stores, administrative actions and external services.

**How to read this baseline.** Sections 2–7 and 10 specify the implementation target. Section 8 defines the build order and release tests. The [decision register](#9-implementation-decisions-and-release-gates) resolves the original 19 design questions and separates implementation gates from operator choices. A baseline default applies when the field is omitted. Values explicitly marked as examples or load-test inputs are not production sizing claims. A proposed wire shape or YAML spelling is the starting contract for fixtures until versioned, not evidence that a command or external endpoint is deployed. Explicit requirements take precedence over illustrative examples and older companion notes. This English document is authoritative.

<a id="2-proposed-division-of-responsibilities"></a>

## 2. Division of responsibilities

The message path within an instance has four core roles. Inbound adapters conduct the protocol exchange and receive data provisionally. Cleanup prepares the approved version for transport. The queue manager owns durable state and assigns jobs as they become due. The delivery service communicates with the next server and reports results. All roles use the same rule evaluation mechanism with the actions permitted for that role. Each core role runs in a separate process. The operating profile and QueueStore limits determine the number of processes per role.

Only the queue manager initiates changes to the delivery status via the common contract `QueueStore`. This role can be executed on many nodes simultaneously. A logical queue comprises the jointly configured data of an instance. Only processes explicitly assigned to this queue share work. Independent instances with the same local identifier remain separate. There is no global coordinator for job assignment.

### Listeners, instances and domains

A listener possesses the local address, the port, the protocol mode and the TLS profile. It belongs to exactly one instance. This instance possesses the trust boundaries, queue, access points and resource budgets. A domain defines its role as an end destination, relay destination or authorized sender domain within this instance, each with a directory, alias rules, signature profile and transport. The sender role grants no reception rights.

The start check rejects overlapping bindings including wildcard addresses. An SMTP listener's `::` accepts IPv6 only, so a host with both families lists `0.0.0.0` and `::`. The first matching rule under `smtpd.inbound_domains` determines the target role of the recipient domain. The configured order also applies in cases of overlaps between fixed and dynamic domains. Domains in separate instances may repeat provided the access is uniquely separated. Listeners and domains can tighten an instance specification. In case of incompatible specifications, the last valid configuration remains active.

**Example.** Instance North operates on 192.0.2.10 port 25 for MX and 465 for submission. example.net goes via LMTP to ShardPost, example.org via a fixed relay. Both domains can appear in the same MX transaction. For external destinations, the submission client requires a suitable authorization. Instance South may serve example.net on 192.0.2.11 separately. An additional binding from South on all IPv4 addresses on port 25 would be a start error. A deviating SNI name selects no other queue.

#### Named instance with three listeners

**Confirmed.** Even in single operation, each instance has a name. Listeners are freely nameable within their instance. Their behavior results from the configuration. Certificate selection by SNI is optional (`tls.sni`).

**Example.** The three listeners of `frankfurt` use the same global TLS profile.

```yaml
tls.profiles:
  public-mail:
    tls.min_version: "1.2"
    tls.reload:
      tls.check_interval: 5m
    tls.certificates:
      - tls.chain: "${file:/etc/switchpost/tls/mail.example.org/fullchain.pem}"
        tls.private_key: "${file:/etc/switchpost/tls/mail.example.org/key.pem}"
    tls.sni:
      "smtp.kunde.example":
        tls.certificates:
          - tls.chain: "${file:/etc/switchpost/tls/smtp.kunde.example/fullchain.pem}"
            tls.private_key: "${file:/etc/switchpost/tls/smtp.kunde.example/key.pem}"
core.instances:
  frankfurt:
    core.hostname: mail.example.org
    smtpd.listeners:
      public-mx:
        smtpd.milter_service: MX
        smtpd.protocol: smtp
        smtpd.addresses: ["192.0.2.10", "2001:db8::10"]
        smtpd.port: 25
        smtpd.tls_profile_ref: public-mail
        smtpd.tls_mode: starttls
      submission-465:
        smtpd.milter_service: ORIGINATING
        smtpd.protocol: submission
        smtpd.addresses: ["192.0.2.10", "2001:db8::10"]
        smtpd.port: 465
        smtpd.tls_profile_ref: public-mail
        smtpd.tls_mode: implicit
      submission-587:
        smtpd.milter_service: ORIGINATING
        smtpd.protocol: submission
        smtpd.addresses: ["10.20.0.10"]
        smtpd.port: 587
        smtpd.proxy_protocol:
          smtpd.version: v2
          smtpd.trusted_peers: ["10.20.0.5/32", "10.20.0.6/32"]
          smtpd.header_timeout: 3s
        smtpd.tls_profile_ref: public-mail
        smtpd.tls_mode: starttls_required
```

The listener on port 587 expects a PROXY v2 header from one of the two authorized peers before the SMTP greeting. STARTTLS is required before AUTH and submission.

**TLS file references.** SwitchPost adopts only the `${file:/pfad}` syntax from the Nauthilus configuration draft (§6.2). The reference occupies the entire field value, contains no spaces and loads the file contents. Only explicitly authorized fields may resolve such references. In addition to `tls.private_key`, SwitchPost supports this syntax specifically for the public TLS certificate chain in `tls.chain`. Never expose private key material in CLI output, configuration views, logs, error messages or elsewhere. Retain the paths for periodic file checks and explicit reloads.

When directly reading and merging the YAML files, `smtp.kunde.example` must remain as a single key of the SNI map. The dots in the DNS name must not create subpaths.

During the TLS handshake, the SNI name `smtp.kunde.example` selects its own certificate list. If SNI is missing or the name is unknown, the default list for `mail.example.org` applies. SNI exclusively influences the certificate selection. Instance, queue, and permissions remain unchanged. Invalid profile or certificate references prevent activation. In this case, the last valid state remains active during reload.

**Confirmed [certificate change](docs/reload-lua.md#certificate-rotation).** Regular file checking via `stat` and an explicit reload trigger the same local check. The interval of five minutes is an example. Even with a new key, SwitchPost automatically and atomically assumes the valid state from certificate chains, keys, and SNI mappings for the next handshake. In case of error, the previous state remains active and the operation receives an alarm.

**Implementation status (M10.4, December 22, 2026).** Built as described, for server and client certificates in every role. The check runs with the first handshake after the interval, not on a timer, so an idle listener reads nothing. Tests: `TestCertificatesSNI`, `TestCertificatesRotation`, `TestClientCertificateRotation`.

The administrator is responsible for their own DNS and TLSA entries and coordinates their publication with the provision of the files. Local activation requires neither an additional release nor a DNS or TLSA check. The outbound DANE check according to section 4 remains required.

**Required DANE rule for MX targets.** For every DANE-MX and port, the DNSSEC-secured TLSA record must cover every certificate chain that can actually be delivered for this target name according to the selected TLSA usage. This applies across all involved servers, including RSA and ECDSA variants and during a key change. For `3 1 1`, `_25._tcp.mail.example.org` needs a corresponding SHA-256 entry for every different leaf SPKI. Certificates that are used exclusively for other SNI names or submission ports do not belong in this record as a general rule. See [RFC 7672 §8.1](https://www.rfc-editor.org/rfc/rfc7672.html#section-8.1).

With constant TLSA parameters, publish the new mappings additionally at least two TTLs before the key change. Only remove old entries when no involved server delivers the old variant anymore. See [RFC 7671 §8.1](https://www.rfc-editor.org/rfc/rfc7671.html#section-8.1).

### Go architecture

Cobra is intended for the Go server commands for startup and configuration verification. Build the separate administrative CLI in Go with Cobra as well. An existing YAML library reads the files directly. SwitchPost uses neither Viper nor a custom YAML parser for this. Merging and provenance tracking are handled by a common loader for server and CLI. Unknown keys are rejected. Validate checks typed values while custom checks verify cross-references and conflicts. Use `go-playground/validator/v10` for field constraints and `go.yaml.in/yaml/v3` nodes for source-aware decoding. Pin reviewed versions before implementation. Operation uses immutable verified configuration states.

Uber Fx manages the lifecycle of each role’s process. Each process validates its configuration and reports readiness independently. The queue manager restores queue state. Inbound services accept messages only once cleanup, the queue and all required checks are available. During graceful shutdown, the instance first stops accepting new messages and then stops assigning jobs. Handoffs in progress have a limited time to finish. Each role closes only its own resources.

**Guidelines for later implementation.** Small interfaces arise at the consumer for specific tasks such as map queries, reservations, or result persistence. Concrete types are connected through composition. Fx remains at the application boundary. Common invariants such as the check of relay rights, TLS minimum values, and state transitions each have exactly one implementation (DRY). SMTP and LMTP retain their different completion rules. Network operations receive deadlines and cancellable contexts, while parallel work has fixed upper limits. Errors must remain traceable until a functional decision is made.

#### Required engineering toolchain

The [M1 toolchain](docs/developers/milestones.md#m1-local-mail-path) is mandatory from the first implementation change. Use Nauthilus Director as the model for Make targets and CI, Nauthilus for Protobuf compatibility and software bills of materials (SBOMs), and ShardPost for checking generated files in isolation. Keep SwitchPost independently buildable. Pin the Go toolchain, linters, generators, scanners and workflow actions in version control. Document prerequisites and print effective versions in CI.

| Entry point | Required behavior |
|---|---|
| `make build`, `make build-check` | Build all implemented roles and check individual builds, shared `VERSION`, role-specific imports and `--version` without starting services. |
| `make fix`, `make vet`, `make lint` | Apply Go fixes and formatting only on explicit request. Run `go vet`, verify formatting and validate the repository configuration for pinned `golangci-lint` before linting. Checks must leave tracked files unchanged. |
| `make test`, `make race`, `make e2e` | Run unit and regression tests, the Go race detector and the small Docker mail path. Cover parser and state transitions, resource limits, forbidden transitions and sensitive data in logs. Keep extended fault and load profiles separate. |
| `make check-generate` | Regenerate in a temporary directory and compare against tracked output. Include `check-docs`, `check-openapi` and `check-proto` as their inputs appear. Compare published OpenAPI operations and Protobuf wire descriptors against reviewed baselines. Reject incompatible changes to an existing API version even if generated files match. |
| `make guardrails` | Run build checks, vet, lint, tests, race, E2E, documentation links and generation checks through the same targets locally and in CI. Fail on missing required tools, unexpected changes or failed checks. Keep `fix` out of this read-only path. |
| `make govulncheck`, `make sbom` | Scan Go dependencies and code with the pinned scanner. Record the vulnerability database snapshot used. Generate machine-readable inventories for the source revision and each shipped binary and image, identified by artifact digest. |
| `make release-guardrails` | Require guardrails, a successful vulnerability check and complete SBOMs for the candidate. Verify artifact versions and digests before publication. This check grants no deployment authority. |
| `make install-hooks` | Offer opt-in local Git hooks for fast checks. Preserve existing hooks and report conflicts. CI always runs independently of hook installation. |

GitHub Actions must run guardrails on pull requests and pushes to the main branch. Run `govulncheck` on main, on a schedule and for each release candidate. Require successful checks for the candidate revision before release. Missing or failed scans block publication. Run untrusted changes without release credentials. Retain sanitized results tied to the revision.

A check for a contract or artifact that does not exist yet must report its scope as inapplicable. Enable it with the first corresponding input in the same change. A missing baseline for an existing published contract, a missing expected artifact or an unavailable runner cannot count as success.

#### Confirmed package and module boundaries

SwitchPost starts in a repository with exactly one Go module `github.com/croessner/switchpost`. The following package boundaries are required.

- **`smtp/`** is the independently usable, custom-written SMTP and LMTP library with the import path `github.com/croessner/switchpost/smtp`. It processes commands, data frames, single-line and multi-line responses, and the negotiation of extensions. Client and server have separate state machines. LMTP maps the completion responses to the accepted recipients in their order. The library depends on neither Fx nor SwitchPost configuration, policies, queue, or internal adapters. It can be tested independently with recorded dialogues.
- **`internal/`** contains the SwitchPost components and adapters. Reception and outbound delivery control the dialogues and connect the stages with Cleanup, Routing, and Queue. The outbound delivery component translates the common SMTP result or the LMTP individual responses into completion, retry, and reports. Nauthilus, Maps, Milter, MTA Hooks, Lua, QueueStores, and TLS-RPT are connected via the small interfaces of their respective consumers.
- **`internal/worker`** is the common Go library for admission, limited work pools, and their lifecycle in the existing module. Each component manages its own pools and budgets per process and instance. There is no global work queue. The independent library `smtp/` imports neither this package nor process logic.
- **`cmd/`** contains a lean program entry point for each role. It imports only the required components and assembles its own Fx dependency graph. Common Go libraries and Cobra helpers bundle things like version output, configuration selection, and error representation. They must not pull in a central registration of all roles.

A second module with its own `go.mod` is only considered upon specific need, such as for an independent version cycle of the library. A later `go.work` assumes a corresponding need in the joint development of multiple modules. The separate TLS-RPT service also starts in the same module.

#### Shared worker management

**Deployment per role.** Reception only requires admission before the start of the goroutine for an SMTP session. Lookup and Cleanup use their own work pools with finite parallelism, a limited waiting list, and a wait period. Outbound delivery only requests a job from the queue manager with a free local slot. It does not create an additional unsecured pre-queue. If assignment remains pending, it releases the slot. The [overload control](#delivery-slots-and-overload-control) determines the respective limits.

**Lifecycle.** The package considers `context.Context` during waiting and passes it to the running work. Cancellation, timeout, errors, and regular completion release acquired slots exactly once at the end of use. In the event of a worker failure, the package reports the error to the component and limits restarts through backoff. It does not repeat a functional job. When shrinking via reload, active tasks continue until there is again space under the new limit. Upon stopping, admission ends first. Waiting tasks receive a response, and active tasks may run to completion within the shutdown period. Afterwards, the process signals the cancellation via the context. Occupancy, wait depth, wait time, rejected admissions, cancellations, errors, and restarts are measured for each role and pool.

**Functional limit.** QueueStore, delivery deadlines, 3:1 selection, acquisition and renewal of reservations, as well as the clarification of uncertain handoffs, remain with the queue manager and the responsible components. The protocol component determines the SMTP response. A free worker slot alone allows neither a delivery nor the acknowledgment of acceptance.

##### Panic recovery and worker supervision

**Required isolation.** Each SMTP session, worker and other goroutine started by SwitchPost must install its own recovery boundary before doing work. Call `recover` directly from a deferred function in the [same goroutine](https://go.dev/ref/spec#Handling_panics). A parent cannot catch a child goroutine’s panic. Propagate failure to the owner rather than returning an apparent success. If the failure is demonstrably isolated, abort the affected work, cancel dependent operations, release each acquired local resource exactly once and close the affected session. Other sessions and workers continue. Replace a failed pool worker with bounded restart backoff while the pool is running. The pool must never replay the interrupted job.

**Protocol and queue ownership.** Before closing the connection, the SMTP handler may send 451 only if the current protocol state permits that reply, no conflicting reply has started and non-acceptance is certain. If a commit could still succeed, follow the [inbound commit rules](#proposed-handling-of-an-uncertain-inbound-commit). Never send a negative reply after commit or while the outcome is unknown. Close without inventing a final reply and preserve the original acceptance ID for recovery. For outbound work, preserve confirmed per-recipient results. If a handoff may have succeeded but its result is unknown, record it as `uncertain` or let queue recovery reconcile the outstanding attempt if recording fails. Releasing a local slot does not authorize another send. Only the queue manager may schedule further attempts under the existing reservation and retry rules.

**Process safety.** If shared state may be inconsistent, immediately stop admission and new assignments in the affected process, withdraw readiness and prevent further use of suspect state. Perform only safe, bounded shutdown work and exit for restart by an external supervisor. Do not resume by replacing an individual worker. Some [fatal Go runtime failures](https://go.dev/src/runtime/panic.go) can terminate the process without recovery or cleanup. Durable queue recovery must also work in that case.

**Diagnostics.** Emit a structured event with component, phase, available session and queue IDs, build version and a sanitized stack trace limited to function names and source locations. Exclude raw panic values, function arguments, secrets and message content. Count panics and worker replacements with bounded labels such as component and phase. Keep IDs in logs only. Alert on repeated panics and monitor process exits independently.

#### Lua execution and policy boundaries

Use the [versioned callback registry](#callback-registry) for all 41 optional entry points. Bind a source file to one stage per named binding. The same [configuration compiler](#shared-configuration-compiler) validates the export, parameters, grants, limits and failure mode. See the [complete configuration and Lua example](#complete-binding-example). The registry defines the SwitchPost design, independent of the embedded VM’s public Go API.

An enforced protocol decision takes effect within its phase. Queue class, temporary destination pacing, retry classification, candidate checks and diagnostic explanations are [advisory](#reports-and-additional-advisory-functions). Only Go owns authentication state, SMTP replies, final validation, durable acceptance, route bindings, reservations and recorded outcomes. Keep Lua and MTA Hooks permissions separate. The independent SMTP library has no script runtime dependency.

Use separate restricted worker processes per instance and trust domain, a fresh state per call and bounded local IPC. Start with the Lua 5.1 interpreter. Verify optional JIT parity and resource bounds before enabling it. Follow the [failure matrix](#mode-and-failure-matrix) and worker recovery rules above. Pool replacement never replays mail. Offline tests may run isolated scripts on fixtures. Route previews and history never invoke live scripts.

#### Separate programs and access rights

The separation of the programs is confirmed. The names and the specific division of the interfaces in the table are examples. For each program entry, the directory of the same name is located under `cmd/`.

| Example for the program | Responsibility | Restricted access |
|---|---|---|
| `switchpost-receive` | SMTP reception and submission | Own listeners, associated TLS keys, authorized checks and submission via Cleanup. No direct queue write access |
| `switchpost-cleanup` | Check input format and generate outbound delivery draft | Assigned data stream, temporary storage, required filters and handoff to the queue. No assignment of delivery jobs |
| `switchpost-queue` | Commit, state management, reservation and recovery | Exclusive write right on the local spool or necessary PostgreSQL or Redis rights for its own queue. No access to SMTP credentials |
| `switchpost-deliver` | SMTP and LMTP outbound delivery | Job-bound content, allowed destinations, required signing and relay access and result message with attempt token. No modification of the QueueStore outside of the queue interface |
| `switchpost-lua` | Execution of activated scripts | Only authorized stage data and limited helper calls of its own instance. No general service access |
| `switchpost-tlsrpt` | Merge partial aggregates and send reports | Only assigned report identities, aggregates and report transports. No access to the mail queue |
| `switchpost-lookup` | Optional Socketmap server for directory maps | Only its maps' database roles and fixed queries, read-only sessions. No access to the mail queue |
| `switchpost-mcp` | Optional read-only MCP endpoint for diagnosis | Only the management API of its instances with the permission `inspect`. No access to queue storage, messages, mail protocols or credentials other than its own |

The local and remote interfaces check the identity of the calling process, its role, instance and allowed operation. The common configuration structure must not make foreign keys or credentials accessible to any role. Each role only receives its required view and resources. The queue manager confirms the durable acceptance via the response to Cleanup and reception. A successful handoff to the next process alone is not sufficient for the final SMTP-250.

#### Common build version

Make passes `VERSION` for each program via the `-X` option of the [Go-linker](https://pkg.go.dev/cmd/link) to the same string variable of a common, role-independent Go package. A possible name is `github.com/croessner/switchpost/internal/buildinfo.Version`. The variable remains uninitialized or receives a constant string as a default value, for example `dev` for local builds without version specification.

The common Cobra helper reads the embedded version before loading the operating configuration and before starting Fx. A possible call of `switchpost-queue --version` delivers the output `switchpost-queue 1.2.3` for a build with `VERSION=1.2.3`. The common version number does not require common packaging or simultaneous delivery.

### How engines, stages and policies interact

The engine controls the protocol exchange. A stage defines which typed data is available at that point and which decisions are permitted. It invokes the policies compiled for that stage and validates their results. Each policy receives only the view it needs and returns a proposed decision. It writes neither to the network connection nor directly to the queue.

**Example.** The routing stage uses the small interface `RoutePolicy`. Its sole method `Decide` receives the context and routing data of a recipient and delivers a decision or an error. A domain rule selects the "Mailbox" profile for Anna and "Partner relay" for Ben. After checking the profiles, the stage hands off the groups to the respective engine. The SMTP client assigns a common DATA final response to all recipients accepted in this transaction. The LMTP client reads a separate response for each accepted recipient. Both report individual results to the queue manager. Another routing rule can be added without changing either of the two dialogs.

### YAML, includes and effective values

**Master configuration example.** [The full YAML reference](docs/switchpost.full.yaml) connects the independent excerpts in one multi-instance design. The [reading guide and reference scenarios](docs/README.md#full-configuration-reference) explain active choices and commented alternatives. Keep the fixture synchronized with configuration changes. This architecture remains authoritative for behavior. Additional draft field spellings illustrate the intended schema pending implementation.

#### Required notation and resolution rules

Every fixed SwitchPost field belongs to a module. Use one canonical spelling in examples, patch paths, diagnostics, CLI output and the generated reference. Write the module prefix and field name together with a literal dot. `core.instances` is **one** YAML key. Indentation creates the hierarchy. In the documentation, `→` separates the path segments, for example `core.instances → gateway → smtpd.listeners → partner-in → smtpd.identity_map_ref`. For patches, `core.path` contains a list of complete segments. Loader, CLI and field reference must not separate module names or payload data at dots.

| Namespace | Responsibility |
|---|---|
| `core` | Instances, hostname, postmaster, condition sets, includes and patches |
| `smtpd` and `smtp` | Inbound mail, including submission and inbound rules, and outbound delivery, including SMTP and LMTP settings and outbound TLS policies, respectively |
| `tls`, `lookup`, `nauthilus`, `milter` | TLS connection profiles, maps and connections, authentication profiles and filters |
| `routing` and `grpc` | Global routes, routing defaults, common limits of internal handoffs and gRPC transport parameters |
| `dsn` | Optional report templates and return of the original in self-generated error reports |
| `cleanup`, `queue`, `postgresql`, `redis` | Preparation, queue and profiles of the storage providers |
| `forwarding`, `canonical`, `bcc` | Scoped forwarding, address rewriting and automatic blind copies |
| `lua` | Instance-scoped script bindings, typed parameters, grants, worker limits and call sites |
| `admin`, `mcp`, `jmap` | Administrative access, the read-only MCP endpoint, native JMAP submission and the JMAP submission server |
| `policy`, `hooks` | Policy services and MTA Hook registrations |
| `dns`, `tlsrpt` | Resolver configuration and TLS reporting |
| `logging`, `prometheus`, `otel`, `metrics` | Operational log, metrics and telemetry |

**Names and values.** Free block names such as `gateway`, `partner-in`, `partner-out` and `kunden_zertifikate` remain unprefixed YAML keys. `smtpd.action: permit` contains an enum value. `smtpd.partner: kunde_nord` compares a payload value. Neither resolves a block. The same applies to the external map name in `lookup.name`, for macros, file and DNS names, header values and file references. Entries under `lookup.entries` retain their literal keys and values. The fields of external protocols such as MTA hooks as well as protobuf fields remain unchanged.

**References.** Every fixed key with a reference to a named block ends in `_ref`. The field determines the target type and scope. `smtpd.identity_map_ref` and `smtp.policy_map_ref` search in `lookup.maps` of its own instance. `smtpd.tls_profile_ref` searches globally in `tls.profiles`. `queue.profile_ref` uses the provider determined by `queue.type`. In reference lists such as `smtpd.listener_in_ref` every element must designate a unique listener of the same instance. For a typed set reference such as `"@string.internal_listeners"` the set and then all contained listeners are checked first. Direct networks or addresses are literal values. For such lists `_ref` is omitted, for example in `smtpd.client_ip_in`. A map with dynamic profile names is typed at the point of use. The [Partner connection](#tls-maps-for-partner-connections) shows both directions. Named routes resolve globally under `routing.routes`.

**Inheritance and overrides.** Only explicitly inheritable fields adopt the parent value. Local condition sets completely replace global sets of the same type and name. A route overrides the specified SMTP fields individually. An allowed override across documented levels remains visible with its origin. Duplicate definitions of the same level and ambiguous mappings are errors. A missing local reference must never accidentally select a block of another instance.

**Reading the examples.** The excerpts are independent scenarios or additions. They do not form a single file to be read together. Complete configurations must also define the listeners, client TLS profiles, policy services, filters, hooks and Lua scripts presupposed in the short excerpts. For the examples, `nauthilus-client`, `postgres-client` and `redis-client` are TLS profiles provided separately. The following sequence describes the merging before the final reference check.

#### Reading YAML directly and reporting errors

**Confirmed.** An existing YAML library provides the node structure with all key occurrences and their source positions. SwitchPost checks this structure against its own configuration schema before a conversion into maps could conceal duplicate entries. The common loader for CLI and server retains file, line and column for each field until the reference check and for the display of the effective configuration.

The compiler emits one canonical representation. For example, the outbound greeting name belongs to the gateway instance.

```yaml
core.instances:
  gateway:
    smtp.ehlo_name: mail.example.org
```

A patch addresses that same field with three complete path segments.

```yaml
core.patch:
  - core.op: replace
    core.path: [core.instances, gateway, smtp.ehlo_name]
    core.value: west.example.org
```

**Input compatibility only.** For known schema fields the compiler also accepts a nested module mapping such as `smtp: {ehlo_name: mail.example.org}` and normalizes it to the same field before applying patches. This does not introduce additional field names or arbitrary levels of nesting.

Exactly one notation is permitted per YAML block and module. If the block `gateway` already contains `smtp.ehlo_name`, it may not open a block `smtp` for another field such as `bind_ipv4` alongside it. Other modules in the same block may choose their notation independently. The loader forms the common canonical path only for known schema fields. It checks every file before merging. Explicitly permitted overrides between file layers occur subsequently on these paths.

**Payload data.** Free block names and entries under `lookup.entries` remain exactly preserved even if they look like module names. The keys `Kunde.Nord` and `kunde.nord` remain distinct. Neither `MX.Kunde.Example` nor `2001:DB8::42` will be decomposed, lowercased or reformatted. This also applies to patches and the origin display. Functional comparisons at runtime are separated from this.

**Diagnostics.** Report both source positions for duplicate keys and duplicate canonical paths, including equivalent dotted and nested forms. An example diagnostic is “gateway.yaml, line 8, column 9 · smtp.ehlo_name set more than once · first occurrence in gateway.yaml, line 5, column 5”. If different fields mix notations in the same module, report both conflicting locations. For unknown fields and invalid references, give the exact path including the list index, source location, expected type and scope. If a target exists but is of the wrong kind, identify its definition too. Omit source lines, secrets and protected file paths from diagnostics. An invalid candidate prevents startup or leaves the last valid configuration fully active on reload.

#### Loading the configuration

**Verified models.** ShardPost shows the entry point with one file and separate verification in `docs/configuration.md`. Nauthilus resolves includes recursively in `server/config/loader.go`, collects patches and verifies the merged document before and after their application. The Director uses the same order in `internal/config/include.go` and generates `docs/reference/config-paths.md` from the typed model, default values and metadata. SwitchPost extends the reference by the reload class and also considers optional subtrees without a preset instance.

**Proposed resolution.** A simple installation names only the main file. The same file with the same relative paths can be provided by a package, a container or a Kubernetes volume. A deployment tool may generate the files. Loading and verification follow the same process everywhere.

1. **Select environment.** Before merging, the main file determines the include group with `core.env_ref`. If the selector is missing, for example `SWITCHPOST_ENV` serves as a substitute. This one-time selection is separated from subsequent field overrides. Includes and patches must not redirect the current selection process.
2. **Resolve files.** For each file, first read `core.includes → core.required`, then `core.includes → core.optional`, then for the selected environment read its required list and optional list in declaration order. Relative paths start in the directory of the declaring file. Process nested includes before the respective file. Only the absence of an optional file may be skipped. Unreadable or invalid files, missing required files, cycles and exceeded depth, quantity or size limits prevent activation.
3. **Merging.** Apply the file layers in this order starting from typed defaults. Recursively merge nested key groups. Later scalars and lists completely replace earlier ones. The file declaring each entry follows its includes. Duplicate YAML keys in the same file, unknown fields and incompatible types are errors. A valid override between layers remains visible in the provenance chain.
4. **Targeted modification.** First check the merged tree structurally. Then apply collected patches from the includes and finally the main file in their order. For SwitchPost, `add` for new entries, `replace` for existing targets and `remove` for existing entries are proposed. Check operation, path, type and permission before every change. An invalid step discards the entire candidate. A later patch can also overwrite a value from the main file.
5. **Check final state.** Explicitly allowed environment variables override the patch result, expressly set and permitted CLI options have highest priority. Unset options change nothing. Afterwards, fully check types, mandatory fields, value ranges, cross-references and conflicts. The server only activates the checked state. In the event of an invalid reload, the last valid generation remains fully active.

**Example syntax as draft.** A main file can contain the key `logging.format` alone. The remaining entries show the optional extension for a location. Field names and values illustrate the model.

```yaml
core.env_ref: nord
core.includes:
  core.required: [basis.yaml]
  core.optional: [lokal.yaml]
  core.env:
    nord:
      core.required: ["standorte/nord.yaml"]
      core.optional: ["standorte/nord-lokal.yaml"]
logging.format: text
core.patch:
  - core.op: replace
    core.path: [logging.format]
    core.value: json
```

**Provenance and protection.** For every path, the CLI shows the effective value, its source and, if requested, all displaced layers. It distinguishes default value, file with line and include chain, patch with file and operation number, environment variable name and explicit CLI option. In the example, patch 1 with `json` wins over `text`. An explicitly allowed variable `SWITCHPOST_LOGGING_FORMAT=text` would win again. The display additionally names the effective time point as "next log event" and distinguishes the locally checked candidate from the actually active server state. The pre-check does not require a running server.

Protected fields show only the harmless source type, the protection status and the reload class. Values, confidential paths and previous secrets must not appear in the provenance chain nor in diffs, error messages, JSON outputs or the generated reference. This protection for configuration secrets does not change anything regarding the complete operational logging of the request and delivery metadata.

**Generated field reference.** For each path, the planned generator will document the type, unit, default value or “required” designation, valid values, protection status, stability, permitted environment variable, description and reload class. The class identifies the precise point of change, such as the next handshake, mail transaction or delivery attempt, or the need for a drain, rolling process replacement or migration. Where behavior is conditional, the reference states the condition and the CLI classifies the change based on the old and new values. Use placeholder paths for named listeners and instances. CI checks completeness against the typed model and detects stale output.
#### Shared configuration compiler

**Confirmed design.** CLI validation, startup and reload use the same configuration compiler. For identical inputs and the same schema version they must produce the same effective settings, rule order and diagnostics. Resolve includes, patches, environment overrides, inheritance and explicit resets before checking the effective configuration of each instance. Keep the original file, line, include chain and override history for each rule and referenced map entry. For an inherited route, show the supplying default and any instance override or explicit `null` that cleared it. Never print secret values.

**Confirmed diagnostic levels.** Report an **error** if the configuration cannot run as specified or violates a mandatory requirement. Abort startup or activation on any error. A rejected reload preserves the last valid generation. Report a **warning** if the configuration can run as specified but the resulting behavior may be operationally undesirable. Warnings alone permit activation. If a preview lacks a dynamic result, leave the dependent decision unknown. Missing preview data alone establish neither a configuration error nor a shadowed route choice.

Compile valid settings into an immutable candidate generation with resolved references and ordered rules. The [route preview](#route-selection-diagnostics) evaluates that same plan without activating it. Distinguish a candidate from the running generation and from a recorded historical decision. An unknown static route reference is an error even in a shadowed rule. Identify the instance, field path, offending name, expected scope and source position. A failed startup activates nothing. A failed reload leaves the last valid generation intact. A validation or preview request never changes the running generation.

### Limits at startup and on reload

The [draft for reload and Lua](docs/reload-lua.md) describes activation boundaries for listeners, TLS, ingress and outbound delivery rules, queue, cluster and operation. The CLI shall display in advance for each change whether new work can switch over directly, running work must drain, or a restart or a migration is required. A rollback releases a previously verified state. It does not revert a delivery already in effect.

The operator configures the first retry interval, the maximum spacing, the limited random jitter, the mail lifetime and an optional lifetime override for locally generated DSNs, attempt limits per recipient, global and target-specific concurrency, deadlines per processing step and total attempt, memory reserve as well as duration, renewal lead time and absolute maximum duration of a reservation per queue. The global concurrency includes all workers of the same logical queue. An additional node does not increase this budget.

Validate the fully resolved configuration, including all profile overrides, before startup and on every reload. Invalid combinations include an initial interval above the maximum, nonpositive timeouts (except an explicit no-wait setting such as `smtp.idle_timeout: 0s`), a negative jitter percentage, a destination limit above the overall limit, a reserve equal to or greater than usable capacity, and a renewal lead time equal to or greater than the reservation duration. The initial reservation must fit within the absolute maximum duration. The entire attempt, including the time needed to persist its result, must also fit within that duration.

In case of invalid start, no listeners open and workers do not accept recipient jobs. In case of invalid reload, the last valid generation remains fully active. The diagnosis names the affected fields and the conflict. In case of reduced concurrency, already reserved attempts drain within their deadline. New assignments wait for free capacity. Keep the reserve available for recording in-flight results, recovery and reports.
**Guard settings.** The [master configuration](docs/switchpost.full.yaml) illustrates finite settings for [admission and parser work](#smtp-framing-and-admission-safeguards) and [outbound target control](#network-boundaries-and-mx-selection). Reject duplicate or invalid networks, a progress grace period at or above the DATA deadline, nonpositive limits, more probes than available delivery slots, MX budgets below two and a TLS minimum below 1.2. A missing block uses finite defaults. Apply admission changes to new sessions, parser limits to new transactions and target settings to new attempts. Preserve active counters, pauses and leases across reload. Tightened mandatory network restrictions also apply before the next connection or reuse.

### Sliding-window rate limits for inbound mail and submission

**Confirmed convention.** Under `smtpd.rate_limits` are globally defined profiles with free names. Each instance activates its selection via `smtpd.rate_limits_ref`. The local list completely replaces an inherited list. The following numbers are example values.

```yaml
smtpd.rate_limits:
  pro_konto:
    smtpd.key: authenticated_account
    smtpd.windows:
      - smtpd.window: 1m
        smtpd.max_messages: 10
      - smtpd.window: 1h
        smtpd.max_messages: 100
        smtpd.max_final_recipients: 1500
  pro_client_ip:
    smtpd.key: client_ip
    smtpd.windows:
      - smtpd.window: 1h
        smtpd.max_messages: 500
        smtpd.max_accepted_recipients: 2000

core.instances:
  ingress:
    smtpd.rate_limits_ref: [pro_client_ip]
    smtpd.on_rate_limit_exceeded: defer
  submission:
    smtpd.rate_limits_ref: [pro_konto]
    smtpd.on_rate_limit_exceeded: defer
```

**Key and counting.** `authenticated_account` uses the stable account ID after successful login via Nauthilus. `client_ip` uses the verified client IP according to the listener's trust rules. All pods and listeners of an instance share the counters per key value. Two instances with the same profile maintain separate balances.

| Window limit | Contribution of an accepted message |
|---|---|
| `smtpd.max_messages` | One submission regardless of recipient count and outbound delivery variants |
| `smtpd.max_accepted_recipients` | Number of accepted RCPT TO commands before expansion. Rejected commands do not count |
| `smtpd.max_final_recipients` | Final recipients after alias resolution and final cleanup check |

The windows slide continuously. At each acceptance time, the preceding period of the specified duration counts. All active limits apply simultaneously and independently of the order. There is no additional burst budget. If a limit is exceeded, `defer` applies to the entire submission in the example. The LIMITS SMTP extension with RCPTMAX limits recipients per transaction. `cleanup.max_final_recipients` limits the final recipient count per message. Both limits remain independent of the time-related quotas.

**Validation during loading.** After inheritance, at most one profile per key type may be active per instance. Different key types may be combined. Empty reference lists, empty names, duplicate and unknown references prevent activation. Windows must be positive and finite. For each key type within the effective selection, identical durations are not permitted even for different metrics. `1h` and `60m` denote the same window. All limits of this duration must belong to the same entry. For different key types, the same duration may occur. In case of conflicts, report both locations with file, line and column. If reload is faulty, the last valid version remains active.

**Acceptance and concurrency.** After determining the final recipient count before queue release, check all affected counters across keys and windows jointly and reserve them atomically under the stable acceptance ID. Open reservations occupy capacity for competing submissions. If a limit is exceeded, no partial reservation remains. The previous external quota check before DATA does not replace this step. If the joint check cannot be performed reliably, defer temporarily.

Only the confirmed durable queue acceptance records the contribution at the acceptance time. If acceptance is known to be impossible, release the reservation. In case of uncertain commit, secure the reservation and also reconcile it based on the same ID with the queue status after restart. Recording and release must be idempotent. A timeout alone does not free capacity. Delivery retry, hold release and subsequent individualization do not burden the input quota again.

**Responsibility.** Only SwitchPost maintains the submission quotas per account and client IP. External MTA hooks do not share these counters and receive neither read nor write access. Even an agreement with `relax` cannot lift the local limits. An external service may additionally enforce an independent daily quota of a customer across multiple systems. Each quota is maintained exactly once at the responsible component.

### Rules and maps

#### Shared condition sets for connection rules

**Confirmed.** Instances inherit the global `core.condition_sets`. A local set of the same type and name completely replaces the global list for this instance. There is no implicit union. All other sets and instances retain their previous values. The typed references for `core.networks` and `core.strings` follow Nauthilus `feature/dynconfig`. Short lists may still remain directly in the condition, for example `smtpd.listener_in_ref: [internal-mx]`.

**YAML example.** The snippet applies to an instance with exclusively internal listeners. Both conditions under `smtpd.when` must be met. The release concerns only the connection establishment.

```yaml
core.condition_sets:
  core.networks:
    internal_clients: ["10.20.0.0/16"]
  core.strings:
    internal_listeners: [internal-mx, internal-submission]
core.instances:
  ingress:
    core.condition_sets:
      core.networks:
        internal_clients: ["10.20.4.0/24"]
    smtpd.connect_default: reject
    smtpd.connect_rules:
      - smtpd.when:
          smtpd.peer_ip_in_ref: "@network.internal_clients"
          smtpd.listener_in_ref: "@string.internal_listeners"
        smtpd.action: permit
```

In `ingress` the narrower network applies together with the inherited listener list. `smtpd.peer_ip_in_ref` always checks the actual socket peer, i.e., the proxy itself when a proxy is placed in front. The checked client IP remains a separate value for client-related rules. A network match replaces neither the check of the PROXY header and the trusted proxy peers nor the relay or sender check.

**Loading and diagnosis.** After merging the configuration, resolve the references per instance, type, and name and precompile the conditions. Unknown sets, references of the wrong type, and invalid networks prevent activation. In case of a faulty reload, the last valid version remains active. The CLI shows the effective values and their origin including file, configuration path, and global inheritance or local replacement for each condition.

**Acceptance tests.** On `internal-mx`, `10.20.4.7` matches in both network lists. `10.20.5.7` matches only in one comparison instance without local replacement. Another listener outside the list fails even with a matching IP. For proxy connections, select peer and transmitted client IP oppositely and check the separate evaluation. A direct list with the same values must deliver the same matches. For all three configuration errors, check start and reload as well as the origin display.

**Implementation status (M10.2, December 22, 2026).** `core.condition_sets` with `core.networks` and `core.strings` exists globally and per instance. A selector list of a listener, client or peer network, hello name, recipient domain, sender address or sender domain takes a reference in place of its values, under its own key or the one with the suffix `_ref` (`smtpd.client_ip_in_ref`); both spellings of one condition are a duplicate. The compiler puts the values of the set in the reference's place, so every check of a direct list applies to them too, and `config show --provenance` names the set, whether it is global or local, and its position. Certificate fingerprints and the enumerated conditions take lists only. Test: `TestConditionSets`.

#### Rule evaluation per stage

The operator assigns all decision sources per stage in **one common list**. At RCPT, the evaluation for each recipient starts from the beginning. The first reached rule with a terminal result wins for this recipient. A local rule can stand before or after Nauthilus, an access map, Postfix Policy Service, Milter, MTA hooks, or Lua. No source has a built-in priority. Use the same ordered mechanism for the Generic Policy API. There is no privileged provider, second policy pass or mandatory-rule marker. Hard protocol, integrity and authorization constraints are separate from configurable policy decisions.

#### Static rule coverage and precedence

Compile each rule against its stage. Conditions in one rule are conjunctive. Alternatives within a list are disjunctive. Missing optional facts do not match, including negative tests. A required lookup failure follows the error path. Reject an unknown predicate, wrong type, empty selector list, unavailable stage field or illegal action at load time. An unconditional rule is explicit. Observation records the would-be result and continues without mutations or enforcement. The following table assigns each decision one owner.

| Point | Built-in checks and selectors | Boundary |
|---|---|---|
| Connect and TLS | Listener, socket peer network, verified effective client network, verified certificate and mapped partner when available | Apply PROXY trust before client selectors. Re-evaluate TLS-dependent facts after the handshake. No inferred login. |
| HELO and EHLO | Name kind, exact names and optional DNS existence | Reset after STARTTLS. Literals skip name tests. No rejection solely for an address mismatch. |
| AUTH capabilities and AUTH | Listener, verified network and client certificate narrow the advertised mechanisms | Enforce the identical set at AUTH. Only Nauthilus authenticates. |
| MAIL | Ingress, null path, envelope address and domain, optional sender-login binding | Reset the transaction. A null path supplies neither a domain nor proof of origin. |
| Relay then RCPT | Destination class, listener, client network, partner, authenticated state, access map and policy chain | Deny relay by default. Restart both evaluations for each recipient. Never derive relay permission from RCPT acceptance. |
| Before DATA | Accepted RCPT count, listener and null sender | Count before expansion. Apply once before content, including the first BDAT boundary. |
| End of headers | Logical field counts, patterns, mailbox access and authorized From and Sender | Count Received independently. Validate every selected mailbox and repeat affected invariants after edits. |
| End of message and before queue | Filter results, trusted origin and message kind, permitted mutations | Keep callbacks distinct. Recheck final size, expansion, permissions, quotas and signatures before publication. |
| Dispatch and delivery | Bound route, destination rules, sender rules, rate and concurrency checks, TLS and response classification | Selection applies to unbound jobs. Recheck admissibility on each attempt. A later policy cannot reassign a bound job. |
| Reports and lifecycle | Stored outcomes, NOTIFY, return path, report kind, generation and administrative rights | Use the DSN and lifecycle contracts. No synthetic SMTP callbacks or generic permit over a store transition. |

An earlier terminal rule may skip later discretionary rules. Compile enabled sender-authorization checks as required validation at their own boundary even if an earlier permit would skip their list position. Reuse an identical verified result within the transaction. Revalidate changed inputs without replaying unrelated filters. No provider receives implicit precedence. Test a skipped optional rule, a required check after permit, observation followed by denial, a missing fact, a failed dependency, a rewritten sender and an independent second RCPT.

**Confirmed guideline.** For every adapter and every phase, the default actions per response as well as the error behavior are documented. Operators specify only deviations for that list entry under `smtpd.overrides`. All other responses retain their standard action. The CLI explains whether the effective action originates from the adapter standard or from an override.

#### Relay checks before the RCPT rule chain

**Confirmed.** For every `RCPT TO` SwitchPost first evaluates the domain information required for the destination and then checks `smtpd.relay_rules` with `smtpd.relay_default: reject`. Only a `permit` in this stage opens the path to the regular `rcpt` rule chain for exactly this recipient. A rejection or deferral terminates this RCPT before the regular chain. A later `permit` cannot replace a missing relay permission.

**YAML example.** The snippets assume the mentioned listeners. Here `ingress` is a public MX. The previous connect example for exclusively internal listeners is a standalone scenario.

```yaml
core.instances:
  ingress:
    smtpd.relay_default: reject
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [public-mx]
          smtpd.destination_in: [final, relay]
        smtpd.action: permit
  hub:
    core.condition_sets:
      core.networks:
        internal_clients: ["10.20.4.0/24"]
    smtpd.relay_default: reject
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [internal-hub]
          smtpd.client_ip_in_ref: "@network.internal_clients"
        smtpd.action: permit
  submission:
    smtpd.authentication:
      smtpd.provider: nauthilus
      smtpd.auth_profile_ref: mail-auth
    smtpd.relay_default: reject
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [submission-465, submission-587]
          smtpd.authenticated: true
        smtpd.action: permit
```

- **Public MX.** `smtpd.destination_in` uses the destination role from the first matching domain rule. `final` means local final delivery and `relay` means explicitly authorized forwarding for that domain. Other destinations are rejected by default. If a required lookup fails, apply `defer` before the result can be interpreted as a miss. *Implemented (M10.2):* a domain entry with `smtpd.recipient_class: relay` has the role `relay`, every other served domain `final`; a recipient elsewhere is external and matches only rules without the condition. `smtpd.tls_client_cert_verified: true` requires a client certificate this server verified; a permit for external recipients still has to say who may relay. `smtpd.relay_default: permit` loads only on an instance whose listeners are submission listeners or loopback addresses.
- **Internal hub.** Listener and verified client IP must match together. Behind a trusted proxy, the verified client address counts. The socket address of the proxy alone is not sufficient. If the required client identity is missing, the condition is not met. The local network set replaces the broader global set here.
- **Submission.** Both the matching listener and a login for the same session confirmed by Nauthilus are required. `authenticated` reads the session state without a new login. TLS specifications, sender rights, and recipient checks remain independently required.

**Acceptance tests.** In one MX transaction, test a destination the MX serves and one it does not. Only the first reaches the RCPT chain. Expect 4xx if the required domain map fails. At the hub, test an internal proxy address with an external client IP. For submission, test both listeners with and without authentication, then an authenticated session on another listener. Multiple RCPT commands must not trigger another login. Even after a successful relay check, the subsequent chain must be able to reject an unauthorized recipient.

#### Regular RCPT rule chain

**Confirmed RCPT example for submission.** The value of `smtpd.use` selects a built-in rule. The further list entries reference named connections. `smtpd.nauthilus_ref: send_as` designates the local Nauthilus policy for the current recipient here. A destination with the same name at the provider is not assumed. The example shows enforcement after an observation phase.

```yaml
core.instances:
  submission:
    lookup.maps:
      recipient_access:
        lookup.connection_ref: directory
        lookup.name: recipient_access
    smtpd.rcpt_default: permit
    smtpd.rcpt_rules:
      - smtpd.use: access_map
        smtpd.map_ref: recipient_access
      - smtpd.nauthilus_ref: send_as
      - smtpd.policy_service_ref: rate_limit
        smtpd.overrides:
          smtpd.ok: continue
      - smtpd.milter_ref: abuse
```

**Data source and search sequence.** The rule refers to the local name `recipient_access`. Under `lookup.maps` the operator selects a local map or a connection via gRPC or Socketmap. The excerpt uses the gRPC connection `directory` of the submission instance from section 3. A change of the source leaves the rule list unchanged.

For each RCPT the search begins at the first configured key for example the full recipient address before the domain. A real miss leads to the next key. If all keys are missing the next rule follows. At `DUNNO` the search ends in this map immediately and the next rule takes over. `PERMIT` `REJECT` and `DEFER` end the list only for this RCPT. Technical errors lead to `defer` without further search. `PERMIT` also does not extend relay or sender rights.

**Evaluation.** A condition that does not match or a `continue` result advances to the next rule. For RCPT, the terminal actions are `permit` (accept this recipient), `reject` (5xx) and `defer` (4xx). The first terminal match ends the list for this recipient. Only normal exhaustion of the list without a terminal result invokes `smtpd.rcpt_default: permit`. No additional final rule is needed. This permission applies only to this RCPT in the submission instance. It decides neither the outcome of other stages nor final message acceptance.

| RCPT source | Default actions for the responses shown | Effect of the configuration |
|---|---|---|
| Access-map | PERMIT → permit, REJECT → reject, DEFER → defer, DUNNO or complete miss → continue | Unchanged |
| Nauthilus | PERMIT after fulfilled obligations → continue, DENY → reject, NOT_APPLICABLE → continue, INDETERMINATE → defer | Unchanged |
| Postfix Policy Service | OK → permit, DUNNO → continue, REJECT → reject, DEFER → defer | Only OK leads to continue. Thus the check also reaches the Milter after OK |
| Milter | CONTINUE → continue, REJECT → reject, TEMPFAIL → defer | After CONTINUE this list ends regularly |

**Error handling.** In enforcement mode, service errors, invalid responses and timeouts for the four entries shown result in `defer`. This is a terminal result. The list default does not apply. Unknown response names or actions that are invalid for the stage under `smtpd.overrides` prevent activation. In observation mode the result has no effect and no obligations are executed.

**Milter.** The list entry is the decision point for the RCPT event. The adapter maintains the negotiated [Milter dialogue](https://www.postfix.org/MILTER_README.html) throughout the connection and message. CONTINUE advances to the next rule. REJECT and TEMPFAIL end processing for this RCPT. A Milter ACCEPT ends that filter’s participation as defined by the protocol. It does not grant blanket approval for subsequent SwitchPost rules. Never replay skipped events for a later decision. The adapter remains responsible for required context or abort notifications, negotiated notifications of rejected recipients and connection closure. If a filter cannot function correctly without the skipped events, configuration planning must require a compatible order.

**MTA Hooks.** Only when the list reaches this adapter does it evaluate its subscribed scanner chain under [revision -03 §§6.3–6.5](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03#section-6.3). Within the adapter, the appropriate grant and `relax` may soften an initial action that has not yet been finalized, even a reject. A terminal scanner action ends the internal chain as specified in the draft. With the appropriate adapter mapping, an unchanged default acceptance returns control with continue. An effective reject is terminal. Other stage-specific effects such as discard, quarantine and disconnect retain their protocol scope. Adapter errors follow the documented error path. Scanner errors use the agreed `onFailure`. Never reinterpret an error already handled. An earlier terminal list match cannot be replayed as an initial hook action or subsequently reversed.

**Limits of authorization.** The engine accepts only protocol-valid transitions within the instance and its underlying relay permissions. A permit cannot select another instance, open an unauthorized relay or remove a required TLS condition. These limits apply regardless of the policy provider. After acceptance, the recipient-specific state transitions for the relevant outbound stage apply. A completed handoff remains final.

#### Local quarantine decisions

**Confirmed guideline.** The operator configures the treatment per source and phase. In the case of DMARC-Fail with `p=quarantine`, the finding remains available as a signal and the local rule chain continues by default with `continue`. A third-party policy alone triggers neither a halt nor a rejection, even with `p=reject`. According to [RFC 9989 §5.4](https://www.rfc-editor.org/rfc/rfc9989.html#section-5.4), the recipient should incorporate further findings. For example, forwarding and changes by a mailing list can cause legitimate messages to fail DMARC. The local evaluation considers such circumstances before the final SMTP response. A rejection still occurs within the SMTP dialog. After acceptance, it is excluded.

**Authorized filter actions.** Anyone who wants to allow a filter to quarantine must explicitly activate a local rule with a corresponding quarantine target. For Milters, the negotiated quarantine capability applies at the message end, while for MTA Hooks, the grants and action semantics of the respective phase apply, including permissible `relax` within the scanner chain. A DMARC finding does not grant such rights. An effective authorized quarantine remains required to the extent provided. A subsequent `permit` must not delete the noted block. Conflicting `smtpd.overrides` that would silently reinterpret a granted action as normal delivery will fail during configuration checks. Impermissible requirements follow the respective adapter error path.

**Optional local hold.** Only an explicit operator rule or an authorized administrator may hold recipient jobs for quarantine. For this purpose, the "Held" queue state from section 5 is used. Upon acceptance, the content, affected jobs, and block must be durably recorded together before the positive final response is issued. If capacity is exhausted and acceptance is known to be impossible, defer temporarily. If the commit is uncertain, section 5 applies. Held jobs remain excluded from outbound delivery, even after restart. The number and bytes are limited per instance. In case of long hold duration or tight capacity, SwitchPost warns and escalates to operations. Thresholds remain configurable. Already accepted messages remain preserved even in case of space shortage. Release requires authorization and justification. Logging of set, warning, escalation, and release with source, rule or actor, time, queue ID, and affected recipients must be revisionable.

**Implementation status (M13.1, December 23, 2026).** A publication may carry a hold: content, jobs and the lock `quarantine` are one durable step in both stores (`sp_job.hold`, PostgreSQL schema version 40), with who held it and why. Rules and access maps hold with `hold` and `HOLD`; filters only where `smtpd.hold_sources` or a hook grant names it, and they discard only where `smtpd.discard_sources` or a grant does. `queue.hold` bounds the area, warns in the log and by an optional digest, and the release by lock name needs a reason. External DMARC results do not hold anything by themselves. Tests: `testAcceptHold` (both stores), `TestHoldByRule`, `TestMilterHold`, `TestHookHold`, `TestReleaseQuarantine`, `TestHoldWatch`, `TestHoldDigest` and `TestAcceptanceHold` (four roles, killed and restarted).

**Hold notifications.** Use [Prometheus with Alertmanager](docs/telemetry.md#hold-notifications) for per-instance held message count, held bytes and oldest active hold age as gauges. Never put addresses or IDs in labels. Start with warnings at 80% of the configured hold capacity or 24 hours of continuous hold, critical at 95%. Repeat at most hourly per instance and condition. Thresholds and intervals are adjustable. No alert changes the hold, delivery clock or storage ownership.

Each instance can also send a built-in digest to a configurable postmaster address. This is disabled by default. An existing address suffices. No dedicated mailbox is needed. Outbound delivery itself may be impaired. Group notifications and limit their frequency. Errors or holds affecting the digest must not trigger further digests. Neither notification path changes the remaining delivery budget or releases a hold.

**Postmaster address.** Instances without their own entry inherit the global `core.postmaster`. The entry `core.instances → <name> → core.postmaster` overwrites the address only for this instance.

```yaml
core.postmaster: "postmaster@example.org"
core.instances:
  ingress: {}
  submission:
    core.postmaster: "submission-team@example.org"
```

Thus, `ingress` inherits the global address and `submission` uses the local address. Both summary mails remain disabled. The address alone does not enable hold digests. `queue.hold_notify_by_mail_enabled` is set to `false` by default. Prometheus operates independently of this.

**Validation.** If summary mail is activated, check the effective address for validity and display the address along with the origin from global or local configuration per instance in the CLI.

#### Common lookup interface for gRPC and Socketmap

A map provides data. The calling rule defines keys, search order, and the meaning of the result. Only a true miss leads to the next key. Local parts remain by default, while domains are uniformly normalized.

- [Socketmap](https://www.postfix.org/socketmap_table.5.html) queries a named data set via the Postfix protocol. The adapter distinguishes between hits, misses, temporary errors, and permanent service or configuration errors. An error of a required map blocks the decision and additionally triggers an alarm in the case of configuration errors. It does not prove an invalid email address.
- Use immutable LMDB generations, read-only in mail roles. Build and validate a replacement outside the active path and publish atomically. Retain the old reader until its generation drains. Reject an unsupported format at load time. **Implemented (M9.1, December 22, 2026):** `lookup.type: lmdb`, `switchpost-map` and the rules in [Lookup results per consumer](docs/lookup.md). CDB followed with M17.2 (`lookup.type: cdb`).

**Confirmed roles.** The SwitchPost inbound service is the lookup client. Each instance names its connections under `lookup.connections` and the mapping of local name to connection and external map name under `lookup.maps`. gRPC and Socketmap are available as alternative protocols. Own providers can serve the appropriate contract directly without using the SwitchPost helper. For Socketmap, the client role of the reception continues to apply. The existing `pfxhttp` with an HTTP backend or a separate optional lookup program serves as the server. Only this separate SwitchPost program contains the drivers and access credentials for external LDAP, PostgreSQL, MySQL/MariaDB, and Redis maps. The inbound service only receives the rights and approved map names necessary for the respective service access. The helper maps names to fixed queries and treats keys as data. PostgreSQLQueueStore and RedisQueueStore use their own driver access, rights, and connections for the queue regardless of this. Local LMDB or CDB maps do not require a helper.

**Example with recommended initial values.** Each named connection has its own finite limits. The example queries relay domains from a gRPC directory and recipients from pfxhttp via a Unix socket. Its file rights restrict access to the authorized services. The Socketmap protocol itself does not authenticate the peer.

```yaml
core.instances:
  ingress:
    lookup.connections:
      directory:
        lookup.type: grpc
        lookup.endpoint: "directory.example.org:8443"
        lookup.mtls:
          lookup.server_name: directory.example.org
          lookup.ca_file: "/etc/switchpost/lookup/ca.pem"
          lookup.chain: "${file:/etc/switchpost/lookup/client.pem}"
          lookup.private_key: "${file:/etc/switchpost/lookup/key.pem}"
        lookup.max_query_bytes: 10000
        lookup.max_reply_bytes: 100000
        lookup.connect_timeout: 1s
        lookup.lookup_timeout: 6s
      pfxhttp:
        lookup.type: socketmap
        lookup.endpoint: "unix:/run/switchpost/maps.sock"
        lookup.max_query_bytes: 10000
        lookup.max_reply_bytes: 100000
        lookup.max_length_digits: 10
        lookup.connect_timeout: 1s
        lookup.write_timeout: 1s
        lookup.read_timeout: 5s
        lookup.lookup_timeout: 6s
        lookup.idle_timeout: 10s
        lookup.max_connection_age: 100s
    lookup.maps:
      relay_domains:
        lookup.connection_ref: directory
        lookup.name: relay_domains
      relay_recipients:
        lookup.connection_ref: pfxhttp
        lookup.name: relay_recipients
```

The rule uses the local map name regardless of the protocol. The external name from `lookup.name` is transmitted unchanged. Unknown connections, incompatible protocol options, or missing mandatory parameters prevent activation.

**Limits per connection.** For gRPC, the full uncompressed Protobuf messages including field identifiers and length specifications count. The client and provider limit sending and receiving. Connection establishment including mTLS and RPC must fit into the remaining time budget of the stage. For each call, the earlier deadline from the stage and `lookup.lookup_timeout` applies, with `lookup.connect_timeout` additionally for the establishment. Pass the cancellation and remaining time to the backend. Only Socketmap uses Netstrings and a textual status prefix.

##### Socketmap

**Byte counting.** As in the [Postfix manual for Socketmap](https://www.postfix.org/socketmap_table.5.html#protocol_limits), the request includes the map name, a space, and the key. The response includes the status, a space, and data or diagnostics. Bytes count including all UTF-8 bytes. Decimal length, colon, and trailing comma of the Netstrings count separately. The length specification may have at most ten digits. Check the number of digits, overflow, and payload limit before every buffer reservation. Never truncate.

During local reconciliation with `pfxhttp`, `protocol_reader.go` limits the request by default to 1 MiB and ten length digits. For responses, `client.go` checks the value alone against `socketmap_max_reply_size` (default 100000), while `postfix.go` appends the status with a space. With a 100000 byte response limit, at most 99997 value bytes remain for `OK ` with a value. Therefore, a value limit of 99997 is recommended on the pfxhttp side for this profile. The client continues to check every response itself.

**Time budget.** The proposed short deadlines for local services limit waiting during the SMTP exchange. The read budget accommodates the normal four-second pfxhttp request budget. The overall clock starts when the lookup begins and includes time spent waiting for the pool, connecting, writing and reading the complete response. The earliest of the stage deadline, overall deadline, individual operation deadline and maximum connection age applies. Partial reads do not extend a deadline. Each connection handles one request at a time and closes on idle timeout or at its maximum age. Invalid or unlimited values prevent activation.

**Results.** Only a complete `NOTFOUND ` is a miss. `OK` delivers the value to be checked. `TEMP` and `TIMEOUT` report operational errors, `PERM` a persistent query error with an alarm. For required checks, these errors as well as invalid values, unknown responses, size exceedances, and connection errors lead to `defer`. Do not switch to the next search key nor store a miss. Discard the connection upon deadline expiration or corrupted frame so that a late response is not assigned to a subsequent request.

##### gRPC contract

The contract below is fixed as `switchpost.lookup.v1` since M3.2 (`internal/lookup/proto`); changes go into a new version. The versioned lookup service is independent of the internal mail handoff. The provider checks the service identity confirmed via mTLS against instance, operation, and if applicable, map. The `instance` field alone does not grant authorization.

```protobuf
syntax = "proto3";
package switchpost.lookup.v1;

message LookupContext {
  string instance = 1;
  string map_name = 2;
}

service MapService {
  rpc Lookup(LookupRequest) returns (LookupResponse);
}

message LookupRequest {
  string instance = 1;
  string map_name = 2;
  bytes key = 3;
  LookupContext context = 4;
}

message LookupResponse {
  oneof result {
    bytes value = 1;
    Miss miss = 2;
  }
}

message Miss {}

service AccessService {
  rpc CheckAccess(AccessRequest) returns (AccessResponse);
}

message AccessRequest {
  LookupContext context = 1;
  bytes key = 2;
}

enum AccessAction {
  UNSPECIFIED = 0;
  DUNNO = 1;
  PERMIT = 2;
  REJECT = 3;
  DEFER = 4;
}

message AccessResponse {
  oneof result {
    AccessAction action = 1;
    Miss miss = 2;
  }
}

// Optional service providing a consistent view of the domain and recipient.
service RecipientService {
  rpc ResolveRecipient(ResolveRecipientRequest) returns (ResolveRecipientResponse);
}

message ResolveRecipientRequest {
  string instance = 1;
  string recipient = 2;
  LookupContext context = 3;
}

message ResolveRecipientResponse {
  enum Status {
    UNSPECIFIED = 0;
    DOMAIN_NOT_SERVED = 1;
    UNKNOWN_RECIPIENT = 2;
    VALID = 3;
    ALIAS = 4;
  }
  Status status = 1;
  optional string route_id = 2;
  AliasExpansion alias = 3;
}

message AliasExpansion {
  repeated string targets = 1;
}

// Optional check of a single account and sender address pair.
service SenderService {
  rpc CheckSender(CheckSenderRequest) returns (CheckSenderResponse);
}

message CheckSenderRequest {
  string instance = 1;
  string account_id = 2;
  string envelope_sender = 3;
  LookupContext context = 4;
}

message CheckSenderResponse {
  enum Result {
    UNSPECIFIED = 0;
    ALLOWED = 1;
    DENIED = 2;
    UNLISTED = 3;
  }
  Result result = 1;
}
```

**Composition and compatibility.** Map-based requests share `LookupContext` with instance and external map name. `Miss` denotes a genuine miss in the responses from MapService and AccessService. The existing individual fields retain type and number. During the transition, clients continue to send them with identical values for older peers. Older requests without context remain readable according to their previous contract. Contradictions between context and individual fields are contract errors. For sender and recipient queries, the context is added when the service queries a named map. The functional results remain independent. Sender authorization, route selection, and alias targets are not encoded as access actions.

**Access maps.** A hit with `DUNNO` terminates the key search in this map and leads to the next rule of the same stage. Only `miss` can allow the search with an additional key depending on the map purpose. `PERMIT`, `REJECT`, and `DEFER` deliver the corresponding terminal stage actions within the applicable protocol and relay boundaries. A missing result branch, `UNSPECIFIED`, or an unknown action value leads to `defer` when a check is required.

| Lookup result | Meaning for SwitchPost |
|---|---|
| gRPC `OK` with set `value` | Hit, even with null value bytes. The map rule checks the functional validity |
| gRPC `OK` with set `miss` | Real miss. The respective functional rule determines the consequence |
| `NOT_FOUND` | Unknown map, check configuration |
| `PERMISSION_DENIED` or `UNAUTHENTICATED` | Access denied or identity not confirmed |
| `UNAVAILABLE` or `DEADLINE_EXCEEDED` | Service down or deadline exceeded |

A missing result branch is a contract error. All RPC and contract errors remain separate from misses. When a check is required, `defer` applies, and additionally Alarm for configuration and authorization errors. No error triggers an implicit fallback query via the other protocol.

**Optional RecipientService.** Two individual map queries as in the YAML example do not guarantee a common view. Those who require this let the provider resolve domain responsibility, recipient, and if applicable route or direct alias targets from the same consistent data state. If the backend cannot perform this, the call fails. `DOMAIN_NOT_SERVED` denotes a non-served domain, `UNKNOWN_RECIPIENT` an unknown recipient in a served domain. Only with `VALID` is an optional, locally permitted `route_id` allowed. Unknown status values, `UNSPECIFIED`, and contradictory route specifications are errors. No result grants relay rights. The local relay check remains required. **Implemented (M17.2, December 23, 2026):** `smtpd.recipient_service_ref` and `smtpd.route_allowlist_ref` of an inbound domain entry.

**Alias resolution.** Specifically for `ALIAS` `alias` must be set and `targets` must contain at least one direct target. The component provides all immediate targets from the same view per query. If it cannot provide the list completely for example due to a size limit the call must fail. SwitchPost accepts no empty or incomplete lists and does not assume any subset. It resolves the targets recursively and checks for loops depth and quantity limits as well as forwarding rights per path. Upon acceptance SwitchPost stores the final targets including origin. During retry it checks routing and permissions only for open stored targets. A changed alias list does not replace these targets. See [Addresses and origin](docs/addresses-and-provenance.md).

#### Common rules for configuration changes

Rules, local maps and scripts are versioned together. The generation in effect at MAIL FROM applies until that transaction completes or is aborted. The next MAIL FROM uses the generation then active, even on the same connection. Each delivery attempt pins its generation before route and keeps it through result processing. A job may combine only attempts from the same generation. The queue preserves mandatory commitments such as REQUIRETLS and distinguishes them from policies that may be changed under §6.3 of the hook draft. Log external decisions with the service ID, full operational diagnostics and rationale as described in section 7.

## 3. Inbound mail and submission

| Time | Examples of rules and maps | Decision boundary |
|---|---|---|
| Connection before greeting | Source network, blocklist, concurrent connections | Greet, throttle or terminate connection |
| EHLO or HELO | Client name, network profile, offered extensions | Determine capabilities of this session |
| STARTTLS and new EHLO | Certificate profile, TLS status, release of AUTH | Reset SMTP state after successful TLS establishment and redefine capabilities |
| AUTH | Allowed mechanisms, attempt limit, Nauthilus result | Bind identity to the session |
| MAIL FROM | Sender rights, size limit, null reverse-path | Allow or reject new transaction |
| RCPT TO | Determine target role, check relay authorization, then evaluate regular RCPT rules, recipient directory and aliases | Decide only over the current recipient |
| Before DATA | Number of accepted recipients, free queue memory, quota | Allow data handoff or abort before content |
| Header, content and end of DATA | Filter, size control, allowed changes, final check | Confirm or reject entire SMTP transaction |

The public MX on port 25 does not offer AUTH. Unauthenticated clients may only submit for destinations they explicitly serve. Unknown recipients are rejected at RCPT as far as possible. If the directory is down, the client receives a temporary error. New or rewritten recipients undergo the target and relay check again. Upon RSET, transaction data is discarded, the session identity remains.

**SMTP recovery and accepted residual risk.** SwitchPost stores each recipient’s state durably. After a restart, the queue manager reschedules only outstanding jobs that are due. Confirmed completions stand. If the connection drops after the queue commit but before the sender receives the final `250`, resubmission can create a new job and cause duplicate delivery ([RFC 5321 §4.5.3.2.6](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.2.6)). Local idempotency does not guarantee deduplication across separate submissions.

**Alias handling.** Capture the original address and its authorization framework during RCPT, pre-check reachable end targets and finally resolve after permissible filter changes in the cleanup. Record the [mapping of original to effective targets](docs/addresses-and-provenance.md#aliases-and-forwarding) including forwarding rights, visibility and DSN parameters during commit. Route only open end targets again. The configured RCPT list remains authoritative once per received recipient.

### Rejection policy by reason

**Confirmed requirement.** Each instance can choose temporary or permanent rejection for individual reasons explicitly marked configurable in the [status catalog](docs/status.md#rejection-disposition-by-reason). The catalog must define a valid temporary and permanent reply pair for the relevant phase before enabling that choice. Without an override, use the catalog default. Operators cannot supply numeric codes, change the reason or grant acceptance. The confirmed RCPT pairs are listed below. The remaining baseline mappings follow the protocol phase rules below.

A conclusive directory result that a local mailbox does not exist selects `rcpt.unknown`. A timeout, unavailable directory or invalid lookup response selects `rcpt.lookup_unavailable` and always remains temporary. An unknown domain is a separate reason. Postfix likewise distinguishes [unknown local recipients](https://www.postfix.org/postconf.5.html#unknown_local_recipient_reject_code) from [unknown sender or recipient domains](https://www.postfix.org/postconf.5.html#unknown_address_reject_code).

**Proposed syntax.** Each entry in `smtpd.reject_policy` selects one exact key. The example requests a temporary rejection for a confirmed unknown mailbox.

```yaml
core.instances:
  ingress:
    smtpd.reject_policy:
      - smtpd.reply_key: rcpt.unknown
        smtpd.disposition: temporary  # Alternative: permanent
```

**Decision order.** First establish the actual cause and stable key. Apply the catalog default or the permitted per-reason override. Then apply `core.soft_bounce`, which always takes precedence over a permanent disposition. Render the effective reply and select the [footer](#smtp-reject-footers-and-soft-bounce) by the original key. Log the original reason, catalog decision and diagnostic, applicable override, soft-bounce effect and final disposition separately. A temporary response never turns a rejection into a successful RCPT.

**Validation and tests.** Reject duplicate, unknown, wildcard or ineligible keys, missing reply pairs and values other than `temporary` or `permanent` before activation. Preserve the active generation on invalid reload. Test an absent rule and both dispositions for `rcpt.unknown`, with soft bounce off and on. Verify that a permanent override cannot defeat soft bounce and that the same exact footer still wins when disclosure permits it. Simulate lookup failure, confirm temporary rejection and reject an attempted permanent override for that reason.

**Confirmed defaults.** The table applies only when the corresponding check runs and finds grounds for rejection. It does not enable any check. The linked Postfix values are comparison points for the individual checks. SwitchPost selects a disposition independently. A DNSBL hit requires a positive listing. A DNS or directory failure never proves absence or a listing. Invalid HELO syntax is a protocol error, separate from a negative DNS result.

| Reason when check is enabled | Proposed key | Postfix comparison | SwitchPost default | Configurable |
|---|---|---|---|---|
| Unknown client DNS name | `connect.unknown_client` | [450](https://www.postfix.org/postconf.5.html#unknown_client_reject_code) | temporary | Yes |
| Unknown HELO DNS name | `helo.unknown_domain` | [450](https://www.postfix.org/postconf.5.html#unknown_hostname_reject_code) | temporary | Yes |
| Unknown sender domain | `mail.unknown_domain` | [450](https://www.postfix.org/postconf.5.html#unknown_address_reject_code) | temporary | Yes |
| Unknown recipient domain | `rcpt.unknown_domain` | [450](https://www.postfix.org/postconf.5.html#unknown_address_reject_code) | temporary | Yes |
| Unknown local mailbox | `rcpt.unknown` | [550](https://www.postfix.org/postconf.5.html#unknown_local_recipient_reject_code) | permanent | Yes |
| Unknown relay recipient | `rcpt.unknown_relay_recipient` | [550](https://www.postfix.org/postconf.5.html#unknown_relay_recipient_reject_code) | permanent | Yes |
| Unknown virtual alias | `rcpt.unknown_virtual_alias` | [550](https://www.postfix.org/postconf.5.html#unknown_virtual_alias_reject_code) | permanent | Yes |
| Unknown virtual mailbox | `rcpt.unknown_virtual_mailbox` | [550](https://www.postfix.org/postconf.5.html#unknown_virtual_mailbox_reject_code) | permanent | Yes |
| DNSBL hit | `connect.dnsbl_listed` | [554](https://www.postfix.org/postconf.5.html#maps_rbl_reject_code) | permanent | Yes |
| Relay denied | `rcpt.relay_denied` | [554](https://www.postfix.org/postconf.5.html#relay_domains_reject_code) | permanent | Yes |
| Invalid HELO syntax | `helo.invalid_syntax` | [501](https://www.postfix.org/postconf.5.html#invalid_hostname_reject_code) | 501 permanent | No |
| DNS or directory failure | RCPT e.g. `rcpt.lookup_unavailable` | — | temporary | No |

**Confirmed RCPT replies.** The four unknown-recipient keys share `450 4.0.0` for temporary rejection and `550 5.1.1` for permanent rejection at reason level. For an unknown recipient domain use `450 4.0.0` or `550 5.1.2`. For relay denial use `450 4.7.0` or `550 5.7.1`. Both refuse relay. A failed RCPT lookup always returns `451 4.3.0`. Include enhanced codes only when applicable. These pairs do not define every other phase’s replies.

#### Disclosure to the submitting peer

**Confirmed modes, proposed YAML syntax.** Each instance controls how much detail it reveals for the four confirmed unknown-recipient reasons. Apply the disclosure mode after determining the effective disposition, including soft bounce. Keep the actual cause, catalog key and original diagnostic in the operational log. Never disclose internal addresses, expanded targets, table names or lookup data. This setting does not disguise a technical failure, an unknown domain or a relay denial. Different outcomes such as 250 and 550 can still reveal recipient validity.

```yaml
core.instances:
  ingress:
    smtpd.unknown_recipient_reply: generic  # Public MX default
  submission:
    smtpd.unknown_recipient_reply: reason   # Explicit example
```

| Mode | Permanent example | Temporary example |
|---|---|---|
| `generic` | `550 5.0.0 Recipient unavailable` | `450 4.0.0 Recipient unavailable` |
| `reason` | `550 5.1.1 No such mailbox` | `450 4.0.0 No such mailbox` |
| `address` | `550 5.1.1 No such mailbox <anna@example.org>` | `450 4.0.0 No such mailbox <anna@example.org>` |

Public MX instances default to `generic` when the setting is omitted. Determine public MX operation from the configured service role, never from an arbitrary instance name. The submission example explicitly selects `reason`, which omits the address. Only an explicit selection enables `address`. In `address` mode, render only the mailbox supplied by this peer in the current RCPT TO before any rewriting. Never take it from ORCPT, headers, another command or the directory. Omit the address if it cannot be rendered safely within the negotiated encoding and line limit. For `generic`, suppress footers entirely in this proposal so neither an exact match nor a wildcard can reveal a hidden distinction.

**Implementation status (M3.5 WP-6c, December 20, 2026).** `smtpd.reject_policy` and `smtpd.unknown_recipient_reply` are implemented for the reasons this build decides. These are `rcpt.unknown`, a conclusive recipient-directory miss, and `rcpt.relay_denied`, from a relay rule, the relay default or an `inbound.relay` Lua binding. Their reply pairs are `450 4.0.0` and `550 5.1.1`, and `450 4.7.0` and `550 5.7.1`. Since M5 the DNS checks decide `connect.unknown_client`, `helo.unknown_domain`, `mail.unknown_domain` and `rcpt.unknown_domain`, temporary by default, with the pairs of "Phase and lifetime boundaries" ([configuration](docs/configuration.md)); since M10.2 `smtpd.recipient_class` of an inbound domain entry decides between `rcpt.unknown`, `rcpt.unknown_relay_recipient`, `rcpt.unknown_virtual_alias` and `rcpt.unknown_virtual_mailbox`, and `smtpd.use: dnsbl` decides `connect.dnsbl_listed`. A wildcard, an unknown key, a second entry for one key, a missing value and a disposition other than `temporary` or `permanent` are refused at load. At RCPT the decision order is: the key, then the catalog default (permanent for both) or the override, then soft bounce, which turns a permanent disposition temporary, then the disclosure mode. A `reply decision` log line records the key, the original code, enhanced code and catalog text, the disposition and its source, the soft-bounce effect, the disclosure mode and the effective codes, without an address. `smtpd.unknown_recipient_reply` defaults to `generic` for every instance. That is the public MX default; an instance with no smtp listener (for example a submission instance) should select `reason` explicitly, since this build derives no service role. In `address` mode the reply names the mailbox of the current RCPT as received, before canonical rewriting or alias expansion. It does so only as printable ASCII and only when the whole line stays within 512 octets; otherwise the reason is sent alone. A recipient lookup failure stays `451 4.3.0`, whatever the policy says. Footers are described under "SMTP reject footers and soft bounce".

**Acceptance tests.** Omit the setting on a public MX, rename the instance and verify that `generic` still applies. Check each enabled reason and its default, both dispositions where allowed, and rejection of overrides for fixed reasons. Test all three disclosure modes with soft bounce on and off, two pipelined recipients, different ORCPT and rewritten addresses, a long address, exact and wildcard footers and an invalid mode on reload. Compare the peer-visible line with the original logged reason. All four unknown-recipient reasons must give identical generic replies for the same effective disposition. A lookup outage must still return the technical temporary reply.

### SMTP reject footers and soft bounce

**Confirmed.** SwitchPost owns the SMTP code, any applicable Enhanced Status Code, base text and separators. An instance may append one footer to a local 4xx or 5xx reply only when the [status catalog](docs/status.md#safe-text-customization) explicitly permits it. The optional `smtpd.reject_footers` list matches the stable catalog key, never the displayed code or diagnostic text. When disclosure allows a footer, an exact `smtpd.reply_key` takes precedence over `"*"` regardless of list order. The wildcard covers only eligible keys without an exact entry. With no match, send the base reply unchanged. Footers do not affect authorization, protocol state or [DSN templates](#optional-templates-for-failures-and-delays).

**Soft bounce.** Each instance defaults to `core.soft_bounce: false`. When enabled, SwitchPost centrally treats permanent rejections as temporary failures. Preserve the original decision, codes, diagnostic and catalog key separately from the effective outcome. For policy refusals, the engine selects a protocol-valid temporary reply with a matching enhanced class where applicable. A footer cannot select codes or turn rejection into acceptance. Never issue a negative reply for a committed message or invent a rejection for an uncertain commit. The following rules define the baseline beyond RCPT.

**Phase and lifetime boundaries.** The [SMTP reply sequences](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.3.2) constrain every mapping. For configurable client DNS, HELO DNS and DNSBL findings, record evidence at the source stage and enforce the decision at RCPT by default. Use 450 4.0.0 or 550 5.7.1 for the two name checks and 450 4.7.0 or 550 5.7.1 for a positive listing. Apply sender-domain policy at MAIL using 451 4.0.0 or 550 5.1.8. A DNS failure is temporary and never a positive listing. The Postfix column is a comparison of individual restriction defaults, not a wire-code mapping. A deferred restriction stays attached to every applicable RCPT until its context changes. Do not treat an IP mismatch alone as a failed HELO check.

Soft bounce changes local permanent rejection decisions and the treatment of downstream permanent delivery failures. Preserve the observed peer response and store the separate effective temporary classification. Back off only for affected open recipients. Never retry a confirmed success, bypass security, undo a discard or reopen a terminal result. Map a local permanent policy refusal at MAIL or end of DATA to 451 4.7.0, a temporary authentication failure to 454 4.7.0 and an early service refusal to 421 with closure. Keep fixed syntax, command sequence, framing and negotiated capability errors protocol-correct. They are not configurable policy refusals. For a required temporary service refusal without a valid in-phase reply, close safely. Never generate an extra response on an uncertain commit.

The original delivery budget and maximum attempt count still terminate retries. A terminal local expiry generates at most the normally permitted failure report, never a new lifetime. Soft bounce does not convert expiration into another temporary failure. DSN expiry follows the separate administrative double-bounce path. Persist the disposition and configuration revision that governed each attempt. A reload applies to the next decision without retroactive reclassification. Test mixed LMTP success and failure, disabled and enabled mode, a mid-retry reload, expired reports and empty reverse-paths.

```yaml
core.instances:
  ingress:
    core.soft_bounce: false  # Normal rejection handling
    smtpd.unknown_recipient_reply: reason  # Explicitly allow a reason-specific footer
    smtpd.reject_footers:
      - smtpd.reply_key: "*"  # Fallback for eligible replies only
        smtpd.text: "Reference {session_id}"
      - smtpd.reply_key: rcpt.unknown  # Exact match wins even when listed last
        smtpd.text: "Contact {server_name} with reference {session_id}"
```

**Illustrative reply.** With `reason` selected, enhanced status codes negotiated, server name `mx.example.net`, session `S42` and soft bounce disabled, the engine could render the following line before CRLF.

```text
550 5.1.1 No such mailbox - Contact mx.example.net with reference S42
```

**Proposed macros.** Allow only `{session_id}`, `{server_name}`, `{timestamp_utc}` and, once assigned, `{queue_id}`. Never allocate a queue ID for a footer. Use bounded, single-line substitutions without expression evaluation, secret access or message data. Reject duplicate keys including a second wildcard, unknown or ineligible keys, empty text, unknown placeholders and control characters at load time. Validate the template before substitution and the rendered result again for the negotiated character set, control characters and the [512-octet reply line limit](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1.5), counting codes, separators, text and CRLF. If a value is unavailable or the result is unsafe or too long, omit the entire footer, keep the effective base reply intact and record a safe diagnostic. Do not retry with the wildcard or truncate the line.

**Implementation status (M3.5 WP-6c2, December 20, 2026).** `smtpd.reject_footers` is implemented for the local policy refusals that this build sends. These are the keys:

- connect and hello: `connect.denied`, `connect.deferred`, `hello.denied`, `hello.deferred`;
- MAIL: `mail.sender_denied`, `mail.sender_deferred`;
- RCPT: `rcpt.unknown`, `rcpt.relay_denied`, `rcpt.relay_deferred`, `rcpt.denied`, `rcpt.deferred`, `rcpt.lookup_unavailable`, `rcpt.no_route`;
- DATA command: `data.denied`, `data.deferred`;
- end of content: `message.denied`, `message.deferred`, `header.denied`, `header.deferred`.

No other reply can carry a footer, and the configuration refuses any other key. That covers greetings, successes, EHLO, AUTH, TLS, syntax, sequence, capacity and size replies. It also covers rate-limit, storage and staging refusals at end of content, and a disconnect at any stage, even where its 421 equals a deferral. The wildcard covers only these keys.

The key comes from the decision, not from the wire reply. A Lua header rule's `header.denied` or `header.deferred` keeps its key, although it answers with the message reply, and a softened reply keeps its footer. The footer is appended to the last line of the effective reply after ` - `.

Under the `generic` disclosure, `rcpt.unknown` carries no footer, not even the wildcard.

At load, each key, including the wildcard, may appear once. The text must be non-empty, printable ASCII of at most 400 octets, and brace only the four placeholders.

`{timestamp_utc}` renders as `YYYY-MM-DDThh:mm:ssZ`. `{queue_id}` has a value only when cleanup refuses a message that already had an ID, by a `cleanup.before_queue` rule (M10.6); the text is allowed for `message.denied` and `message.deferred` only (`conflict` otherwise), and where receive itself gave the refusal the footer is omitted. The ID names nothing in the queue, only the log lines of the refused message. The 512-octet limit applies to the line as sent: without the enhanced code for the greeting, a hello reply and a session without EHLO or LHLO. The same limit governs the address in `address` disclosure. A footer is omitted for an empty value, a result that is not printable ASCII, or a line over 512 octets including CRLF. The base reply is then sent unchanged, with a `reject footer omitted` warning that names the key and the cause, never the text.

Deferred: other character sets after an SMTP extension check, and the history record of the wording sent.

**Acceptance tests.** Reverse the list and verify the same exact match. Test fallback, no configuration, ineligible replies and duplicate entries. With soft bounce on and off, compare the stable key, original diagnosis and effective reply class. Exercise missing queue IDs, injected line breaks, unknown macros, and complete lines of 512 and 513 octets. Verify that only the oversized footer is dropped at the boundary, that invalid reloads preserve the active configuration and that DSN templates remain unchanged.

**Implementation status (M3.5 WP-6b, December 20, 2026).** `core.soft_bounce` (default `false`) reaches receive and the queue manager. Receive applies a reload from the next transaction. The queue manager applies a reload of soft bounce at the next delivery report (since M4.5 WP-1, [configuration](docs/configuration.md)). In receive, a local permanent policy refusal keeps its decision, rule log and text, and only its code changes by phase. A connect or hello refusal becomes 421 and closes the session; a greeting or hello reply carries no enhanced code. A MAIL refusal, a refused DATA command and a refusal after the content become 451 4.7.0. An RCPT refusal becomes 450 and keeps the enhanced subject and detail, such as 450 4.1.1 for an unknown mailbox or 450 4.7.1 for denied relaying. LMTP answers each recipient the same way. A `soft bounce` log line records the session, phase and original and effective codes, without addresses or text. A refused login is answered 454 4.7.0, after the OAuth error exchange for XOAUTH2 and OAUTHBEARER ([RFC 7628 §3.2.2](https://www.rfc-editor.org/rfc/rfc7628.html#section-3.2.2)), and its log line keeps the refusal with `soft_bounce=true`. Replies the SMTP layer writes for syntax, sequence, framing and negotiated limits stay as they are. The 530 replies for a required AUTH or STARTTLS also stay, since [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954.html) and [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207.html) define no temporary reply for them. Receive also keeps two of its own replies: a header section that is too large (552 5.3.4) and malformed content (554 5.6.0). A test classifies every package-level 5xx reply of receive as either a policy refusal or a fixed one. In the queue manager, a permanent failure that a delivery worker reports is stored as a deferral. It keeps the peer's code, enhanced code and reason as its last reply, counts the attempt and follows the normal retry schedule. The lifetime and the attempt cap still end the recipient. That end is the local 5.4.7 failure of WP-6a, with the peer's reply as its diagnostic and at most one failure report. This covers every permanent failure a worker reports: a peer's refusal and a local one such as a null MX, a missing domain or a next hop without REQUIRETLS, so the sender then gets the 5.4.7 report only at the end of the lifetime. Like a deferral, a softened result binds the route it used. A success, a discard and a possible handoff stay as they are. Target outage control and the `recipient outcome` log line see the observed outcome, and that line adds `soft_bounce=true`. Generated reports are treated the same way, and their expiry takes the administrative double-bounce path. A deferral is not reclassified when the setting changes: the next result is decided under the new setting. Each attempt keeps the revision of its configuration (M16.1).

### SMTP framing and admission safeguards

**Required before production.** Apply these rules in the protocol core and admission layer before optional policies can act. See [RFC 5321 §§4.1.1.4 and 4.5.2](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.4), [RFC 2920 §3](https://www.rfc-editor.org/rfc/rfc2920.html#section-3) and [Postfix on SMTP smuggling](https://www.postfix.org/smtp-smuggling.html). The numeric settings in the [master example](docs/switchpost.full.yaml) are proposed starting values. The boundaries below are mandatory.

- **One framing decision.** Require CRLF in commands and line-oriented DATA. Only a line containing a single dot terminated by CRLF at a valid line boundary ends DATA. Remove transparency once and apply it once on SMTP output. Reject bare LF or isolated CR without normalizing it into a delimiter. If synchronization is lost, close without treating trailing bytes as commands. For recoverable content errors consume to the genuine boundary within budget before replying. BDAT uses the declared octet count, including across reads, and LAST. Never search chunks for a dot terminator. Check any conversion to DATA before sending. A filter or JMAP source cannot introduce a second transaction.
- **State transitions.** Enforce greeting order, negotiated PIPELINING, group boundaries, bounded read-ahead and ordered replies. Do not execute premature commands, accept DATA bytes before 354 or carry queued plaintext commands across STARTTLS. Require a fresh EHLO before using extensions after TLS. Separate the AUTH exchange from command parsing. A framing violation cannot undo a prior commit. Never report non-acceptance for an uncertain commit.
- **Work before acceptance.** Apply process and listener ceilings to the physical peer first. After validating any PROXY header, account for the original connection once against the verified client IP. Retain the peer ceiling. Never let a claimed identity reset transport counters. Bound simultaneous sessions and sliding-window counts of connection starts, TLS handshake starts, AUTH attempts and RCPT commands including failures. Count an AUTH exchange once. Enforce before expensive work, even across reconnects. Bound repeated errors and consecutive non-progress commands such as NOOP per session. RSET does not reset abuse history. Throttle temporarily at a legal reply boundary or close if unsafe. A caller denied before acceptance consumes no accepted-mail quota.
- **Scope and progress.** The proposed `smtpd.admission` counters are process-local per instance and client across its listeners. Use bounded state with expiry, refuse excess new work on saturation and preserve active windows over reload. Size any additional edge protection for multiple replicas separately. Command deadlines span the complete request. After a short grace period enforce minimum sustained DATA/BDAT progress over active read time, excluding server-side pauses. A single byte or a new chunk cannot restart the allowance. Keep absolute stage and session deadlines.
- **Bounded parsing.** In addition to byte and field limits, cap address tokens per header, MIME nesting depth, total parts and boundary length wherever parsing occurs. Count nested messages against one shared budget. Apply equivalent bounds to generated and changed variants. On exhaustion reject deterministically before acceptance, never truncate a recipient list or claim an incomplete inspection succeeded. After acceptance preserve the job and report the failure through normal queue handling. See [MIME limits](https://www.postfix.org/postconf.5.html#mime_nesting_limit) and [request deadlines](https://www.postfix.org/postconf.5.html#smtpd_per_request_deadline).

**Implementation status (M10.3, December 22, 2026).** Receive sends the limits of the header section and the MIME structure with each message, and cleanup enforces them in one pass over the content, streamed or staged. Encapsulated messages and multiparts share one depth and one part budget. Reports about accepted messages are exempt from the MIME limits, so wrapping a message at the limit cannot lose its report. Address tokens are bounded where the visible senders are read, recipients per domain at RCPT, and concurrent TLS handshakes per process. `smtpd.stage`, `smtpd.end_of_message` and `smtpd.before_queue` set the budgets of the rule lists, and `smtpd.extensions` is a ceiling over what a listener can offer ([configuration](docs/configuration.md)). Tests: `TestStructureLimits`, `TestTransactionLimits`, `TestHandshakeLimit`, `TestExtensionCeiling`, `TestServerExtensionCeiling`.

**Independent wire tests.** Split CRLF, stuffed dots and chunk boundaries across reads. Inject ambiguous line endings and commands before greeting, before 354 and across STARTTLS. Verify zero extra deliveries through an independent receiving peer. Include legal pipelined RCPTs with mixed results. Run slow single-byte and tiny-chunk sessions, reconnect after failed AUTH, flood rejected recipients, vary trusted and forged proxy inputs and run parser limits at and one past each boundary. Independent clients must still make progress. Check bounded memory, slot release and no partial commit.

### Receiving mail for Postmaster

The administrative notification setting `core.postmaster` does not itself implement [RFC 5321 §4.5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.1). On a receiving service, support the ASCII case-insensitive reserved local part at every domain served for mail, including relay domains. Also accept the exact special form `RCPT TO:<Postmaster>` without requiring a domain. Preserve its original spelling. Do not generalize this exception to other local parts or foreign domains.

**Resolution.** Use the authoritative domain-specific Postmaster destination first. On a genuine miss, or for the unqualified form, use the instance's `smtpd.postmaster_target`, falling back to the effective `core.postmaster` if omitted. Require a concrete authorized delivery path with no recursive fallback. Validate static paths at load time and defer on directory failure or unresolved dynamic routing. An explicit mailbox at the same address terminates resolution. Treat the unqualified address as a served role before the ordinary domain requirement. Keep relay checks and targeted abuse protection. Do not create a general authentication bypass, rewrite the sender or change VRFY disclosure.

**Tests.** Exercise mixed case, a bare role address, hosted and relay domains with distinct owners, a foreign domain, another bare address, an unavailable directory and a fallback loop. Verify actual delivery to the intended operator and no additional relay rights.

### External domain authentication on a public MX

**Confirmed.** At the public MX, SwitchPost has SPF, classic DKIM, and DMARC checked externally, for example via [Rspamd via Milter](https://docs.rspamd.com/workers/rspamd_proxy/). A second built-in check of these procedures is not required. SwitchPost provides the reliably determined client IP, HELO, or EHLO, the original reverse-path including an empty MAIL FROM, the required recipient context, as well as the unaltered headers and message data prior to local changes to the checking service. SwitchPost only implements locally authorized responses within the negotiated rights. The error handling configured per Milter applies for technical failures. The existing rules for quarantine and hold continue to apply.

**Trust in individual findings.** A local rule may only use an SPF, DKIM, or DMARC finding from a source explicitly trusted for this purpose. The result must be assigned to the specific transaction and the checked version of the message. Foreign `Authentication-Results` and general filter responses do not constitute a DMARC individual finding. If the documented individual finding is missing, it remains unknown. This also applies to a positive filter response. See [RFC 8601 on trust boundaries](https://www.rfc-editor.org/rfc/rfc8601.html).

**Contract for findings, signing and sealing (settled and implemented in M17.4).** The [configuration](docs/configuration.md) names each key.

- **Finding.** A filter listed in `smtpd.finding_sources` reports its results in an Authentication-Results field that it adds to this message under the instance's own authserv-id. Nothing else is a finding, and received fields under that name are removed before the filter runs. Rules at the end of the message decide on them; no result acts by itself, and a missing one is unknown.
- **Signing.** Cleanup signs with classic DKIM, over the stored form, what the instance's own accounts, listed hosts and report generator send. The key belongs to the exact author domain. A forwarded message never gets an author signature.
- **Sealing.** Mail from outside that is passed on gets one ARC set with the filter's results. SwitchPost vouches for an existing chain only with the filter's `arc=pass`. ARC results of others are findings like any other: they grant nothing by themselves.
- **One path.** For each input one component signs: this one, or a filter. DKIM2 stays with its daemon and signs above these fields at delivery.
- **Keys.** The keys are files only the cleanup role reads. Rotation adds a selector and reloads.

### HELO and EHLO on a public MX

The SMTP core checks command sequence and syntax before the local stage `helo`. According to [RFC 5321 §4.1.1.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.1), HELO expects a domain name. EHLO additionally allows a valid address literal. Such literals undergo neither the name rules nor the DNS existence check. A syntactically readable name with only one label is evaluated as `single_label`. After STARTTLS, SwitchPost discards the previous greeting and checks the new greeting completely in the new TLS state.

**Confirmed example.** Both rules observe exclusively the listener `public-mx`. Upon a hit, SwitchPost logs the rule ID and the intended rejection. `smtpd.mode: observe` leaves the actual SMTP response unchanged and continues the rule evaluation. The listener standard applies only upon regular end of the stage.

```yaml
core.instances:
  ingress:
    core.condition_sets:
      core.strings:
        own_mx_names: [mx1.example.org, mx2.example.org]
    smtpd.helo_default: permit
    smtpd.helo_rules:
      - smtpd.id: eigener-mx-name
        smtpd.mode: observe
        smtpd.when:
          smtpd.listener_in_ref: [public-mx]
          smtpd.helo_name_in_ref: "@string.own_mx_names"
        smtpd.action: reject
      - smtpd.id: kurzer-clientname
        smtpd.mode: observe
        smtpd.when:
          smtpd.listener_in_ref: [public-mx]
          smtpd.helo_name_kind: single_label
        smtpd.action: reject
```

**Optional DNS existence check.** A robust NXDOMAIN means that the queried name does not exist. A response without a record of the requested type is to be distinguished from this. Timeout, SERVFAIL, or failed DNSSEC validation provide no proof of non-existence. If a check is required, such disruptions lead to `defer`, in observation mode only to a diagnostic entry. The separate comparison of the specified name with the client IP serves for diagnosis. A missing match alone must not trigger a rejection according to [RFC 5321 §4.1.4](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.4).

**Acceptance tests.** Send both own MX names and a short name with HELO and EHLO. On the public MX, prove the corresponding observation hit without rejection for each, and no hit of these rules on another listener. Check valid EHLO literals for IPv4 and IPv6 without name query. An erroneous literal must already fail in the core. Test NXDOMAIN, empty DNS response, SERVFAIL, timeout, and differing client IP separately. After STARTTLS, check again with a changed EHLO and discard the old decision.

### SMTP AUTH for submission

Submission on port 465 uses implicit TLS. On port 587, AUTH and submission are only permitted after successful STARTTLS. After STARTTLS, SMTP details learned before the handshake are discarded. The strict submission rule applies separately from the public MX. See [RFC 8314 §3.3](https://www.rfc-editor.org/rfc/rfc8314.html#section-3.3) and [RFC 3207 §4](https://www.rfc-editor.org/rfc/rfc3207.html#section-4).

SwitchPost handles the [SMTP AUTH exchange under RFC 4954](https://www.rfc-editor.org/rfc/rfc4954.html), limits input lengths and maps results to SMTP replies. Only Nauthilus verifies credentials over a secure channel. The intended replies are 235 for success, 535 for invalid credentials and 454 when the service is unreachable. There is no local fallback login. A separate authorization rule determines which sender addresses and relay destinations the authenticated identity may use. Keep passwords, tokens and AUTH exchanges out of the queue, logs and filter calls.

**Confirmed for the first release.** SwitchPost supports OAUTHBEARER, XOAUTH2, PLAIN and LOGIN from the outset. Each submission listener selects its mechanisms through `smtpd.auth_mechanisms`. Only after a successful TLS handshake does EHLO advertise mechanisms that are both enabled and available. Clients cannot bypass this restriction by requesting another mechanism directly. AUTH remains disabled on the public MX even after STARTTLS.

**Deferred option for SASL EXTERNAL.** Until support by Nauthilus is proven, SwitchPost neither announces EXTERNAL in the EHLO nor accepts `AUTH EXTERNAL`. The Nauthilus `AuthRequest` contains certificate metadata such as `ssl_client_verify` and `ssl_fingerprint`. Whether Nauthilus fully supports passwordless login including account resolution and authorization of an optionally requested identity with this is unconfirmed.

*Checked (M10.4, December 22, 2026):* Nauthilus does not support it, in the pinned revision and in release 4.3.2. `Authenticate` refuses an empty password whatever the certificate, and `LookupIdentity`, which needs none, gives the same answer for any known name with and without a verified certificate, so nothing binds the certificate to the account. `TestRealNauthilusNoCertificateLogin` (`make nauthilus-qual`) records both and fails when Nauthilus gains such a rule. EXTERNAL stays off until then.

The option will only be pursued with this proof. SwitchPost would check the TLS client certificate, Nauthilus would decide on account and permission. An expansion of Nauthilus or a local alternative login is not planned for this. The development of the four confirmed mechanisms continues independently of this. A verified client certificate can still restrict their selection via `smtpd.tls_client_cert_verified`.

**Confirmed profile binding.** Like TLS profiles, Nauthilus connections are named globally. Each instance with SMTP AUTH explicitly references its profile. Timeout and attempt limit apply per instance, the mechanisms per listener. At start and reload, all profile references and the verification paths required for the totality of the listeners must be valid. If a required path is missing, activation fails. A pure OAuth instance does not require a password path.

- **PLAIN and LOGIN.** SwitchPost transmits the user credentials via TLS to `AuthService.Authenticate` via gRPC. Nauthilus verifies the calling service in `server/handler/grpcauthority/server.go` via `authenticateCaller`. For this, SwitchPost needs Basic or Bearer credentials with the required permission depending on the server configuration. A client certificate for mTLS may be additionally required. It does not replace the service login.
- **OAUTHBEARER and XOAUTH2.** SwitchPost verifies the user token submitted by Nauthilus via [HTTPS introspection according to RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html#section-2.1). For this, the service logs in with its own client credentials. The draft assumes a correspondingly configured introspection endpoint.

The two sets of service credentials remain separate from the user credentials and the Generic Policy API. Service registration errors are backend errors and do not prove an incorrect user password. File references are provided as complete values in the fields approved for this purpose. Service secrets must not appear in any output.

**Example.** The listeners use `public-mail`. The separately configured TLS client profile `nauthilus-client` secures the gRPC call. The five seconds for the backend check and three login attempts per session are proposed values.

```yaml
nauthilus.profiles:
  mail-auth:
    nauthilus.password:
      nauthilus.protocol: grpc
      nauthilus.endpoint: "auth.internal.example.org:9443"
      nauthilus.tls_profile_ref: nauthilus-client
      nauthilus.service_auth:
        nauthilus.method: basic
        nauthilus.username: "${file:/run/secrets/nauthilus-username}"
        nauthilus.password: "${file:/run/secrets/nauthilus-password}"
    nauthilus.oauth:
      nauthilus.introspection_url: "https://id.example.org/oidc/introspect"
      nauthilus.service_auth:
        nauthilus.method: client_secret_basic
        nauthilus.client_id: "${file:/run/secrets/introspection-client-id}"
        nauthilus.client_secret: "${file:/run/secrets/introspection-client-secret}"
core.instances:
  submission:
    smtpd.authentication:
      smtpd.provider: nauthilus
      smtpd.auth_profile_ref: mail-auth
      smtpd.timeout: 5s
      smtpd.max_attempts_per_session: 3
    lookup.connections:
      directory:
        lookup.type: grpc
        lookup.endpoint: "directory.example.org:8443"
        lookup.mtls:
          lookup.server_name: directory.example.org
          lookup.ca_file: "/etc/switchpost/lookup/ca.pem"
          lookup.chain: "${file:/etc/switchpost/lookup/client.pem}"
          lookup.private_key: "${file:/etc/switchpost/lookup/key.pem}"
        lookup.max_query_bytes: 10000
        lookup.max_reply_bytes: 100000
        lookup.connect_timeout: 1s
        lookup.lookup_timeout: 6s
    lookup.maps:
      sender_logins:
        lookup.connection_ref: directory
        lookup.name: sender_logins
    smtpd.mail_from_default: permit
    smtpd.mail_from_rules:
      - smtpd.when:
          smtpd.ingress_in: [submission]
          smtpd.sender_is_null: true
        smtpd.action: reject
      - smtpd.use: sender_login
        smtpd.map_ref: sender_logins
    smtpd.listeners:
      submission-465:
        smtpd.protocol: submission
        smtpd.port: 465
        smtpd.tls_profile_ref: public-mail
        smtpd.tls_mode: implicit
        smtpd.auth_mechanisms: [OAUTHBEARER, XOAUTH2, PLAIN, LOGIN]
      submission-587:
        smtpd.protocol: submission
        smtpd.port: 587
        smtpd.tls_profile_ref: public-mail
        smtpd.tls_mode: starttls_required
        smtpd.auth_mechanisms: [OAUTHBEARER, XOAUTH2, PLAIN, LOGIN]
```

**Acceptance tests.** Reject unknown profile names and missing required check paths during start and reload. Allow a pure OAuth profile without a password path. Check the correct check path and the separation of service and user access for each mechanism. Check each mechanism with valid and invalid credentials for both listeners. Deactivate one mechanism on only one listener and check both EHLO and the direct AUTH attempt there. No AUTH attempt may reach Nauthilus on port 587 before STARTTLS and at the public MX. Expect 454 on backend timeout. Do not allow any further check in the same session after the attempt limit is exhausted. Reject an unauthorized envelope sender despite successful login during active sender verification. Check all log levels for unintended output in error cases as well with marked test tokens.

#### Selecting AUTH mechanisms by client

**Confirmed.** The mechanisms of the listener form the upper limit. The optional stage with `smtpd.auth_capabilities_rules` restricts this selection for the current connection. Before TLS and at the public MX, the set always remains empty. After STARTTLS, SwitchPost discards the previous offer and determines the selection for the new EHLO again based on the local TLS state and the verified client data.

**Example for port 587.** The excerpt uses the Nauthilus connection described previously. The operator allows PLAIN and LOGIN here only within the corporate network. The restriction to OAuth outside of this network is an example rule. Without this stage, the selection of the respective listener applies under the existing TLS and availability conditions.

```yaml
core.instances:
  submission:
    core.condition_sets:
      core.networks:
        corporate: ["10.42.0.0/16", "2001:db8:42::/48"]
    smtpd.listeners:
      submission-587:
        smtpd.protocol: submission
        smtpd.port: 587
        smtpd.tls_profile_ref: public-mail
        smtpd.tls_mode: starttls_required
        smtpd.auth_mechanisms: [OAUTHBEARER, XOAUTH2, PLAIN, LOGIN]
    smtpd.auth_capabilities_default_mechanisms: [OAUTHBEARER, XOAUTH2]
    smtpd.auth_capabilities_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [submission-587]
          smtpd.client_ip_in_ref: "@network.corporate"
        smtpd.allow_mechanisms: [OAUTHBEARER, XOAUTH2, PLAIN, LOGIN]
```

The first matching rule selects a list of mechanisms. Without a match, use `smtpd.auth_capabilities_default_mechanisms`. Intersect the list with the mechanisms enabled and available on the listener. If the intersection is empty, omit AUTH from EHLO. The AUTH command enforces the same effective set. Reject direct requests for hidden mechanisms before contacting Nauthilus.

`smtpd.client_ip_in_ref` uses the verified client IP under the PROXY rules. Without it, the network rule cannot enable additional mechanisms. The upstream proxy address alone is insufficient. Optionally, `smtpd.when` can use `smtpd.tls_client_cert_verified: true` to require successful verification of a client certificate during the local TLS handshake. Merely presenting a certificate or sending a PROXY TLV is insufficient. Certificate verification replaces neither Nauthilus authentication nor the relay check.

**Acceptance tests.** Check both EHLO and direct AUTH attempts before STARTTLS and at the public MX. After STARTTLS for `10.42.1.7` and `2001:db8:42::7` expect all four procedures, for an external or unknown client IP only the two OAuth procedures. Outside the network attempt PLAIN and LOGIN directly and prove the missing backend calls. Remove LOGIN at the listener and also exclude it in the corporate network. With an additional certificate condition, distinguish between locally validated, missing, and certificates merely reported by the proxy.

#### Static conditions for MAIL FROM

The first rule in the example rejects the null reverse-path `MAIL FROM:<>` only for the `submission` submission path. Both conditions must apply. This rule is optional. On the public MX, the null reverse-path remains permissible especially for delivery reports. The separate rule `sender_login` checks the account authorization.

For non-null reverse-paths, the full envelope address and its domain can be checked. Example syntax for direct lists is `smtpd.sender_address_in: [vertrieb@example.org]` or `smtpd.sender_domain_in: [example.org]`. Alternatively `smtpd.sender_address_in_ref: "@string.sales_senders"` and `smtpd.sender_domain_in_ref: "@string.sales_domains"` refer to correspondingly defined string sets. For the null reverse-path, neither of these two conditions has a match. `smtpd.sender_is_null` serves this purpose. The visible From address in the header remains independent.

**Only readable features.** The core sets the following values and stores them with the queue job. Rules, scripts, and filters may evaluate them but may not set or overwrite them. Retry and Hold do not change the values.

| Condition | Meaning |
|---|---|
| `smtpd.ingress_in` | Current submission path of the receiving instance, such as submission or an internal handoff. The destination determines it itself for every new acceptance. |
| `smtpd.origin_in` | Recorded original origin of this message. A message received externally remains external even via an internal hub. |
| `smtpd.message_kind_in` | Message type, for example `dsn` for a delivery report. The classification alone does not establish trust. |

For MAIL FROM, the type of an external message is not yet recognizable from its content. A null reverse-path is not sufficient for this. The distinction between own and foreign reports is described in the section [Bounces and requested reports](#bounces-and-requested-reports). *Implemented (M10.2):* `smtpd.origin_in` and `smtpd.message_kind_in` are conditions of `smtpd.end_of_message_rules`; what a listener receives is always external, and the kind comes from the first Content-Type field.

#### Optional sender authorization at submission

**Confirmed.** SwitchPost only queries the configured map if the ordered list in `MAIL FROM` reaches the `sender_login` rule. Without this rule, the lookup is omitted. The key is the envelope address from `MAIL FROM`. The list of allowed accounts delivered via gRPC or Socketmap is compared with the session account ID authenticated by Nauthilus. The `From` message field plays no role in this.

**Positive authorization required.** When this check is enabled, only an explicitly verified mapping allows processing to continue. Suppose the entry for `vertrieb@example.org` lists `anna` and `ben`. Both yield `continue`. An unlisted account or unknown address must result in `reject`. No additional lookup key, alternative source or override can replace missing authorization. Operators place the enabled check before any possible permit. The list default `permit` applies only at the normal end of the list. Other maps retain their own miss semantics. Recipient policies and relay checks at RCPT remain independent.

**Optional gRPC service.** As an alternative to the account list, `switchpost.lookup.v1.SenderService.CheckSender` checks the pair of account ID and envelope address directly within the instance. Only `ALLOWED` leads to `continue`. Both `DENIED` and `UNLISTED` lead to `reject`. In both verification paths, failure, timeout, or contract errors without a fallback query lead to `defer`. These include a missing account ID, an unreadable account list, an unknown map, and in the SenderService, a missing, unknown, or result set to `UNSPECIFIED`.

**Acceptance tests.** Verify that no lookup occurs without the rule. For both authorized accounts, verify that processing reaches a subsequent rule. An unauthorized account, a genuine miss, `DENIED` and `UNLISTED` must result in rejection even when the list default is `permit`. Defer on service failure or an invalid response. In all negative cases, rule out additional lookup keys, fallback queries and authorization. Reject an unauthorized recipient at RCPT even after accepting the sender.

**Implementation status (M3.1).** Receive serves SMTP AUTH on submission listeners with PLAIN, LOGIN, XOAUTH2 and OAUTHBEARER. Passwords go to Nauthilus `AuthService/Authenticate` over gRPC with TLS and a service credential (Basic or Bearer); tokens go to RFC 7662 introspection with `client_secret_basic`. The account ID comes only from the configured field or claim, is at most 256 octets of UTF-8 without control characters, and travels on the cleanup and queue wire into the job (file store record, PostgreSQL schema version 4 column `env_account`, NULL without a login); cleanup derives ESMTPA or ESMTPSA ([RFC 3848](https://www.rfc-editor.org/rfc/rfc3848.html)) and never writes the account into `Received`. The relay check, `smtpd.mail_from_rules` with static rules, observation and `use: sender_login`, and static `lookup.maps` run in receive. Without `smtpd.relay_rules` an instance keeps the M1 behavior: its served domains on every listener, everything else refused with 550 5.7.1. A permit that external recipients can reach needs `routing.defaults.routing.relayhost_ref` (globally or per instance); MX routing follows with M3.4. The bare `<Postmaster>` bypasses the relay rules ([RFC 5321 §4.5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.1)). Relay rules always enforce. Roles of one host must be upgraded together: an older cleanup or queue refuses a Begin or Publish that carries an account. The password path is qualified against Nauthilus `9a100b26` built from source on an isolated network (`make nauthilus-qual`): PLAIN on implicit TLS, LOGIN after STARTTLS, a refusal, an unknown user, a backend failure (454), a wrong service credential (454) and the account in the job. The token path is qualified against the same Nauthilus as identity provider: a scripted login at its login page (authorization code with PKCE) yields real user access tokens, and introspection accepts the account with audience and scope, while a token of a client the resource server may not inspect, a service token, an expired or altered token, a foreign authorization identity, a missing scope or audience and a wrong introspection secret are refused; XOAUTH2 and OAUTHBEARER submission puts the account into the job. Nauthilus opaque access tokens carry no `iss`, so `nauthilus.issuer` applies to JWT access tokens only, and XOAUTH2 `user=` and OAUTHBEARER `a=` match only when the identity provider maps the login name into the `username` member. **Implementation status (M3.2).** Lookups run in receive only, through the result kinds and per-consumer table of [Lookup results per consumer](docs/lookup.md). `lookup.connections` of type `socketmap` (a Unix socket, or TCP on a loopback address only, because the protocol does not authenticate the peer) and maps with `lookup.connection_ref` serve `sender_login`; an error defers and is never a miss, and the instance limiter bounds concurrent lookups. The client is qualified against pfxhttp `356cebb5` (`make pfxhttp-qual`). `lookup.connections` of type `grpc` speak `switchpost.lookup.v1` with mutual TLS. A served domain with `smtpd.recipients_map_ref` checks every recipient after the relay check (miss: 550 5.1.1, error: 451 4.3.0); `smtpd.rcpt_rules` with static rules, observation and `use: access_map`, and `use: access_map` in MAIL FROM rules, follow. Neither the relay check nor the directory is a list entry, so no permit skips them; `postmaster` at a served domain is looked up like any recipient and on a genuine miss goes to `core.postmaster`; a directory failure defers and explicit RCPT rules apply, only `smtpd.rcpt_default: reject` spares it ([RFC 5321 §4.5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.1)). Recipient directory keys lower-case the local part. Every accepted RCPT is an origin: each recipient carries its paths (`via`: origin number, the address and ORCPT and NOTIFY as received, alias path, generating rule, visibility) on the cleanup and queue wire into the job (file store record, PostgreSQL schema version 5 column `via`, NULL for a job published before, which reads as one direct origin per recipient). Two RCPTs to one mailbox with the same route and DSN parameters share one recipient and one handoff; LMTP still answers once per RCPT. Recipient batches are bounded by count and encoded size; a recipient whose paths do not fit one control frame fails the transaction rather than being cut. As with the account, roles of one host must be upgraded together. `lookup.alias_map_ref` expands addresses at served domains at RCPT as described in [Lookup results per consumer](docs/lookup.md); forwards to external domains need `lookup.alias_forward_domains` (a proposal) and go through the relay host. Until route revalidation before each attempt (M3.4), removing a domain from that list does not stop jobs already accepted. `canonical.classes` with `envelope_sender` and `envelope_recipient` rewrites envelope addresses in receive; a canonical sender travels as the envelope's `sender` (PostgreSQL schema version 6 column `env_sender`, NULL when unchanged) and becomes outbound MAIL FROM, while `from` stays the report target. `bcc.rules` add hidden automatic copies in receive (via rule `bcc` with its rule ID; copies from `always` and `sender` rules carry origin −1). Copies never merge with visible recipients, leases keep them apart and a failed copy carries no report obligation (PostgreSQL schema version 7 column `sp_recipient.hidden`), and they stay out of the Received `for` clause. `smtpd.end_of_headers_rules` with `use: header_sender_login` check From and Sender of authenticated sessions at the end of DATA, before publication. **Implementation status (M3.3).** Receive reloads on SIGHUP: the same compiler checks the configuration, receive builds every client and rule of the candidate, and only then activates it as a new generation. A candidate that fails to compile or build, or that changes a `reload=restart` value (listeners, TLS profiles, the runtime directory, the cleanup identity, connection limits), is refused with an error log and the active generation stays. A session keeps its listener, TLS and AUTH settings; each transaction takes the active generation at MAIL for its rules, maps and lookup clients, so a replaced generation closes its clients once its last transaction ended. Lookup connections and the lookup limiter are now `next_transaction`. Static `smtpd.connect_rules`, `smtpd.helo_rules`, `smtpd.before_data_rules` and `smtpd.end_of_message_rules` with their defaults run in receive: a connect reject answers 554 and serves only QUIT until the client quits ([RFC 5321 §3.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-3.1)), waiting at most 30 s per command and closing with 421 after three other commands, a temporary result at connect and EHLO answers 421 and closes, a before-DATA refusal answers DATA, and an end-of-message refusal answers the end of DATA before cleanup publishes. The adapter interface for external entries is in place without a production adapter: one 30 s budget per stage that never outlives the session, `on_error` defer (default) or continue, result overrides, `defer_if_permit` and `defer_if_reject` that turn a later permit or reject, explicit or by default, into defer, replies always from SwitchPost (an adapter decides only the action), observed calls on a bounded queue (256 calls, 4 workers) that drops and counts when full, never sees content, never changes the path and is cancelled before the generation's clients close, and a private spool below the runtime directory: with a content-stage entry receive spools the message and sends Begin and the content to cleanup only after the decision. `policy.services` and `smtpd.policy_service_ref` with `smtpd.overrides` bind [Postfix policy delegation](https://www.postfix.org/SMTPD_POLICY_README.html) servers into `smtpd.rcpt_rules` and the four stage lists, on a Unix socket or loopback TCP only. The request carries the stage as `protocol_state`, the hello name, sender, recipient, client address, a message `instance`, the account ID, the TLS version and cipher and `policy_context`, never a password, a token or content; client names are `unknown` because receive does no DNS lookups. `size` is the MAIL `SIZE` declaration until the end of message, then the received length; `protocol_state` at the hello stage is the verb used. Client names are sent as `unknown` and `sasl_username` is the account ID from Nauthilus, not the login name typed, so a service rule that refuses unknown client names refuses all mail. The default mapping is OK permit, DUNNO, INFO and WARN continue, REJECT and 5NN reject, DEFER and 4NN defer, DEFER_IF_PERMIT and DEFER_IF_REJECT conditional (also before the postmaster default); PREPEND defers unless `smtpd.prepend` maps it, and the header is dropped because no stage edits headers yet; every other action is a contract error and defers. The client is qualified against pfxhttp `356cebb5` (`make pfxhttp-qual`). `nauthilus.policies` and `smtpd.nauthilus_ref` bind [Nauthilus Generic Policy API](#nauthilus-generic-policy-api) targets the same way, over gRPC or HTTPS with TLS and SwitchPost's own Policy credential: the subject is the confirmed account, the resource the recipient at RCPT, the environment service `switchpost`, the instance and `smtp` or `lmtp`; these IDs always go out, and of the input attributes only those the target lists (`account` carries the account ID as a fact for rules, only after a login). PERMIT and NOT_APPLICABLE continue and DENY rejects by default (`smtpd.permit`, `smtpd.deny`, `smtpd.not_applicable`); INDETERMINATE, an obligation with any effect but DENY (SwitchPost has no obligation handler), a request ID that does not match, an error or a timeout defer; advice is ignored. Both transports are qualified against Nauthilus `9a100b26` built from source (`make nauthilus-qual`). `milter.filters` and `smtpd.milter_ref` bind Milter protocol 6 filters (Unix socket or loopback TCP) into `smtpd.rcpt_rules` and the four stage lists; `smtpd.on_error` (`defer` by default, or `continue`) applies to every external entry. A filter's dialogue belongs to the session and opens when a list first reaches its entry; every event is sent at most once and in protocol order, and the events it missed before (connect, hello, MAIL, the accepted RCPTs and DATA) are sent as context then, except an RCPT whose list did not reach the entry. A context answer decides the entry. RSET and every other end of a transaction send ABORT to a filter that saw MAIL and no end of message. CONTINUE continues, REJECT and a 5xx reply code reject, TEMPFAIL and a 4xx code defer (the text is only logged), ACCEPT ends the filter's part in the session (at connect or hello) or in the message without granting anything, DISCARD rejects because no local discard rule exists, and REJECT or TEMPFAIL at MAIL, DATA or the content repeat for the rest of the message. The filter sees `j`, `{daemon_name}` (`smtpd.milter_service`, else the host name), `{client_addr}`, `{client_name}` and `{client_ptr}` as `unknown`, `_`, `{tls_version}`, `{cipher}`, `{mail_addr}` and `{rcpt_addr}`, plus additions from `session.id`, `listener.name`, `instance.name`, `client.address`, `helo.name`, `auth.account`, `auth.mechanism`, `message.id` or a fixed value; an addition cannot overwrite a standard macro in either notation, and `{auth_authen}`, `{auth_type}` and `i` are sent only as additions from `auth.account` (the account ID), `auth.mechanism` and `message.id` (the session ID and the transaction number, because receive reserves no queue ID before publication). HELO is sent again after STARTTLS. The client port is sent as 0. With the grants `add_headers`, `change_headers` (which also offers adding, as libmilter requires) and `change_body`, the changes of enforced end-of-message entries are applied to the spooled message after the stage permitted, in list order, so every filter sees the message as received and a signer signs content that a later filter's body replacement may change; an insertion at position 0 or 1 goes to the top of the header, below the `Received` field cleanup adds, because the spool has none yet; at most 1000 header changes of 1 MiB together per filter; a change outside the grants is a contract error that defers, a field that would break the message defers, and changed header fields go through `smtpd.end_of_headers_rules` again before publication. `change_sender` and `change_recipients` and quarantine are refused at load. A header section over 1 MiB is refused before any filter sees it, so `on_error: continue` never lets a client skip a filter. Every deadline is at most 30 seconds, the stage budget. A filter in `smtpd.rcpt_rules` sees an RCPT that a later rule may still reject, so it belongs at the end of the list. Header fields are sent as received, without the `Received` field cleanup adds. An observed Milter entry runs in the session (its dialogue is session state) with its own budget outside the stage budget, logs its result or failure and drops its changes; with one at the end of message receive spools the content, and when the spool fails it streams as usual and the observed filter goes without the content. Its latency still delays the reply. The adapter is qualified against OpenDKIM 2.11 with libmilter 1.0.1 (`make milter-qual`). All of what this paragraph once left open is built but SASL EXTERNAL, which stays off by decision.

### Null reverse-path with multiple recipients on a public MX

The `before_data` stage evaluates `smtpd.accepted_rcpt_count_gt` based on the successfully accepted `RCPT TO` commands of the current SMTP transaction. Each accepted command counts once before alias expansion. Rejected or temporarily deferred commands and additionally generated destinations do not count. The counter starts at zero after RSET and for each new transaction.

```yaml
core.instances:
  ingress:
    smtpd.before_data_default: permit
    smtpd.before_data_rules:
      - smtpd.id: multi-recipient-bounce
        smtpd.mode: observe
        smtpd.when:
          smtpd.listener_in_ref: [public-mx]
          smtpd.sender_is_null: true
          smtpd.accepted_rcpt_count_gt: 1
        smtpd.action: reject
```

**Effect.** Only if all three conditions are met, `observe` logs the hit and the intended rejection. The dialog remains unchanged. The pattern documents neither a DSN nor its origin. In the case of an explicit switch to `enforce`, the rejection affects the entire transaction. A negative response instead of 354 follows DATA. For BDAT, SwitchPost reads and discards the first announced block completely and only responds negatively at its boundary. For already transmitted subsequent blocks, the BDAT rules described below apply.

**Acceptance tests.** Send an accepted alias with ten targets and a rejected RCPT to the public MX with a null reverse-path. The counter remains at one and the rule does not match. With two accepted commands, check the hit in observation mode as well as the response limits for DATA and BDAT upon enforcement. After two accepted commands, send RSET and begin a new transaction with only one accepted RCPT in the same session. The previous hit must not repeat.

### Loop detection at the end of the headers on a public MX

```yaml
core.instances:
  ingress:
    smtpd.limits:
      smtpd.max_received_headers: 100
```

**Confirmed limit.** At the end of the outer header, SwitchPost counts the existing `Received` fields before its own entry regardless of capitalization. At the configurable upper limit of 100, the message passes this check with exactly 100 fields. At 101, the entire transaction is rejected. Folded continuation lines belong to the respective field. The headers of an attached original message do not count. The subsequent local entry does not trigger a new check of this input limit.

[RFC 5321 §6.3](https://www.rfc-editor.org/rfc/rfc5321.html#section-6.3) requires protection against simple loops and recommends a high threshold of usually at least 100 entries for this counting method. During outbound delivery, SwitchPost checks regardless of that whether the selected route leads back to its own SMTP destination.

**Acceptance tests.** Test with 99, 100 and 101 outer fields via DATA and BDAT. At 100, additionally test folded fields, an attached original mail with its own `Received` fields and the local entry. At 101, after 354, respond negatively only at the end of DATA. For BDAT, distribute the header end over two blocks and fully read the affected block before the negative response. In both rejection cases, no queue release. Detect reverse routing to its own SMTP destination during outbound delivery even with few fields.

**Implementation status (M5, December 22, 2026).** Built as described for DATA: receive sends `smtpd.max_received_headers` with each message, cleanup counts the outer fields while it streams or stages the content and refuses one more with `554 5.4.6` after a durable abort, which receive answers at the end of DATA; soft bounce keeps it permanent. Tests: 99, 100 and 101 fields, a folded field, any case, an attached message and the body (`TestHeaderScannerHops`), the refusal without publication (`TestReceivedBound`) and over SMTP (`TestLimitsAndPeers`). BDAT came with M11.1 (`TestReceiveBdat`). Reverse routing is checked at load for a served domain's route whose next hop is an IP literal or localhost on one of the instance's listeners, and on mx routes at each attempt, where a mail exchanger or address literal naming this instance fails with `5.4.6` (`dns.self_mx`); a relay host name that resolves back to the instance is refused at the address dialed (`TestDialOwnEndpoint`).

### DATA and BDAT at submission

**Confirmed guideline.** The instance limits message size, header size and field count regardless of the rule list. A general access map for headers is optional. The following example supplements the submission instance with the already defined connection `directory`. The numbers are starting values.

```yaml
core.instances:
  submission:
    smtpd.limits:
      smtpd.max_message_bytes: 52428800
      smtpd.max_header_bytes: 262144
      smtpd.max_header_fields: 500
    lookup.maps:
      header_from:
        lookup.connection_ref: directory
        lookup.name: header_from
    smtpd.before_data_default: permit
    smtpd.before_data_rules:
      - smtpd.policy_service_ref: quota
    smtpd.end_of_headers_default: permit
    smtpd.end_of_headers_rules:
      - smtpd.use: header_sender_login
        smtpd.map_ref: sender_logins
        smtpd.fields: [from, sender]
      - smtpd.use: access_map
        smtpd.map_ref: header_from
        smtpd.key: header.from.address
      - smtpd.lua_ref: check_from
    smtpd.end_of_message_default: permit
    smtpd.end_of_message_rules:
      - smtpd.milter_ref: abuse
      - smtpd.mta_hook_ref: content_policy
```

**Confirmed visible sender check.** During authenticated submission, the optional rule `header_sender_login` checks the account ID confirmed by Nauthilus for each parsed From mailbox and separately for the mailbox of an existing Sender field. The example uses the map `sender_logins` defined in the submission section also for the visible addresses. The operator can choose their own map for this. The addresses in MAIL FROM, From and Sender may differ from each other as long as every required permission is present. An allowed sender does not compensate for a missing permission.

Return `continue` only if all checked addresses are authorized. Missing authorization or a genuine miss results in `reject`. A service failure or an invalid response results in `defer`. When enabled, this check must precede any possible approval. Even an early `permit` must not bypass it. If filters or cleanup subsequently change the message, verify authorization for the final version before sealing it. Anonymous MX reception skips the account comparison. The sender domain may still be evaluated independently.

**Test cases for visible senders.** Allow different, each permitted addresses in the envelope and headers. Reject an unauthorized second author despite a permitted sender as well as an unauthorized sender despite permitted authors. If no sender field is present for an author, check only that address. Distinguish a genuine miss from a timeout. A positive access map and subsequent changes to From or Sender must not enable an unauthorized release. Do not trigger an account query at the anonymous MX.

**Counting method as proposed.** The 50 MiB includes the entire received message including headers, separator line, and body. For DATA, bytes are counted after removing the dot-stuffing without the closing line. For BDAT, the payload of all blocks is counted together. For the 256 KiB header limit, field lines are counted including their line endings until before the empty separator line. A folded continuation counts toward the same field. A block boundary does not reset a counter even in the middle of a field or between two bytes of a line ending. The actual sizes apply even without a SIZE specification.

1. **Before the content.** `before_data` runs once before the 354 response on DATA or at the first BDAT before content processing. In addition to the quota rule, SwitchPost checks the available queue capacity. BDAT has no 354 intermediate response.
2. **After the header.** The proposed value for `header.from.address` is the parsed mailbox from the visible From field without display names or comments. If there are multiple mailboxes, check all individually. For `gesperrt@example.org`, the map can deliver `REJECT` for example. A hit with `PERMIT` for another mailbox must not override this finding. The proposed merging is REJECT before DEFER before PERMIT. A complete miss or DUNNO for all addresses leads to the next rule. Missing or incorrect mandatory fields are subject to the separate structure check. The access map does not grant account permission. The optional `smtpd.lua_ref: check_from` can perform additional checks. The check of `MAIL FROM` remains separate.
3. **After the content.** `end_of_message` executes the reached rules in list order. The Milter closes its existing message dialog. `smtpd.mta_hook_ref: content_policy` designates the incoming `data` hook with full content here. Neither previous events nor these final events in the cleanup are repeated. Each stage decides only on its section. Even with `permit`, hard limits, required checks, and the final capacity check before the queue commit remain effective. Changes to From or Sender require a re-evaluation of the affected permissions before release.

**Confirmed Milter evaluation at `end_of_message`.** `ACCEPT` only ends the participation of this filter in the message. SwitchPost continues the rule list and calls the example `smtpd.mta_hook_ref: content_policy`. `CONTINUE` also leads to the next rule. `REJECT` ends the list with a permanent rejection (5xx) in the ongoing SMTP dialog, `TEMPFAIL` with a temporary rejection (4xx). Both affect the entire transaction. A positive final response presupposes all required checks and the confirmed permanent queue commit.

**Test case.** Rspamd responds as a Milter with `ACCEPT`. The subsequent MTA hook is called exactly once and delivers an effective `REJECT`. SwitchPost responds at the end of DATA or on BDAT LAST with 5xx and does not release a queue job.

**Technical Milter errors.** For enforcement, `smtpd.on_error: defer` applies by default per filter. A timeout, a connection break, or an invalid response thus leads to a temporary rejection at the appropriate SMTP response boundary. Only for a non-essential filter can the operator explicitly choose `smtpd.on_error: continue`. SwitchPost logs the filter, phase, error, and effective action and, in this case, continues the rule list with the last valid message state. Partial changes from a faulty or incomplete filter response are discarded in both cases.

```yaml
core.instances:
  ingress:
    smtpd.end_of_message_default: permit
    smtpd.end_of_message_rules:
      - smtpd.milter_ref: rspamd
        smtpd.on_error: defer
      - smtpd.milter_ref: statistics
        smtpd.on_error: continue
      - smtpd.mta_hook_ref: content_policy
    milter.filters:
      rspamd:
        milter.protocol: 6
        milter.macros:
          milter.connect:
            "{sp_session_id}":
              milter.from: session.id
        milter.permissions:
          milter.add_headers: true
        milter.timeouts:
          milter.connect: 2s
          milter.command: 5s
          milter.end_of_message: 30s
```

**Milter protocol 6 and standard macros.** SwitchPost supports protocol version 6 and provides standard macros per event without manually maintained mandatory lists. In the example, the operator supplements the macro `{sp_session_id}` from the approved context field `session.id` for Rspamd at Connect. Supplements are possible per Milter and phase from explicitly authorized context fields or fixed values. Secrets, passwords, and tokens remain excluded.

| Macro | Origin and availability |
|---|---|
| `{daemon_name}` | The freely selectable service identifier `smtpd.milter_service` of the listener from Connect. If the entry is missing, the hostname of the instance applies |
| `j` or `{j}` | Own hostname of the instance from Connect, independent of the client's HELO name |
| `i` or `{i}` | Stable queue ID of the current message from its assignment. For SMTP, reserve the identifier in a timely manner before the DATA event for DATA, EOH, and EOM. The reservation does not confirm acceptance |
| `{auth_authen}` | Authenticated login name only if an identity is present and explicit release is granted for this filter and this phase |

When [`SMFIF_SETSYMLIST`](https://github.com/freebsd/freebsd-src/blob/main/contrib/sendmail/include/libmilter/mfapi.h) is negotiated, SwitchPost considers the requested symbol selection per phase. For phases without a specific request, the standard selection with local additions applies. In both cases, only existing values authorized for the filter are transmitted. Before selection and conflict checking, both notations of each short name must be treated equally. Additions must not overwrite standard macros even via their alternative notation. A missing queue ID must never be replaced by the session ID. For RSET, abort, or completion, the message-related macros must be discarded before the next transaction.

**Compatibility check.** The [Postfix macro table](https://github.com/vdukhovni/postfix/blob/master/postfix/proto/MILTER_README.html#L720-L730) and the [short name comparison in libmilter](https://github.com/freebsd/freebsd-src/blob/main/contrib/sendmail/libmilter/smfi.c#L799-L830) substantiate the mapping. The originally referenced lines in [Postfix](https://github.com/vdukhovni/postfix/blob/master/postfix/proto/MILTER_README.html#L657-L661) and [libmilter](https://github.com/freebsd/freebsd-src/blob/main/contrib/sendmail/libmilter/smfi.c#L761-L790) may shift relative to the source state.

**Acceptance tests of the macros.** Transmit two emails in one connection. Start another transaction in between and abort with RSET. Check different queue IDs for both emails and the same value for DATA, EOH, and EOM for each email. No old ID may be visible before re-assignment. Both short notations must deliver the same value. Instance hostname and session ID remain stable. Check with and without symbol request that locked values are missing and overwriting reserved names fails.

**Service identifier per listener.** SwitchPost provides `smtpd.milter_service` as a [Postfix-compatible macro `{daemon_name}`](https://github.com/vdukhovni/postfix/blob/master/postfix/proto/MILTER_README.html#L772-L773). The identifier describes the service. It does not authenticate a user and does not grant sender, relay, or other rights. Custom macros may not overwrite it.

**Test case Frankfurt.** When connecting to `public-mx` (25), `{daemon_name}` must deliver the value `MX`, and on `submission-465` and `submission-587` it must deliver `ORIGINATING` respectively. On all three listeners, `j` remains `mail.example.org`. Without `smtpd.milter_service`, `{daemon_name}` must also deliver this hostname. A free macro definition for `{daemon_name}` must fail during the configuration check.

**Change rights per milter.** Under `milter.permissions` are five independent boolean switches. Each is `false` by default. In the example, Rspamd is only allowed to add headers.

| Switch | Allowed change |
|---|---|
| `milter.add_headers` | Add new headers with freely chosen syntactically valid field names |
| `milter.change_headers` | Change or remove existing headers |
| `milter.change_body` | Change message body |
| `milter.change_sender` | Change the outbound envelope sender (`CHGFROM` without ESMTP arguments); the received reverse-path stays the report target |
| `milter.change_recipients` | Add envelope recipients (`ADDRCPT`) and remove accepted ones (`DELRCPT`, with a recorded end); `ADDRCPT_PAR` defers the message |

**Implementation status (M3.4 WP-9c).** Envelope changes by a Milter filter and by an MTA hook scanner at data (grants on `/envelope/from/address` and `/envelope/to/*`) take the same path as Lua `set_sender` and `add_recipient`: a later entry sees them, and after the stage receive resolves the changed envelope again with the static sender, relay and recipient checks, the directory, aliases, bcc rules and the final recipient limit. A refusal defers. An enforced policy service, Nauthilus or Milter entry after an enforced entry that may change the envelope on overlapping listeners is refused at load, since it would decide on the envelope as received. Removing an accepted recipient came with M13.2, below.

**Implementation status (M13.2, December 23, 2026).** Milter `DELRCPT` (which takes an RCPT's alias targets with it, and leaves a mailbox another RCPT reaches), Lua `remove_recipient` and a hook's `discarded` recipient status at data or discard at rcpt remove a recipient that RCPT accepted. It is published failed with reason `recipient.removed`, code 550 5.7.1 and an event that names the filter, in one step with the message (`queue.Recipient.Removed`), and is never due. The sender gets the failure report NOTIFY asks for, unless the same result adds a recipient that stays, which then carries the obligation with their NOTIFY, the filter is one of `smtpd.discard_sources`, or a hook discarded it under a grant that names `discarded`. Recipient copy rules skip a removed RCPT. Without a recipient left the message is deferred, or accepted and dropped where every source may discard. At `cleanup.before_queue` a Lua binding may remove recipients too, never the last one; adding recipients and changing the sender stay with `inbound.end_of_message`, where the relay, directory and sender checks run (Deviation). `cleanup.hook_ref` stays refused: no hook contract has this stage, and the data stage precedes it directly (Deviation). Tests: `testRemovedRecipient` (both stores), `TestMilterRemoval`, `TestHookRecipientDiscard`, `TestRemovalOfOrigins`, `TestBeforeQueueRemoval`.

**Implementation status of the queue ID (M13.2).** Receive reserves the message's queue ID at MAIL and sends it as macro `i` from MAIL to the end of the message, as `milter.from: message.id`, and as `queue_id` to policy services from DATA on. The queue manager takes the ID at Prepare and refuses one that an acceptance, a job or content not yet deleted uses (PostgreSQL schema version 41). Tests: `testPrepareAs` (both stores), `TestMilterContextRcptAbort`.

The operator decides which milter to entrust with these rights. For headers, there are neither name lists nor rights profiles. SwitchPost checks the complete final state for valid structure, size and quantity limits, as well as sender and relay permissions before release. Even a `From` added with `milter.add_headers` is subject to the field count and structure check as well as the repeated account check if active visible sender check is enabled. The addition must not bypass any of these checks.

**Time limits per Milter connection.** All three deadlines are independently configurable and must be finite and positive. In the example, Rspamd has 2 seconds for connection establishment (`milter.connect`), 5 seconds per regular command including response (`milter.command`) and 30 seconds for the entire completion processing including all responses (`milter.end_of_message`). The shorter deadline between the relevant time limit and the remaining time of the enclosing stage is effective in each case. Partial responses do not restart a deadline. In case of exceeding the limit, the respective `smtpd.on_error` applies.

Even with `smtpd.on_error: continue`, valid responses such as `REJECT` and `TEMPFAIL` remain effective upon enforcement. In `observe` mode, decisions and technical errors are only logged. The filter changes neither the message nor the mail flow. For MTA hooks, the own `onFailure` of the respective subscription continues to apply. No error option nullifies non-delegable obligations such as permission checks, end limits or permanent queue commit.

**Acceptance tests.** Timeout, connection interruption and invalid response must each trigger on both filters. Exceed each deadline type individually and test a shorter stage deadline with continuous partial responses. For Rspamd with explicit and omitted default, expect a temporary rejection. For the statistics filter, verify the log entry and the subsequent hook with the unchanged state, even after an interruption in the middle of a sequence of changes. Verify valid rejections of the statistics filter separately. In observation mode, the same cases must leave the mail flow unchanged.

**Response limits.** After 354, SwitchPost remembers a rejection at the header end and continues reading during a regular dialog under the applicable deadlines until the DATA completion. Only there does the negative final response for the entire transaction follow. For BDAT, read the announced block completely, discard on error and respond negatively at its boundary. Subsequent blocks already in the pipeline must also be read and discarded after an error. A 250 before LAST only confirms the block. The positive final response after DATA or BDAT LAST requires durable acceptance. For uncertain commit, see section 5. See [RFC 5321 §4.1.1.4](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.4) and [RFC 3030 §2](https://www.rfc-editor.org/rfc/rfc3030.html#section-2).

**Acceptance tests.** Check all three limits just below, exactly on and above the limit with and without rules. For BDAT, distribute folded fields and the separator line over multiple blocks. Test swapping display name and actual address, a locked second mailbox, a complete miss of the access map with subsequent Lua check and map failure. For DATA and BDAT, verify the response times and exactly one call per filter event at the reached processing step. No positive final response may occur in case of full queue, failed mandatory check or unresolved commit.

**Implementation status (M11.1, December 22, 2026).** Inbound BDAT is built as described and offered only where `smtpd.extensions` lists CHUNKING. The session hands a filter or rule one message whatever its chunks, and answers each chunk when the next command is read. A refusal at the end of the headers is answered at the last chunk like DATA; a content error at its own chunk. Outbound, `smtp.chunking` sends BDAT to a next hop that offers CHUNKING; an empty last chunk stands for the final dot, so the handoff risk is recorded with the whole content already at the peer (`TestClientChunking`, `TestClientServerChunking`). Tests: `TestServerBdat` with chunk boundaries at every octet, `TestServerBdatRefusals`, `TestServerBdatHandler`, `TestServerBdatLMTP`, `FuzzServerBdat`, `TestReceiveBdat`.

#### Static patterns and field counts at the end of the headers

**Confirmed.** For static patterns, SwitchPost exclusively uses the Go standard package [regexp](https://pkg.go.dev/regexp). A PCRE2 dependency is eliminated. Precompile all expressions including exceptions upon loading. An invalid expression prevents activation, even in observation mode. If a reload fails, the last valid version remains active. The input for matching is also limited after decoding. Treat an exceedance as an error without truncating the value. Lua is optionally available for special checks.

**Example for `end_of_headers`.** The snippet shows two independent rules for the existing list. The second rule illustrates the proposed field count.

```yaml
core.instances:
  submission:
    smtpd.end_of_headers_default: permit
    smtpd.end_of_headers_rules:
      - smtpd.id: ticket-ohne-nummer
        smtpd.mode: observe
        smtpd.when:
          smtpd.header_matches:
            smtpd.name: Subject
            smtpd.view: decoded
            smtpd.pattern: "(?i)^Ticket:"
            smtpd.unless_pattern: '(?i)^Ticket:\s*[0-9]+'
        smtpd.action: reject
      - smtpd.id: from-feldanzahl
        smtpd.mode: observe
        smtpd.when:
          smtpd.header_count:
            smtpd.name: From
            smtpd.not_equal: 1
        smtpd.action: reject
```

**Pattern check.** Each logical subject field is evaluated individually. The rule matches if for at least one field `smtpd.pattern` matches and `smtpd.unless_pattern` does not match the same field value in the same view. A second field with a valid ticket number does not cancel the match. Without a subject, there is no pattern match. In observation mode, the intended rejection is only logged.

**Proposed views.** `raw` receives the original bytes of the field value including folding. `unfolded` removes the line breaks of the folding. `decoded` additionally evaluates encoded words in the unfolded value. All three views leave the stored message bytes unchanged.

**Proposal for field count.** `smtpd.header_count` counts the logical fields of the specified name regardless of casing. A single From field with multiple authors counts once, as does a folded field. The count says nothing about the authorization of the authors.

**Acceptance tests.** Expect an observation match for `Ticket: Rückfrage`, but none for `ticket: 42` and a missing subject. Check both values in separate fields as well as folded and encoded variants. Distinguish between From null, one and two fields, as well as two authors in the same field. Check invalid patterns in both expression fields and an exceedance of the input limit.

**Implementation status (M10.2, December 22, 2026).** Built as described. `smtpd.header_matches` takes `smtpd.view` `decoded` (default), `unfolded` or `raw`; the first two also drop the blanks after the colon. `smtpd.header_count` takes one of `smtpd.equal`, `smtpd.not_equal` and `smtpd.greater_than`. Both combine with a listener, the client network, a login and the null sender in one `smtpd.when`. Encoded words in a character set the Go library does not know stay as written. A value over 64 KiB, before or after decoding, refuses the message with `552 5.3.4` when a rule must judge it. `smtpd.use: access_map` asks a map with each address of `smtpd.key` `header.from.address` or `header.sender.address`, address first and then domain: one refusal refuses, then a failed or deferring lookup defers, all addresses must be permitted for a permit, and a message without a readable From is refused. The first permit ends the list for later rules except `header_sender_login`, and `smtpd.end_of_headers_default: reject` refuses what no rule permitted, in every session. The rules see the final header after granted changes again. Tests: `TestHeaderPattern`, `TestHeaderCountAndConditions`, `TestHeaderAccess`.

### Optional PROXY protocol per listener

According to the [HAProxy specification, sections 2.1 and 2.2](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt), the listener configuration decides in advance whether a header is expected. Direct connections are proposed as the default and a separate mode with a required PROXY header v1 or v2. Direct and proxied clients use separate listeners. There is no automatic detection of whether a header is present.

1. Assign a session ID during connection establishment and record the actual socket peer. On the proxy listener, first check this peer against the trusted proxy addresses. The header itself does not authenticate the sender.
2. Read exactly one complete header with time and size limits. Untrusted peers, missing or invalid headers lead to connection termination without falling back to direct SMTP operation. For v1 UNKNOWN or v2 LOCAL, no transmitted client identity is present. For such connections, relay rights from the proxy network remain excluded.
3. With implicit TLS, the TLS handshake follows the PROXY header and is followed by the SMTP greeting. With STARTTLS, the SMTP dialog follows the header first and the handshake follows only after STARTTLS. No second PROXY header is read after the TLS switch.
4. Maintain effective client address and real peer separately. Client-related rules and rate limits use the verified client address. Explicit peer conditions such as `smtpd.peer_ip_in_ref` use the real peer. Target specifications in the header do not change the instance. TLS specifications from v2-TLVs describe the upstream connection. They replace neither the local TLS proof nor the Nauthilus authentication.

### Optional SMTP provenance information

On explicitly authorized internal filter paths, [XCLIENT and XFORWARD](docs/addresses-and-provenance.md#optional-smtp-integrations) are optional per listener and outbound delivery route. XCLIENT allows an explicitly permitted intermediary a session-related client view for inbound checks. XFORWARD provides separate source data for a mail transaction. Both rights are independent of the PROXY release. User login remains exclusively with Nauthilus.

**Implementation status (M11.3, December 22, 2026).** Both extensions work in both directions, inbound per listener (`smtpd.xclient`, `smtpd.xforward`) and outbound per route with a fixed next hop (`smtp.provenance`). The job stores the client view and a forwarded record apart from each other. Rights go by the peer's socket address; a listener that needs proof beyond the network path requires TLS and a client certificate as well. XCLIENT LOGIN, DESTADDR and DESTPORT are neither offered nor sent. Tests: `TestXForward`, `TestXForwardRefused`, `TestClientOrigin`, `TestClientServerOrigin`, `TestXForwardRecord`, `TestOriginDelivery`, `TestOriginSystem`, and `make postfix-qual` against a real Postfix, which also takes BDAT content and several messages on one connection.

### JMAP as an additional submission path

A submission job with instance, confirmed identity, envelope, content, and stable job ID serves as the common boundary. For SMTP input, it arises from the dialog. For [JMAP EmailSubmission according to RFC 8621 §7](https://www.rfc-editor.org/rfc/rfc8621.html#section-7), the JMAP service must check the account and identity rights and read the selected message from ShardPost based on its ID. Authentication remains with Nauthilus. SwitchPost checks the binding of the identity to the account and instance as well as the sender rights. Pure SMTP events such as EHLO are omitted.

SwitchPost places an immutable copy in its queue before acknowledging submission. Deleting the mailbox message later must not affect delivery. For the native JMAP adapter only, repeating the same handoff returns the existing queue ID based on the combination of instance, account and job ID. Different content under the same ID causes a conflict. The JMAP service manages the EmailSubmission object and consumes versioned per-recipient status events. The initial queue acknowledgment confirms acceptance only. The JMAP service owns the user-facing API and the only scheduling and undo window. It is either SwitchPost's own [JMAP submission server](#jmap-submission-server) or the service of a mail store such as ShardPost, and never both for the same submission.

**Single cancellation boundary.** One JMAP service owns the schedule: `switchpost-jmap`, or ShardPost, whose `internal/jmap/submissionset.go` contains relay submission and a send queue for delayed work and pending cancellation. Use that owner for `sendAt` and [undoStatus](https://www.rfc-editor.org/rfc/rfc8621.html#section-7). Immediate delivery adds no grace period. Atomically claim a pending item or cancel it, never both. Only dispatch a claimed item. If a native handoff may have succeeded, reconcile the same internal submission ID before exposing a cancellation outcome. Never claim cancellation of an irrevocable handoff. SwitchPost does not start a second timer. Retain idempotency records for the agreed producer retry horizon, reject replays outside that horizon and never deduplicate unrelated SMTP submissions. This internal JMAP job contract requires an adapter test. If the backend can only relay over SMTP, expose SMTP uncertainty and disable the stronger integration until verified.

#### Migrating ShardPost submission from Postfix

**Current sender.** ShardPost uses Postfix for outbound submission. Both immediate submission (`internal/jmap/submissionset.go`) and the scheduled worker (`internal/sendqueue/worker.go`) call `Relay.Submit`. The SMTP adapter in `internal/outbound/submit.go` can forward `XCLIENT LOGIN` and optionally `ADDR`. It stops before DATA if any recipient fails. `ErrInData` signals an uncertain transfer. The scheduled worker reports an unknown outcome instead of blindly resubmitting. Preserve those distinctions in the JMAP result. A successful RCPT alone never means the message was sent.

**SMTP transition.** Keep Postfix as the sole path until a dedicated internal SwitchPost listener passes interoperability tests. Restrict its network access, authenticate the relay service and bind it to one instance and its permitted accounts. A forwarded address is context only. The baseline listener does not advertise or trust XCLIENT LOGIN. Where the current client requires LOGIN, change the ShardPost adapter to use a verified Nauthilus-backed identity path or retain Postfix until native submission is ready. Never silently omit the account check. Preserve all-or-none RCPT admission and the JMAP envelope and Bcc rules on this path. After an ambiguous final response, expose unknown for reconciliation. SMTP cannot retrieve a prior result by JMAP ID.

**Implementation status (M4.2).** The listener side of the transition path exists: `smtpd.auth_proxy_accounts` lets a listed service account name a user of a domain in `smtpd.auth_proxy_domains` as PLAIN authorization identity ([RFC 4616 §2](https://www.rfc-editor.org/rfc/rfc4616.html#section-2)), never another proxy account; the service's login goes to Nauthilus `Authenticate`, the user is resolved with Nauthilus `LookupIdentity`, and the session and the job carry the user's account, so the sender rules check the user (`TestDelegatedLogin`, `TestPasswordLookup`, the lookup cases of `TestRealNauthilusDecisions`). XCLIENT is neither advertised nor accepted, before or after AUTH (`TestXClientRefused`). ShardPost's adapter at 3d1cba7 sends XCLIENT LOGIN or a plain service login and cannot yet send an authorization identity; until it does, Postfix stays its path for user mail. `make shardpost-qual` drives ShardPost's real `outbound.Relay` and `sendqueue` (3d1cba7, in-memory store) against a SwitchPost submission listener with `smtpd.remove_bcc` (`TestShardPostSubmission`): an accepted submission queues one job whose copy has no Bcc field while both envelope recipients stay; XCLIENT LOGIN ends in ShardPost's `ErrNoXClient` with nothing queued; one refused recipient stops ShardPost before DATA with nothing queued; a final reply lost after the end of DATA is ShardPost's `ErrInData` with exactly one job; ShardPost's send queue dispatches a due submission once (final, delivered `queued` for both recipients), a cancelled one never, and refuses a cancel after the dispatch; with the final reply lost it dispatches once, records an unknown outcome and does not resubmit, while SwitchPost holds one job. Not covered here and owned by the integration (cutover tests): crash after publication, a changed envelope under the same ID, duplicate status events, rollback with outstanding jobs, path pinning and draining, competing dispatch owners, and the JMAP front-end itself. ShardPost logs in with its service account there, because it cannot send an authorization identity yet.

**Optional direct path.** Add a versioned authenticated Submit adapter to ShardPost behind the same immediate and scheduled dispatch boundary. Before the first native call, persist the adapter generation, job ID, account, authorized envelope and immutable message reference together. Bind the authenticated service to its permitted instance and separately verify delegated user identity and send-as rights. Compare both envelope and content on replay. Atomically publish the native ID mapping and status outbox with queue acceptance. Serialize cancellation against dispatch, replay ordered events by job and sequence, and ignore duplicates. Preserve a minimal replay record for seven days after completion by default. Allow new claims only within seven days of first dispatch, using authenticated dispatch metadata. Reject stale IDs outside the replay window. Never expire the record while the original job remains active. If prior ownership or the dispatch epoch cannot be established, stop for reconciliation. This additional contract belongs only to native submission. Ordinary SMTP and the internal gRPC relay retain their shared uncertain-delivery semantics without cross-submission deduplication.

**Implementation status (M17.1).** SwitchPost's side of the direct path exists as `jmap.submit`, off by default ([configuration](docs/configuration.md)). The queue store publishes the record of a submission (account and job ID; the binding over envelope, first dispatch and content) in the same transaction as the job and keeps each delivery's latest outcome under a number that grows within the submission; both stores hold it, and a queue move carries it. The record is never dropped while the job exists and stays at least seven days after it is forgotten; a first claim is refused seven days after the first dispatch, so that a job whose record is gone is stale and never queued twice. Visibility per recipient is not handed over: every signed copy names one recipient. The JMAP service pulls the outcomes; SwitchPost pushes none. The adapter in ShardPost is not built; its path stays SMTP. `jmap.further_services` admits more producers, such as a calendar server that sends invitations, each with a certificate, account domains and job IDs of its own (`TestJMAPSubmitFurther`).

**Cutover tests.** Pin the path before dispatch. Drain existing work with its original owner. Switch or roll back only unclaimed new work, never fan out or fail over a submission to a second path. Exercise an immediate send, due and canceled scheduled jobs, mixed RCPT replies with no DATA, unauthorized LOGIN, lost final reply, crash after publication, changed envelope under the same ID, duplicate status events and a rollback with outstanding jobs. Prove one dispatch owner, correct Bcc isolation, no false success and no second cancellation window. These are required changes and tests in the integration projects, not claims about a deployed adapter.

#### Confirmed decision on the JMAP envelope and Bcc

The JMAP service creates the complete authorized envelope including the blind recipients. An explicitly handed over valid envelope is decisive. An address mentioned only in the Bcc header is not added to an explicit `rcptTo`. Only if `envelope` is missing or set to null does the JMAP service derive the envelope according to [RFC 8621 §7](https://www.rfc-editor.org/rfc/rfc8621.html#section-7). In doing so, it forms the deduplicated recipient set from To, Cc, and Bcc. SwitchPost takes over the authorized envelope recipients independently of the subsequent header processing.

SwitchPost removes all Bcc fields including their continuation lines from the JMAP outbound copy before outbound signing as per [RFC 8621 §7.5](https://www.rfc-editor.org/rfc/rfc8621.html#section-7.5). The original in ShardPost remains unchanged. This rule applies to the JMAP submission. It does not trigger a blanket change of incoming MX messages.

Even after changes by hooks and during every retry, the copy must remain free of Bcc fields. Re-verify after the last content change before signing. A subsequent change that violates the protection or invalidates the verified signature prevents the transmission of this variant. The DKIM2 signature must also not disclose a blind address via `rt=` in a copy for a non-blind recipient. See [DKIM2 draft -11 §10.6](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-11#section-10.6).

**Implementation status (M4.2).** `smtpd.remove_bcc` on a submission listener removes every Bcc and Resent-Bcc field with its continuation lines, in any case, refuses a header section that ends at a line which is no field (554 5.6.0), from the spooled message after the end-of-message stage and its Milter changes and before cleanup, and checks the result again; a header section that cannot be parsed is refused (552 5.3.4), never published with its fields (`TestRemoveBcc`, `TestRemoveBccHeaderTooLarge`). Begin carries `no_bcc`, and cleanup defers a message whose `cleanup.before_queue` change adds a Bcc field (`TestBeforeQueueLua`, `TestRemoveBccBegin`). Deliver's MTA hooks change no content, and deliver adds only its trace, delivery headers and signatures, so the queued copy is the last copy a Bcc field could enter. Over SMTP the JMAP service cannot hand over visibility per recipient, so it is unknown: with DKIM2 signing every lease holds one recipient, and `rt=` names only it.

**Variant formation.** The native contract carries no visibility per recipient, so every signed copy names one recipient. Were visibility handed over, visible recipients could form a group if they have the same route and same content, while each blind recipient receives its own variant with exclusively its address in the outbound `rt=`. Re-verify authorization and grouping after rewritings or recipient changes. Include only the actually intended recipients in the signing for each attempt.

### JMAP submission server

A client that speaks JMAP sends mail with the `EmailSubmission` object of the capability `urn:ietf:params:jmap:submission` ([RFC 8621 §6 and §7](https://www.rfc-editor.org/rfc/rfc8621.html#section-6)). Sending belongs to the mail transport and not to the mailbox server. The optional program `switchpost-jmap` serves this capability for SwitchPost's users: identities, submissions, delayed sending, cancellation and delivery status. It serves no mailbox. A mail store, such as ShardPost, keeps the messages and serves `urn:ietf:params:jmap:mail`.

**Three products, one session.** A client knows one JMAP session. A front end that speaks JMAP, such as the Nauthilus Director, joins the sessions of the products behind it and sends each method call to the product that owns its data type. [RFC 8620 §3.3 and §5.8](https://www.rfc-editor.org/rfc/rfc8620.html#section-5.8) provide for exactly this. A submission names a draft of the same request by `createdIds`, which the front end passes on. The account ID is the one the mail store gives the user: the service reads it from the user's own session there and remembers it, so both products always name the account alike.

| Part | Owner | Never does |
|---|---|---|
| Session, splitting requests, back-references between products, one event stream | Front end | Store, interpret mail |
| `Identity`, `EmailSubmission`, schedule, cancellation, delivery status | `switchpost-jmap` | Store mail for reading, write the queue |
| `Email`, `Mailbox`, `Thread`, blobs, the draft and the sent copy | Mail store | Send mail of a client |
| Sender, relay, recipient, content and quota rules, the queue | Submission instance | Schedule or cancel for JMAP |

**The JMAP service of the native path.** `switchpost-jmap` is the producer that the [native submission contract](#jmap-as-an-additional-submission-path) describes. It hands every message to `jmap.submit` of one submission instance, under mutual TLS and a job ID of its own. So a JMAP submission runs through the same rules as one over SMTP, and only the queue manager writes queue state. The service holds no right that the contract does not give: it names the user, and the instance asks Nauthilus and its own sender rules again. A user sends from the own account only. Shared accounts have no submission until there is a right to send for another.

**The message comes from the mail store, over JMAP.** For a creation the service reads `blobId`, `threadId` and `size` of the `emailId` with `Email/get` and downloads the blob, with the `Authorization` field of the client's own request. The mail store therefore decides whether this user may read this message, and the service needs no privileged account there. The price is that the service sees the user's credentials, as the front end does. They go only to the origin in `jmap.mail_store`, over verified TLS: of the URLs in the mail store's session the service uses the path and the query, never another host, and it follows no redirect. It keeps them for the time of one request.

The copy is taken when the submission is created. Changing or destroying the Email later does not change what is sent (RFC 8621 §7.5), and nothing after the creation needs the user's credentials. Where the front end distributes accounts over several mail stores, the service reads through an internal listener of it that serves the mail store alone. A way through the joined session would lead back to the service, and requests could wait for each other.

`onSuccessUpdateEmail` and `onSuccessDestroyEmail` become one `Email/set` at the mail store after all creations, updates and destructions, with the same credentials and the request's `createdIds`. Its response follows the `EmailSubmission/set` response under the same call ID. If the mail store does not answer, the submission stands and the implicit call reports `serverPartialFail`, because the change may have happened.

**Checks at the creation.** These come before anything is stored:

- The identity exists, and the envelope sender and every address in From and Sender belong to the account. The addresses come from Nauthilus `LookupIdentity` (`jmap.address_attributes`). The submission instance checks the envelope sender again with its own rules. For a delayed submission the service repeats its own check right before the first handoff, because an address may have changed hands.
- The message has one From and at most one Sender field, and a Sender when From names several authors.
- The envelope is the one given or the one derived as RFC 8621 §7 says. Every recipient is an address, and there are at most `jmap.max_recipients`.
- The size is within `jmap.max_message_bytes`. The error names the limit.
- The only SMTP parameter is `HOLDFOR` or `HOLDUNTIL` of the sender ([RFC 4865](https://www.rfc-editor.org/rfc/rfc4865.html)), one of them and at most `jmap.max_delayed_send` ahead. The release time counts by the clock of the database and is a whole second that never comes early. The hold request travels with the job, and a delivery report names it as RFC 4865 §5.1.2 asks. DSN parameters are not offered.
- What waits stays within `jmap.max_pending_per_account` and the bounds in octets per account and for all (`overQuota`). Submissions of several accounts at the same moment can exceed the bound for all by their own size.

**State of a submission.** PostgreSQL holds identities, submissions, their change log and the content of messages not handed over yet. It is no queue: a message leaves for the queue once and never comes back.

| Phase | `undoStatus` | Next |
|---|---|---|
| `waiting` | `pending` | Canceled by the client, or claimed at `sendAt` |
| `sending` | `final` | Accepted or refused. Until then the same job is repeated |
| `tracking` | `final` | Delivery status until every delivery has ended |
| `done` | `final` or `canceled` | Destroyed after `jmap.retention`, or by the client |

1. The service commits submission, content and checksum before the first call. An immediate submission starts in `sending`, claimed by the request itself; a delayed one starts in `waiting`. The time of the first dispatch is fixed at the first claim, since the instance refuses a job seven days after it.
2. A claim is a lease with a token, every result is written under that token, and a call ends before its lease. Cancellation and claim lock the same row, so exactly one of them wins. The claim ends the time to cancel, which is a change of the state. Once claimed, a submission is never cancelable again (`cannotUnsend`), whatever the instance answers. A client can destroy only a submission that is done, because destroying must not stop a delivery (RFC 8621 §7.5).
3. While the client waits, an immediate submission is not visible to others. A refusal is the error of this one creation, and nothing remains. In every other case the submission becomes visible, and what happens to it later is its delivery status, never a vanished object.
4. When the answer of the database to a commit is lost, the service asks whether the submission is stored before it answers. If that stays unknown, the method fails with `serverPartialFail`, which sends the client back to read its submissions. It is never told that nothing was created while a message may still leave.
5. The first claim binds a submission to the instance in `jmap.handoff`. A server with another instance leaves it alone, since only the first one can tell whether it has the message. Keep a server for the old instance until its submissions have ended.

The answers of the instance lead to these states:

| Answer | Client still waits | Later |
|---|---|---|
| Accepted | Created, `tracking`; the content is deleted | The same |
| Permanent refusal | SetError, nothing remains | `done`, `delivered: no` with the reply |
| Temporary refusal | SetError `serverFail`, nothing remains | Repeated with growing intervals for one day, then as a permanent one |
| No answer, or an error of the call | Created, `sending`; repeated in the background | Repeated under the same job ID and with the same values |
| `STALE` or `CONFLICT` | Created, `done`, `delivered: unknown` | `done`, `delivered: unknown`, with an error in the log |

The instance answers a repetition from its record, so no message is sent twice and none is lost. After a call without an answer, a refusal counts only when the first call can no longer publish: another receive process may answer the repetition while the first one still works. When the instance no longer admits the service, that says nothing about an earlier call: such a submission ends as `unknown`. A refusal after the client saw the submission as created reaches the sender as delivery status only. There is no report by mail, since nothing was accepted into the queue.

The service never merges two creations. A front end or client that lost a response must not repeat the request blindly. `ifInState` protects a repetition: the state moves with every creation and is compared under the lock of the first change.

**Delivery status.** The service asks `Status` for the outcomes. `delivered` is `queued` while a delivery for the recipient is pending, `yes` after a delivery into a mailbox, `no` after a permanent failure and `unknown` when the message went to the next server or the outcome is uncertain. Several deliveries for one recipient that end differently are `unknown` together. `smtpReply` is the synthetic form of RFC 8621 §7: code, enhanced code and text. DSNs and MDNs reach the sender's mailbox as mail; `dsnBlobIds` and `mdnBlobIds` stay empty.

**Identities.** Each address of the account is an identity that cannot be deleted. Its ID is derived from the address in the same way as at ShardPost, so an ID a client has stored stays valid. The user may change name, reply-to, Bcc and signatures, and add identities for the same addresses. An address that Nauthilus no longer returns hides its identities. `switchpost-jmap identities import` takes over the ones another server kept.

**States and push.** `EmailSubmission` has a counter and a bounded change log per account. The state of `Identity` is a digest, since part of it lives in Nauthilus. The event source (RFC 8620 §7.3) announces both types. Every process reads the states of the accounts with open streams in one query per interval, so that a change by another process is seen as well. A change of addresses at Nauthilus shows when a stream opens or the user changes an identity. A stream ends after one hour and the client connects again. Web push belongs to the session as a whole and stays with the mail store; the service does not offer `PushSubscription`.

**Authentication.** Every request carries Basic or Bearer credentials, and Nauthilus checks each one. There are no cookies and no cache of decisions. TLS ends at the service. A front end announces the client's address with PROXY protocol v2, from `jmap.trusted_proxies` only. `/healthz` and, for a front end that sees only the JMAP paths, `/jmap/healthz` answer without credentials.

**Failure.** Without Nauthilus or PostgreSQL the service answers 503 or `serverUnavailable`, never with an empty list. Without the mail store nothing new can be created; reading, cancellation and delayed submissions go on. Without the submission instance submissions wait and are repeated. SMTP submission depends on none of this.

**One owner per submission.** When a mail store with its own submission service hands over to this one, its pending submissions are sent or canceled there first, since a client can reach only one owner. Then identities are imported, and the front end moves the capability at one point in time. A state string of the old owner answers `cannotCalculateChanges`, or shows no changes if it happens to be a state here; clients read the short list again when their session changes.

### Pre-queue cleanup

Cleanup provides a common boundary for SMTP, submission and JMAP. Stream large messages into bounded temporary storage as they arrive. Streaming checks may stop early. Responsibility for an accepted message begins only when the queue manager durably publishes the job.

**Example.** The instance limits the temporary workspace to a total of 10 GiB and 100 simultaneously processed messages. This memory is not a second permanent queue. No worker may derive a delivery job from a file located there.

```yaml
core.instances:
  submission:
    cleanup.staging:
      cleanup.directory: "/var/spool/switchpost/submission/tmp"
      cleanup.max_bytes: 10737418240
      cleanup.max_concurrent_messages: 100
    cleanup.max_final_recipients: 1000
    queue.handoff_timeout: 10s
    cleanup.before_queue_default: permit
    cleanup.before_queue_rules:
      - cleanup.when:
          cleanup.origin_in: [system]
          cleanup.message_kind_in: [dsn]
        cleanup.lua_ref: check_generated_dsn
      - cleanup.lua_ref: check_final_envelope
```

1. **Preserve the incoming representation.** Remove SMTP transport encoding such as dot-stuffing exactly once. BDAT and JMAP have their own framing. Check command boundaries, line endings, sizes and header structure. Reject ambiguous framing. Preserve the original message for validation.
2. **Verify before modifying.** On the public MX, associate external SPF, DKIM and DMARC results with the unmodified incoming version. Have the dedicated daemon check DKIM2 and, where applicable, evaluate ARC on unmodified input. Do not trust external Authentication-Results locally. Keep envelope and headers separate. Domain names normalized for lookups must not replace signed headers.
3. **Apply changes in order.** Apply [canonical rewriting and automatic blind copies](#canonical-rewriting-and-automatic-blind-copies) when configured. Add local trace fields, adopt the prevalidated alias targets and process authorized envelope changes in the configured stage order. Resolve affected branches again before release. Do not repeat filter events already processed during the dialogue. Check every new address for loops, limits, relay permissions and authorization. Avoid blanket header refolding or MIME re-encoding. Modifying signed data requires explicit permission and re-evaluation of affected signatures. An earlier result applies only to the version checked at that time.
4. **Local `before_queue` stage.** Every submission passes through this fixed SwitchPost stage after ordered changes and before final validation. The rule list is optional. We propose running `cleanup.lua_ref: check_generated_dsn` only for delivery reports verified as system-generated. If the condition fails or the result is `continue`, run the general Lua check. The `before_queue` stage is not an IETF MTA Hooks stage: a scanner sees the message at its `data` stage, directly before this one, and `cleanup.hook_ref` is refused. Do not trigger the inbound `data` hook or final Milter events again.
5. **Validate the final state.** Validate all changes even after a `permit` or with an empty list. Fully resolve changed destinations and check for loops and permissions, including relay and sender authorization. After content changes, re-evaluate affected signatures and header rules. Enforce final message size, header limits, final recipient count after expansion and available queue capacity. If expansion exceeds `cleanup.max_final_recipients`, fail the entire submission. Never truncate the list or release a partial job.
6. **Seal and hand off.** Pass the validated version, content checksum, envelope, provenance and rule version to the queue manager under a stable acceptance ID. Apply recipient-specific changes and outbound signatures only during outbound delivery. A later retry does not repeat cleanup.

Invalid inputs lead to a permanent error before acceptance, while a failed mandatory filter or full cache leads to a temporary error. After DATA, this affects the entire SMTP transaction. JMAP receives a corresponding method or object error.

**Handoff deadline.** `queue.handoff_timeout` bounds the handoff within the remaining protocol deadline. Only a confirmed durable commit permits a positive acceptance reply. A timeout does not prove that the operation was aborted. Resolve uncertain outcomes using the same acceptance ID and content checksum as described in section 5. Do not rerun cleanup or `before_queue`. A negative final SMTP reply requires certainty that late release is impossible. If uncertainty persists when the resolution deadline expires, close the connection without a final reply. Remove provisional data only once ownership is clear.

**Acceptance.** Exhaust memory and concurrency limits separately. Test with all three queue stores using an empty and an ordered rule list. A hook adds an invalid relay destination after Lua or increases the recipient count from 1000 to 1001. Despite `permit` no job may become visible. Check the permissible boundary case with 1000 destinations separately. Lose the commit response and clarify the status after restart under the same ID. During clarification and the subsequent delivery retry prove based on the call numbers that neither cleanup nor its filter events were repeated.

## 4. Outbound delivery from job to result

### Confirmed routing baseline subject to revision

`route` is a core function of SwitchPost. Before every delivery attempt, including a retry, SwitchPost re-evaluates every due open recipient job before target resolution and connection establishment. For a bound job, revalidate the stored logical route and egress identity without repeating the selection. Resolve current destinations and enforce current security requirements on every attempt. The queue manager already excludes completed recipient jobs during selection. Neither a manual retry nor a profile change may cause them to be sent again.

Each instance determines its routing independently. Its local policies can use default values, named profiles, and directly calculated routes without an external service. The instance decides which of these decisions it delegates to a scanner per subscription. A call may bundle multiple recipient jobs, but the decision remains separate per recipient job.

**Required functional scope.** With appropriate permissions, the scanner can set each field individually or in combination. With `name: null`, the instance specifications form the basis. Thus, it can specify a host in `nextHop` without a profile, choose between a direct connection and MX resolution via `mxLookup`, as well as define `port`, `sourceIp`, and `tls`. With a set name, the same fields overwrite the respective profile values. An individual field set to null inherits the base value again. The instance checks the resulting route including loops and address boundaries as with self-resolved targets.

**Possible starting profile.** An instance could grant a first routing service only `/envelope/to/*/route/name` with a list of permitted names. Another service of the same instance can receive direct fields independently of this. Activating the phase alone does not grant write permissions.

#### Inbound domains and route selection precedence

**Confirmed.** During RCPT, SwitchPost checks the ordered domain rules of the instance. Only if the domain does not match does the next rule follow. Upon the first match, jurisdiction, recipient verification, and base route are fixed. An unknown recipient is rejected there, even if a later rule would accept it. An error in a required domain or recipient query leads to `defer`. Without a matching domain, no relay right is created.

**Proposed syntax.** The snippet supplements the lookup configuration of `ingress`. It uses the maps named there and the `directory` connection. The `outbound` hook subscription is configured separately.

```yaml
routing.routes:
  mailbox:
    routing.transport: lmtp
    smtp.next_hop: "unix:/run/shardpost/lmtp.sock"
    smtp.final_delivery: true
    smtp.delivery_headers:
      smtp.delivered_to: true
      smtp.x_original_to: true
      smtp.return_path: false
  hub:
    routing.transport: smtp
    smtp.next_hop: "hub.example.net:25"
  direct:
    routing.transport: smtp
    smtp.next_hop: mx
core.instances:
  ingress:
    lookup.maps:
      transports:
        lookup.connection_ref: directory
        lookup.name: transports
    smtpd.inbound_domains:
      - smtpd.domain: example.org
        smtpd.recipients_map_ref: relay_recipients
        smtpd.route_ref: mailbox
      - smtpd.domain_map_ref: relay_domains
        smtpd.recipients_map_ref: relay_recipients
        smtpd.route_ref: hub
    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: transports
      - smtp.mta_hook_ref: outbound
```

Each named route has exactly one logical destination, `smtp.next_hop` for SMTP and LMTP or `grpc.endpoint` for gRPC. A route with `routing.transport: discard` has none: it reports each recipient delivered without a connection. The fixed SMTP hub can lie behind a load balancer or service name. LMTP uses a local socket here. For `mx`, SwitchPost determines the MX targets of the effective recipient domain. Multiple DNS candidates belong to the same route. The permissibility of the respective target and its transport security are checked separately.

**Selection for an unbound recipient.** Start with the base route for the effective target. The optional transport map applies instance-wide and provides a globally defined route name authorized for the instance. The operator determines the order of the sources. In the example, the map takes precedence over the route hook. By swapping the two entries, the hook gains priority. A Lua selector obeys this same ordering when explicitly inserted. A genuine miss or a neutral hook response without route selection leads to the next source. The first concrete selection wins, even if it explicitly confirms the base route. This also includes an authorized direct route specification from the hook. Without a selection, retain the base route unless the recipient remains eligible for the [sender routing step](#recipient-and-sender-routing-sequence). An unknown route name or the failure of a required source leads to `defer`. Such an error does not allow falling back to a later source. A recipient on a final delivery route is a fixed destination and takes no part, unless a transport map or condition opts in with `smtp.final_recipients` (M5.3, as Postfix `transport_maps` apply to every recipient); for such a recipient only those entries count, and only a final or discard route may be chosen, so that relay authorization, which admitted it as served, stays effective.

**Scope of precedence.** A match ends only route selection. On retries, run the subscribed `route` phase with the stored binding and no permission to replace it. If the bound path is temporarily unavailable, defer that recipient. A reload or worker change never reopens selection. Mandatory checks, other subscribed hook actions and their error policies remain in force. Once a recipient’s route has been selected, a later hook must not be offered a competing route choice. Separate calls by effective permissions and restrict route write access according to the subscription. Detect conflicting grants before activation. Once the hook adapter is reached, the scanner chain and action rules in section 6 still apply. The order itself grants no relay rights and does not relax TLS requirements. Never send to a deferred recipient, even if the route has already been selected.

#### Global routes and per-instance defaults

**Confirmed.** All named destinations are defined globally under `routing.routes`. Each route selects exactly one transport via `routing.transport` from `smtp`, `lmtp`, `grpc`, `srsmail` and `discard`. A relay host is one use of such a route. A global definition grants no relay privileges. Route references in domain rules, groups, sender rules and defaults, as well as route names returned by maps, use this shared set. Resolve and validate instance-dependent settings such as source bindings and local map references in the context of each instance using the route.

**Inheritance.** Global `routing.defaults` apply to all instances. Each instance under `core.instances` can override individual fields in its own `routing.defaults`. An omitted field inherits its value. Explicit YAML `null` clears only that inherited value and selects the built-in behavior for the destination class. Merging must therefore distinguish absence from explicit `null`. An unknown static reference prevents activation.

| Field | Use in the absence of a specific selection | Behavior without an effective reference |
|---|---|---|
| `routing.relayhost_ref` | Already authorized external mail | An explicit `null` means SMTP via MX for the effective recipient domain, even without named routes. Without the field external mail is refused |
| `routing.relay_transport_ref` | Managed relay domains | Apply the delivery rules for the managed domain. Do not automatically inherit the external relay host |
| `routing.mailbox_transport_ref` | Local mailboxes | Require an authorized local delivery path. Without one, neither use implicit MX nor send via the external hub |

```yaml
routing.routes:
  firmenhub:
    routing.transport: smtp
    smtp.next_hop: "hub.example.org:25"
    smtp.tls_policy: verify
  kundenserver:
    routing.transport: smtp
    smtp.next_hop: "mx.kunde.example:25"
    smtp.tls_policy: verify
  postfach:
    routing.transport: lmtp
    smtp.next_hop: "unix:/run/shardpost/lmtp.sock"
    smtp.final_delivery: true
    smtp.delivery_headers:
      smtp.delivered_to: true
      smtp.x_original_to: true
      smtp.return_path: false
  zum-egress:
    routing.transport: grpc
    grpc.endpoint: "egress-west.internal.example.org:9443"
    grpc.destination_instance: egress
    grpc.auth:
      grpc.method: shared_secret
      grpc.service_id: submission-west
      grpc.secret: "${file:/run/secrets/submission-west-v2}"
  partner-direkt:
    routing.transport: smtp
    smtp.next_hop: mx

routing.defaults:
  routing.relayhost_ref: firmenhub          # External mail
  routing.relay_transport_ref: kundenserver # Managed relay domains
  routing.mailbox_transport_ref: postfach   # Local mailboxes

core.instances:
  submission:
    routing.defaults:
      routing.relayhost_ref: zum-egress     # Override only the external default
  egress-ost: {}                            # Inherit all three fields
  egress-west:
    routing.defaults:
      routing.relayhost_ref: null           # Clear the inherited hub and use SMTP MX
    lookup.maps:
      partnerziele:
        lookup.type: static
        lookup.entries:
          partner.example: partner-direkt
    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: partnerziele
```

**Reading the example.** All three instances inherit `kundenserver` and `postfach`. For external mail, `submission` uses authenticated gRPC handoff, `egress-ost` uses the corporate hub and `egress-west` clears the hub to deliver directly via SMTP MX. For `partner.example`, the map there explicitly selects `partner-direkt`. Although this route also uses MX, it is a concrete selection. The examples are independent excerpts. The gRPC path requires the service authentication and TLS server verification described in the internal handoff section.

**Boundaries.** Specific routes, configured map and hook precedence, mandatory checks, TLS, loop protection and stable bindings continue to apply. A default is never a fallback on error. Failure of the corporate hub does not trigger a switch to MX. A missing or unauthorized route is not a neutral result.

**Implementation status (M12.1, December 23, 2026).** The three defaults are built. An explicit `null` for `routing.relayhost_ref` stands for the route `direct-mx`, SMTP to the recipient domain's exchangers with the defaults of a route; a route of that name in `routing.routes` takes its place. The instance then needs `dns.profile_ref`. Without a relay host and without `null`, external recipients stay refused, so that a forgotten field never turns into direct delivery. Test: `TestRoutingDefaults`.

#### Transport map lookup order for key-based queries

**Confirmed for key-based maps.** Following [Postfix case folding](https://www.postfix.org/transport.5.html#case_folding), SwitchPost compares the entire transport lookup key in lowercase, including the local part and extension. Only the lookup changes `Anna+Info@mx.eu.partner.example` to `anna+info@mx.eu.partner.example`. External providers receive this lowercase key. At load time, build a search index for static transport entries using the same normalization. Reject collisions before activation and report both source files and line numbers. Literal YAML data, route names, the envelope, RCPT TO, the original address, DSN data and other maps remain unchanged.

**Confirmed lookup order based on [Postfix transport(5)](https://www.postfix.org/transport.5.html).** For the effective address `Anna+Info@mx.eu.partner.example` with `+` configured as the delimiter, use the following order.

1. Full address `anna+info@mx.eu.partner.example`.
2. Address without the extension, `anna@mx.eu.partner.example`, only if the configured delimiter is present.
3. Exact domain `mx.eu.partner.example`.
4. Dotted suffixes `.eu.partner.example`, `.partner.example`, `.example` from longest to shortest. These match only strict subdomains. `.partner.example` matches neither `partner.example` itself nor `keinpartner.example`.
5. Optionally check the literal key `*` last.

Only a genuine miss advances to the next key. The first valid route name wins. Only after all keys miss does the map return a neutral result and allow the next configured source to run. A technical error or unknown dynamic route target results in `defer` without trying another key, substituting a hook or using a default route.

#### Recipient and sender routing sequence

**Selection contract.** Keep two ordered lists with distinct responsibilities. Use the [transport key order](#transport-map-lookup-order-for-key-based-queries). Inside `smtp.route_selection`, a transport map, static AND condition, `smtp.lua_ref` or `smtp.mta_hook_ref` competes in configured order. There is no implicit Lua or hook priority. A concrete permitted destination choice closes selection for that recipient. A terminal defer or failure ends dispatch. Neutral results continue. Do not interleave sender rules with destination rules.

1. For each effective recipient, determine the destination class, applicable base route and any binding that already restricts the choice. Evaluate `smtp.route_selection` in order within those constraints. A transport map searches all its keys before the next rule. Both predicates under `smtp.when` must match the same envelope and effective recipient. The first concrete permitted selection wins for that recipient alone. A false condition or a neutral hook result continues the search.
2. Only an unbound external recipient still eligible for distribution after the first list enters `smtp.sender_routes`. Use the first matching sender rule. An explicit binding or destination restriction cannot be displaced even by an earlier Lua grant. A sender map miss continues to the next sender rule. A specific destination route such as a designated hub, a mailbox path or an already selected route cannot be displaced by this list.
3. If neither list makes a selection, retain the applicable base route or use the [destination class default](#global-routes-and-per-instance-defaults). For otherwise unrestricted external mail whose relay host is an explicit `null`, use SMTP via MX; without the field, external mail is refused. No default can grant relay privileges or bypass an error.

The example assumes that `kundenrouting` is a separately registered, authorized [route hook](#outbound-mta-hooks-and-the-scope-of-revision--03). Omit its entry when no hook is wanted. A configured reference must resolve. The example uses a neutral hook response unless stated otherwise.

```yaml
routing.routes:
  testsystem:
    routing.transport: smtp
    smtp.next_hop: "test.partner.example:25"
    smtp.tls_policy: verify
  partner-rechnungen:
    routing.transport: smtp
    smtp.next_hop: "billing.partner.example:25"
    smtp.tls_policy: verify
  buchhaltung:
    routing.transport: smtp
    smtp.next_hop: "accounting.firma.example:25"
    smtp.tls_policy: verify
  firmenhub:
    routing.transport: smtp
    smtp.next_hop: "hub.firma.example:25"
    smtp.tls_policy: verify
core.instances:
  egress:
    lookup.maps:
      empfaenger:
        lookup.type: static
        lookup.entries:
          "test@partner.example": testsystem
      absender:
        lookup.type: static
        lookup.entries:
          "rechnung@firma.example": buchhaltung
          "@firma.example": firmenhub
    smtp.route_selection:
      - smtp.use: transport_map
        smtp.map_ref: empfaenger
      - smtp.when:
          smtp.envelope_sender: "rechnung@firma.example"
          smtp.recipient_domain: partner.example
        smtp.route_ref: partner-rechnungen
      - smtp.mta_hook_ref: kundenrouting
    smtp.sender_routes:
      - smtp.sender_map_ref: absender
```

**Comparison rules.** Use the effective MAIL FROM and RCPT TO after permitted rewrites, never the From or To headers. The condition compares the exact envelope mailbox and exact recipient domain using the instance’s normal address rules. A null reverse-path cannot match this mailbox. For the `smtp.sender_map_ref` lookup, look up the complete effective envelope address including any extension first, then the exact domain prefixed with `@` only on a genuine miss. Lowercase only the lookup keys, including the local part. Apply the same normalization to static sender map keys, reject collisions with both source locations and query external maps with lowercase keys. Preserve the actual envelope, DSN data, values and unrelated maps. Skip the sender map for `MAIL FROM:<>`. Use the separate [empty sender condition](#weighted-route-groups-and-limits-per-source-ip) if configured, otherwise continue normally.

**Worked decisions.** The first three rows belong to one message from `rechnung@firma.example`. The fourth uses a different envelope sender in a separate transaction.

| Effective MAIL FROM | Effective recipient | First decisive result | Route |
|---|---|---|---|
| `rechnung@firma.example` | `test@partner.example` | Exact recipient hit before the combined condition | `testsystem` |
| `rechnung@firma.example` | `ben@partner.example` | Recipient map miss, both predicates true | `partner-rechnungen` |
| `rechnung@firma.example` | `lea@extern.example` | Domain predicate false, hook neutral, exact sender hit | `buchhaltung` |
| `info@firma.example` | `lea@extern.example` | Hook neutral, full sender miss, `@firma.example` hit | `firmenhub` |

**Conflicts and partial results.** Adding `partner.example` to the first map shadows the combined rule for Ben. The exact address still wins for `test@partner.example`. A final `*` in that map captures all remaining misses before either the combined rule or hook can select a route. Move the combined rule earlier only if it should also beat the exact recipient match. A concrete hook choice for Lea preempts her sender lookup. A hook returning different results for several recipients changes only those for which it has permission. Stop only the selection of a competing route. Continue required checks and independent hook actions under their existing failure policies.

Reject unknown static references and conflicting rule shapes at load time. Defer affected recipients on a required lookup failure, an invalid dynamic route or a required hook failure. Never treat these as misses. A failed sender lookup for Lea does not invalidate independent decisions for the two partner recipients. Form separate transactions for incompatible paths and record each recipient’s outcome. If a common mandatory check fails, apply it to its full scope. Recheck TLS, loop protection and authorization before sending. Never carry [relay credentials](#outbound-smtp-auth-for-a-fixed-relay-host) to a different target. A bound retry preserves the selected route and egress identity even after a map or rule change. A conflicting mandatory requirement keeps the job waiting.

**Route preview.** For each recipient, show the configuration generation, source file and line, list and rule position, matched key or predicates, skipped sources and reason, effective destination and required TLS policy. For Lea with a supplied neutral hook result, show `absender` → `rechnung@firma.example` → `buchhaltung` → `accounting.firma.example:25` with `verify`. This is a policy requirement, not evidence of a successful handshake. Use the [CLI simulation](#cli-http-contracts-and-documentation) with snapshots and explicitly supplied results only. Never invoke live hooks, query remote systems, reveal credentials, reserve capacity, enqueue or send. Without a required dynamic input, mark the dependent decision unknown. Do not invent a neutral hook result, a miss or a selected route. Show an actual past decision only from recorded evidence.

##### Route selection diagnostics

**Confirmed warning policy.** Report a prominent warning when the compiler can prove that earlier selections cover every possible match of a later route choice in the effective configuration. Identify both rules by file, line and position in the relevant list, include the decisive map entry and explain why it wins. A warning alone permits activation. Limit the finding to the route choice. It says nothing about whether a hook still runs for a mandatory check or another permitted action. Keep `smtp.route_selection` and `smtp.sender_routes` separate. Only eligible external recipients left without a specific selection reach the second list.

**Illustrative diagnostic, not command output.** Suppose the first transport map in the example also contains `partner.example` → `firmenhub`. A possible warning reads “Instance egress, smtp.route_selection rule 2 (billing.yaml, line 18) cannot select partner-rechnungen. Rule 1 (routes.yaml, line 7) uses empfaenger. Its entry partner.example (partners.yaml, line 12) covers every recipient domain match of rule 2. More specific address entries also select before rule 2.” The earlier exact entry still sends `test@partner.example` to `testsystem`. The new domain entry sends `ben@partner.example` to `firmenhub` even for `rechnung@firma.example`.

**Partial and unknown coverage.** Remove the domain entry and the exact address now shadows only part of the billing rule. For the same sender, preview both recipients. Explain why the exact key wins for `test@partner.example` and why the combined rule still wins for Ben. Do not warn that the whole choice is unreachable. Where a decision depends on an external map, hook or Lua result, report the dependency as unknown unless a suitable snapshot or explicit fixture supplies it. Do not run live queries, hooks or scripts during this analysis. A fixture explains one scenario and cannot prove that a rule is always shadowed.

**Address and preview contract.** Parse mailboxes with the protocol parser. For static conditions, compare unescaped local-part octets exactly after removing equivalent SMTP quoting. Preserve case, Unicode code points and the original wire form. Canonicalize DNS domains to validated lowercase A-labels. For transport and sender key maps only, lowercase the parsed local part and extension using version-pinned, locale-independent Unicode lowercase mapping, serialize with necessary quoting and reject colliding static keys. Never split a quoted delimiter or infer a domain from an address literal. Keep unresolved dynamic coverage unknown. Preview fixtures are versioned records containing schema version, generation, instance, stage, source ID, invocation ordinal, input digest and a sanitized typed response. Refuse mismatched fixtures.

**Implementation status (M3.6 WP-2, December 20, 2026).** The compiler warns with `route_choice_shadowed` when an earlier entry proves that a later condition can never select: a catch-all or at least as wide condition, or a static map key `*`, the same domain or a parent domain. Partial coverage by exact address keys is not reported. `switchpost-deliver route preview` evaluates a candidate file for one sender and recipient with the chooser delivery uses and reports the deciding entry; it runs no hook, script or live lookup and reports a reached hook entry as unknown. The e2e route test compares the preview with the observed delivery. Fixtures for hook, Lua or external map results, source positions of the decisive map entry and the protocol parser's quoting rules in the preview are not implemented; addresses are compared as delivery compares them.

#### Final delivery and delivery headers per route

**Confirmed.** The four switches correspond to D, O, R and X in [Postfix smtp/lmtp(8)](https://www.postfix.org/lmtp.8.html#command_attribute_syntax). SwitchPost uses descriptive names. All four default to `false`. On the sample `mailbox` route, the mailbox service sets `Return-Path` by agreement. The socket name implies nothing about ShardPost capabilities or configuration.

**ShardPost pairing.** For the example with `smtp.delivered_to: true` and `smtp.return_path: false`, configure ShardPost with `server.lmtp_delivered_to: none` and `server.lmtp_return_path: true`. Alternatively keep ShardPost’s defaults (`final` and `true` respectively) and disable both headers in SwitchPost. In either case designate one owner for loop checking and insertion. Preserve prior trace fields. Test exactly one new Delivered-To for the final mailbox and one authoritative Return-Path, including a null sender. Test aliases and repeated loop addresses with each pairing.

The inspected ShardPost sources (`internal/delivery/headers.go` and `internal/config/config_test.go`) establish the defaults. `internal/lmtpd/lmtpd.go` calls `status.SetStatus` per recipient after `deliver`. That call alone cannot establish storage durability. Require a real socket test with persistent mailbox verification after restart, mixed success and temporary failure, and a disconnect after the first final result. Preserve the completed recipient, mark missing results uncertain and never infer final delivery from LMTP alone.

- **D · `smtp.delivered_to`.** Before inserting a header, check all existing `Delivered-To` fields for the effective envelope recipient. A match indicates a delivery loop. Treat only that recipient as permanently undeliverable. Otherwise prepend `Delivered-To` with the effective address.
- **O · `smtp.x_original_to`.** Populate `X-Original-To` with the envelope recipient originally accepted for this path before rewriting and alias expansion.
- **R · `smtp.return_path`.** SwitchPost may set `Return-Path` from the MAIL FROM reverse-path only at final delivery and only when explicitly designated as the sole responsible party. Use `<>` for a null reverse-path. Ensure exactly one such field on the final copy. Leave the switch off when the mailbox service owns this task. A pure relay must neither add nor replace this field. See [RFC 5321 §4.4](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.4).
- **X · `smtp.final_delivery`.** This switch generates no header. Neither LMTP nor a local socket proves final delivery. If the next hop supports DSN, forward the notification request without issuing a second success report. Without DSN support, follow the principle of [lmtp_assume_final](https://www.postfix.org/postconf.5.html#lmtp_assume_final). When SUCCESS was requested and SwitchPost owns the reporting obligation, report `delivered` instead of `relayed` only if the route is marked final and the final positive reply for this recipient confirms final mailbox delivery under the agreed contract. A successful RCPT alone never suffices. Do not report success on rejection or uncertain handoff. The NOTIFY rules in section 5 remain binding.

**Isolated copies.** Enabling either D or O automatically produces separate transactions with exactly one recipient each. Add the configured fields only to the outbound copy. Leave the queued original and other copies unchanged. Different original addresses for `X-Original-To` require separate copies even for the same final destination. No field may expose other recipients’ addresses, including blind recipients. Rebuild the copy from the unchanged original on retry.

**Implementation status (M4.1 WP-1).** D, O and R are implemented in deliver for SMTP and LMTP routes (`TestDeliveryHeaders`, `TestDeliveryHeadersLoop`, `TestDeliveryHeadersNullSenderRetry`, `TestDeliveryHeadersUnsplitLease`, queue `TestOneRecipient`). The queue leases one recipient on a route with D or O; deliver builds the copy at every attempt from the unchanged original and sends one recipient per transaction even if a lease carries more. R requires `smtp.final_delivery` and drops existing `Return-Path` fields of the copy, as RFC 5321 §4.4 permits at final delivery. The loop check compares the effective address case-insensitively with every `Delivered-To` field of the header section. On a route with O, receive keeps two received addresses of one mailbox as two recipients (M4.1 WP-3, `TestAliasOriginalTo`, `TestAddRecipientOriginalTo`); one address whose domain differs only in case still merges, a local part in another case does not, and on other routes two aliases of one mailbox stay one recipient with one copy. Because receive decides by the admission route, deliver ignores a route selection choice (static or from a hook) that would move a recipient from a route without O onto a route with O, logs it and shows the same in the route preview (`TestRouteSelectionOriginalTo`, `TestPreviewRoute`). Receive's configuration view contains of every route `smtp.x_original_to`, the transport and the next hop, by which it tells a route to another host, and no other route field. Qualified against ShardPost (M4.1 WP-2, `make shardpost-qual`, revision 3d1cba7): ShardPost's own LMTP front-end and delivery service run on its in-memory store. Both pairings store exactly one Return-Path (the sender, `<>` for a null one) and one Delivered-To; with SwitchPost owning Delivered-To the copy also carries X-Original-To and names no other recipient. Mixed final replies in one transaction (250, 451 4.3.0, 550 5.7.1, 552 5.2.2) give delivered, deferred and failed per recipient, and only the confirmed recipients owe a success report. A connection cut after the first final reply leaves the first recipient delivered and the second uncertain, not due again at once. Observed at that revision: ShardPost inserts Delivered-To without checking for an existing one, so a looping message is stored with a second field; the pairing in which SwitchPost owns Delivered-To checks it and is the recommended one. Open: storage that survives a ShardPost restart needs ShardPost's Ceph store, which the in-memory qualification server does not have (M4.5 recovery rehearsal).

**Acceptance tests.** Test with all switches off and with each enabled individually. Cover two aliases with the same final destination, a blind recipient, an existing matching loop header and a retry. The separate copies must contain neither other recipients’ addresses nor duplicate local headers. For each ownership arrangement, verify exactly one correct Return-Path at final delivery, including a null reverse-path. Test with and without DSN support, with SUCCESS, NEVER and no NOTIFY. For mixed final LMTP replies of 250, 451 and 550, only the confirmed recipient may qualify for a success report. Verify the reported status and sole reporting responsibility with the same hop configured as a relay and as a final route.

#### Preventing routing loops back to the same instance

**Required before every SMTP delivery attempt.** After route selection, hook interventions, and target resolution, the outbound delivery checks the actual target endpoints for every open recipient before opening or reusing a connection. This also applies during retry, for fixed SMTP routes, and for directly set hook targets. Changes to host, port, or MX resolution require a new check. No route may lead back to own SMTP acceptance.

**Own endpoints.** The comparison includes the SMTP hostnames and IP addresses of the respective instance, their listeners with ports, as well as the public names, addresses, and ports of upstream load balancers that forward to this instance. A local IP alone does not block all services of the host. An explicitly permitted internal hub of another instance remains reachable if the specific endpoint clearly leads there. If the mapping is unclear, defer delivery.

**MX relaying without address rewriting.** Under [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1), the relay sorts MX records by ascending preference number. It finds the lowest number at which one of its own names or addresses appears. Discard that entire preference level, including other MX hosts of equal preference, and all numerically higher levels. Only more preferred MX hosts remain eligible. If a reliable self-MX exclusion alone leaves no candidates, the recipient is permanently undeliverable and the reporting obligations in section 5 apply. Otherwise, try eligible hosts in preference order. If all more preferred hosts are temporarily unreachable or a DNS failure prevents a reliable choice, apply `defer`. Excluded hosts remain ineligible.

The [Received limit in acceptance](#loop-detection-at-the-end-of-the-headers-on-a-public-mx) counts existing fields. The check in outbound delivery evaluates the next hop independently of this count.

**Implementation status (M10.1, December 22, 2026).** The deliver role knows the instance's inputs as host and port: `core.hostname` with each listener port, each listener address, `grpc.relay`, and the entries of `smtp.self_endpoints` for load balancers in front of them. A fixed next hop that names one is refused before any lookup, and every connection of a fixed, MX or gRPC route is checked at the address actually dialed, after name resolution and before the first packet; a listener on every address of the host covers the host's interface addresses. The recipients defer as `route.own_endpoint`, without an attempt at a peer, and the log carries an error, because only a changed route or name service helps. If a name leads to an own input and to another address, only the other one is used. Another port on the same address stays reachable. Load still refuses a literal next hop that is a listener. Tests: `TestOwnEndpoints`, `TestDialOwnEndpoint`, `TestMXPlan`.

#### Network boundaries and MX selection

**Destination guard.** For public SMTP routes, allow only public unicast destinations on the designated service port. Apply the same network boundary to MTA-STS HTTPS retrieval without redirects. Validate every literal and resolved address, including implicit MX, aliases, hook changes, new DNS answers and connection reuse. Normalize IPv4-mapped IPv6 before checking. Deny loopback, unspecified, private, shared, link-local, multicast, reserved and local infrastructure targets including metadata endpoints. Check the actual dial address and connect to that checked IP without a second name lookup. Preserve the independently verified hostname for DNS, SNI, TLS and policy evaluation. An egress firewall complements this check. Reject before opening a socket. An independently authorized local Unix socket does not undergo Internet address resolution. See [Postfix DNS filtering](https://www.postfix.org/postconf.5.html#smtp_dns_reply_filter) and [OWASP destination validation](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

Only an explicitly configured fixed internal TCP route with a verified peer may opt into its own narrow positive CIDR list through `routing.allowed_networks`. When set, constrain that route to those networks. Reject unbounded ranges, dynamic MX exceptions and invalid combinations at load time. Never transfer an exception to a changed destination, an STS fetch or a different route. Preserve self-loop checks. If no safe candidate remains solely because of network policy, defer and alert. A blocked STS fetch follows the existing cache and retrieval failure rules. **Implementation status (M12.1):** checked at the address actually dialed; an address outside the list costs no attempt, is logged as an error and defers as `route.outside_networks` (`TestAllowedNetworks`). Without a list, a fixed next hop is the operator's own statement of where the mail goes and may be private, such as a container's name: only the check against the instance's own endpoints applies then. The public address rule covers every destination that DNS, a message or a scanner decides. A scanner that chooses another next hop or an exchanger lookup leaves the route's list behind and is held to public addresses (`TestOverrideKeeps`, `TestDirectRoute`). A reused connection to a fixed next hop keeps the peer that was checked when it was opened; it ends with its configuration, its idle time or its number of messages.

**Outbound TLS floor.** Require at least TLS 1.2 for negotiated outbound TLS and prefer 1.3, following [RFC 9325 §3.1](https://www.rfc-editor.org/rfc/rfc9325.html#section-3.1). The operator can raise the minimum, which then also holds where DANE or MTA-STS decides (`TestCandidateFloor`). A TLS version alone proves no peer identity. Preserve opportunistic Internet SMTP where permitted and every mandatory encryption, identity, DANE, STS, REQUIRETLS and relay AUTH constraint. Never downgrade a failed TLS negotiation to plaintext to evade the floor. Try another eligible host under the same security requirements or defer. A peer that does not advertise STARTTLS remains eligible only where the effective policy permits cleartext.

**MX ordering and budgets.** Evaluate self-MX exclusion on the complete relevant preference set before truncation. Within each remaining preference level randomize equally eligible hosts when no other reason favors one, as required by [RFC 5321 §5.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1). Keep IPv6 then IPv4 per host. Do not reshuffle the stored route or source IP. Bound distinct eligible addresses and SMTP sessions per delivery pass across all candidates, including failed connection attempts in the address budget. Configure both caps to allow at least two candidates when available. Count an existing session selected for reuse once per pass. Budget exhaustion with untried candidates is temporary. Do not bypass an untried preferred host to use a worse preference or repeat a completed or uncertain transfer. See [MX budgets](https://www.postfix.org/postconf.5.html#smtp_mx_address_limit).

**Target outage control.** The queue manager tracks consecutive connection or handshake failures by logical queue, bound route, source identity, target host, port and security profile. On threshold, pause that endpoint for a finite interval. Try other eligible hosts under normal MX and TLS rules. Admit a bounded number of ordinary due deliveries as probes after expiry using atomic leases across workers. A successful connection with the required handshake clears the pause. Reclaim expired probe leases after a worker crash. If the table is full, evict only inactive entries and temporarily limit new destinations without evicting live pauses. A failed probe renews it. Retire stale idle records and bound the table. Do not cache a recipient rejection, local bind error, DNS outage or an uncertain final reply as a dead host. Do not share a pause across unrelated routes. See [Postfix destination feedback](https://www.postfix.org/postconf.5.html#default_destination_concurrency_failed_cohort_limit).

An actual failed attempt follows normal retry rules. Skipping a paused endpoint alone consumes no attempt, RCPT budget or successful scheduling allocation. If all endpoints are paused, preserve due time and wait until the earliest eligible reopening, never before the recipient is due. Queue age still advances outside Hold. Continue dispatching other targets. Explain the pause and next eligible time in the CLI. Count admission denials, blocked destinations, pauses and probes with bounded reason labels. Never label metrics with raw IPs, domains or addresses.

**Implementation status (M12.1, December 23, 2026).** The queue manager pauses the route of a fixed next hop (M2.4). Mail exchangers are paused by deliver, per route, exchanger name, address and TLS demands, with the same `smtp.target_outage` settings, because the queue does not know them. Each deliver process keeps its own table, a deliberate deviation from pauses shared by all workers: the table is a protection, not a promise, and sharing it would put a write into every failed connection. A restart opens exchangers early. While running pauses fill the table, exchangers without an entry are tried only `smtp.max_probes` at a time. When every exchanger of a domain is paused, the recipient waits as `mx.paused` until the first one opens, without an attempt. Tests: `TestExchangerOutage`, `TestExchangers`.

**Tests.** Use controlled DNS, a seeded random source and a simulated clock. Cover equal MX preference distribution, backup-MX pruning, dual-stack fallback, address and session exhaustion, public-to-private DNS changes, mapped IPv6, a forbidden STS fetch, a permitted internal route and a hook trying to inherit its exception. Test obsolete TLS, required peer verification and an unavailable preferred MX. With concurrent workers and many queued recipients at a failed target, check the probe bound, expiry, recovery, unrelated delivery and a single mailbox rejection. Verify no early retry or extra RCPT charge.

#### Outbound SMTP with EHLO names and source addresses

**Confirmed configuration.** The instance defines the EHLO name and the binding of the local source address per IP family with `smtp.ehlo_name`, `smtp.bind_ipv4`, and `smtp.bind_ipv6`. An SMTP route can override each field individually. Missing fields inherit the instance value even if the route only specifies one address family.

```yaml
routing.routes:
  internet-mx:
    routing.transport: smtp
    smtp.next_hop: mx
  hub-west:
    routing.transport: smtp
    smtp.next_hop: "hub-west.example.net:25"
    smtp.ehlo_name: west.example.org
    smtp.bind_ipv4: "192.0.2.20"
    smtp.bind_ipv6: disabled
core.instances:
  egress:
    smtp.ehlo_name: mail.example.org
    smtp.bind_ipv4: "192.0.2.10"
    smtp.bind_ipv6: "2001:db8::10"
```

Without a binding specification, `auto` applies per family. The operating system selects the source address. An explicit `auto` on the route lifts an inherited binding of this family. Alternatively, a specific local address of the appropriate family or `disabled` is permissible. If both families are disabled after inheritance, activation fails during loading. If a required binding fails, the client may not start an unbound replacement attempt for this family. In the example, `internet-mx` inherits the EHLO name and both addresses. `hub-west` uses exclusively its own IPv4 address and its own EHLO name.

**Connection establishment.** The MX order takes precedence. For each destination host, determine the usable and permissible families. If only one is available, use this directly. In the case of dual-stack, try IPv6 first. If connection establishment fails, permissible IPv4 of the same host follows before the next MX. There is no preference switch for this. Check every candidate for routing loops back to this instance and enforce the applicable transport policy. An SMTP rejection or an uncertain handoff does not trigger a new delivery attempt via the other IP family. The respective status and clarification rules from section 5 apply.

**Implementation status (M3.4, complete with deviations, December 20, 2026).** Routes with `smtp.next_hop: mx` resolve through a trusted validating resolver (`dns.profiles`, DNS over TLS or a loopback resolver; the AD bit and RFC 8914 DNSSEC errors decide secure, insecure and bogus) within one budget per domain. The queue leases one recipient domain per mx lease, and deliver defers any other domain in a lease. Candidates follow MX preference with ties shuffled, the own exchanger's level and every worse one pruned by host name and by address before any limit, IPv6 before IPv4 per host, duplicates removed and only public unicast addresses dialed. A failure before MAIL (connection, greeting, EHLO, STARTTLS, handshake) moves to the next address within `smtp.mx_limits`; after MAIL the result stands. Exchanger failures never count against the route's own outage key. Outbound STARTTLS follows `smtp.tls_policy` with the TLS 1.2 floor and never falls back to cleartext after a failed negotiation. DANE (RFC 7672) applies per exchanger: TLSA at the CNAME-expanded and then the original MX host name, only after a secure MX and address answer, DANE-EE and DANE-TA verified by `internal/dane`, unusable-only sets requiring encryption, failed lookups skipping the candidate and mismatches moving to the next one; `smtp.tls_policy: dane_only` delivers only to authenticated exchangers. MTA-STS (RFC 8461) applies under an enforced policy to exchangers that DANE does not authenticate: outside the `mx` patterns they are skipped, inside they need STARTTLS and a PKIX certificate for their name; policies are fetched over HTTPS through the trusted resolver and the destination guard and cached until `max_age`, since M5.1 also in `smtp.sts_state_directory` per resolver profile so a restart keeps the policies in force (release gate 18), and since M12.3 alternatively in a shared PostgreSQL table. REQUIRETLS (RFC 8689) is advertised and accepted only inside TLS, kept with the job, and honored outbound only towards next hops with an authenticated binding that advertise it after TLS, else 5.7.30. EHLO names and per-family source bindings apply per route with instance inheritance; a failed bind never falls back to an unbound connection. Each recipient keeps the egress identity of its first lease and waits when its route's identity changes. With a reporting organization, deliver records RFC 8460 findings per TLS session and per policy decision, testing-mode MTA-STS included, aggregates them per UTC day and hands bounded batches idempotently to the reporting service. `switchpost-tlsrpt` authenticates each source by its client certificate and organization membership, journals batch and deduplication record together before acknowledging, fixes each policy domain's day after a follow-up under a stable report ID and sends the RFC 8460 report to every https target with retries for the retry window. Local egress budgets count every RCPT sent per source address and per source address and recipient domain in durable, exclusively owned counters; a recipient without room waits without an attempt. `smtp.route_selection` chooses the route of an unbound recipient before its first attempt from static transport maps (Postfix transport(5) key order), conditions on the envelope sender and recipient domain, and outbound hook registrations granted `/envelope/to/*/route/name`, in the configured order; the walk before the first hook entry runs before the route stage, so a scanner sees the decided route and may only name one for an open recipient. A different choice binds the recipient to that route and makes it due there without an attempt; every other result binds it to its current route, and the queue never replaces a bound route. Automatic copies and final delivery routes are not selected. Lua bindings at `inbound.end_of_message` may set the outbound sender (the received one stays the report target) and add recipients; receive resolves the changed envelope again (static MAIL rules with sender authorization, static relay and RCPT rules, canonical rewriting, aliases, the recipient directory, recomputed bcc copies and the final recipient limit) before cleanup sees it, and a refusal defers; Milter filters (`CHGFROM`, `ADDRCPT`) and data-stage MTA hooks (`/envelope/from/address`, `/envelope/to/*`) take the same path. Final delivery routes take part with `smtp.final_recipients` (M5.3). Built since: `TLS-Required: No` and the REQUIRETLS bounce rules (M4.3), Lua route selection (M4.4), dynamic and sender-keyed transport maps (M5), shared inbound quotas (M8), connection reuse (M11.2), sender routes, route groups, the route preview, the durable STS cache, TLSA and STS evidence, TLS reports by mail and a replicated reporting service, `verify` on mx routes, outage keys per exchanger and a resolver cache (M12), direct route fields from a scanner (M14.3) and the removal of accepted recipients at `cleanup.before_queue`. A Lua binding there cannot add a recipient or change the reverse-path: those take the path at `inbound.end_of_message`, where they are resolved and authorized.

**Listener switch (M5, December 22, 2026).** `smtpd.offer_requiretls: false` withholds REQUIRETLS on one listener, for recipients behind a final hop that cannot meet it (LMTP without verified TLS). This listener then cannot take such a message: a conforming sender that must keep REQUIRETLS does not downgrade (RFC 8689 §4.2.1); it tries the remaining mail exchangers and fails the message itself (5.7.30, as SwitchPost's own client does) only when none qualifies, or defers while one is unreachable. The decision stays with the sending MTA before any acceptance, instead of a 5.7.10 after it. Messages without the requirement are unaffected. Default is to offer it.

#### Weighted route groups and limits per source IP

**Confirmed decision.** The queue manager binds each recipient job uniquely to a route and the explicitly specified outbound IP. Each egress instance is responsible for the local outbound delivery rates of its exclusive public IPs. The following YAML shows an example for direct MX delivery. Each individual route maintains exactly one logical next hop. The group refers to such routes. The example assumes that the bound addresses are simultaneously the externally visible IPs.

```yaml
routing.routes:
  etabliert:
    routing.transport: smtp
    smtp.next_hop: mx
    smtp.bind_ipv4: "192.0.2.10"
    smtp.bind_ipv6: disabled
  neu:
    routing.transport: smtp
    smtp.next_hop: mx
    smtp.bind_ipv4: "192.0.2.11"
    smtp.bind_ipv6: disabled
core.instances:
  egress:
    smtp.route_groups:
      standardversand:
        smtp.members:
          - smtp.route_ref: etabliert
            smtp.weight: 95
          - smtp.route_ref: neu
            smtp.weight: 5
    smtp.sender_routes:
      - smtp.empty_envelope_sender: true
        smtp.route_ref: etabliert
      - smtp.sender_domain: neuer-kunde.example
        smtp.route_ref: etabliert
      - smtp.route_group_ref: standardversand
    smtp.rate_state_directory: "/var/lib/switchpost/egress/rates"
    smtp.source_ip_limits:
      "192.0.2.11":
        smtp.window: 1h
        smtp.max_recipient_attempts: 50
```

**Confirmed sender selection.** For Internet delivery eligible for distribution, evaluate `smtp.sender_routes` in order. The first matching rule wins. The optional `smtp.empty_envelope_sender: true` rule matches the effective `MAIL FROM:<>` regardless of origin. A null reverse-path does not identify a locally generated DSN. For a non-null reverse-path, `smtp.sender_domain` compares only the effective envelope sender domain. Neither rule consults the From header.

In this example, a null reverse-path and a sender at `neuer-kunde.example` both select `etabliert`. Other eligible senders use `standardversand`. Without the null rule, a null reverse-path follows the normal selection path, reaching the catch-all group here. No route name receives implicit preference.

Specific destination routes, such as a designated internal hub, retain precedence. Honor the configured transport map and route hook order in `smtp.route_selection`. A concrete selection by either takes precedence over sender rules. Mandatory checks, TLS and [loop protection](#preventing-routing-loops-back-to-the-same-instance) apply to every member. A retry retains the stored route and egress identity even if the sender rules have changed.

**Weights and local delivery rates.** The weights 95 and 5 specify target shares of eligible recipients on their first delivery attempt. These shares are independent of grouping by message or connection and of the [3:1 allocation of delivery slots](#delivery-slots-and-overload-control). In the YAML example, `smtp.source_ip_limits` caps traffic from `192.0.2.11` locally at a total of 50 recipient attempts per hour. The operator may also limit the rate per source IP and destination domain. Before sending, the responsible egress instance atomically checks and reserves all applicable local budgets across its workers. This also applies to fixed routes and egress paths selected by hooks.

**Operating model.** The target deployment consists of 100 independent egress instances, each with exclusive, stable public source IPs. Each maintains its own durable rate counters. There is no fleet-wide synchronization of outbound rate counters. In a separate example with one IP per instance and 50 recipient attempts per destination domain per hour, 100 × 50 yields a theoretical 5,000 attempts per hour for the same domain. This is a planning estimate without a guaranteed aggregate quota. Uneven distribution, inactive egress instances and other limits affect throughput. Operators compare actual rates per egress with local limits in the [combined Prometheus and Grafana view](docs/telemetry.md#tuning-outbound-rates-manually) and tune the limits manually based on total load. Local waits, remote SMTP 4xx replies and missing observations remain distinguishable. Delivery runs independently of monitoring. There is no automatic quota adjustment.

**Exclusive handover.** Before the first outbound delivery by a replacement pod, the previous owner must demonstrably be prevented from further sending. Only after exclusive takeover of the same public IP and the associated permanent counter state including running time windows and open reservations may the replacement send. In cases of unclear ownership or missing state, the outbound location waits. Neither a new pod nor a reload opens a fresh budget. A dedicated [Kubernetes service](https://kubernetes.io/docs/concepts/services-networking/service/) alone does not guarantee a public source IP for outbound SMTP connections. The network configuration must ensure the mapping and the operator must verify it at an external peer.

**Scope.** Shared recipient reservations and concurrency limits per logical queue, recipient domain, and next hop remain effective across all workers of this queue. A queue reservation does not grant sending rights for a foreign IP. The [inbound quotas](#sliding-window-rate-limits-for-inbound-mail-and-submission) remain shared per instance across their listeners and pods.

**Required stable mapping.** The queue manager selects once per recipient job before the first attempt. Only as long as the job is unbound may it fail over to another permissible group member with free capacity if the IP budget is exhausted. A fixed assignment waits. Before the first handoff, the queue manager durably stores the selected logical route and the explicitly defined egress identity including the specific source address and EHLO requirement with the job. The selection reason and configuration state remain traceable. New weights only apply to jobs that are not yet bound.

During retry, pod change, and reload, the stored route and the defined outbound IP remain preserved. Even a profile with the same name but a different source address must not silently change the binding. If the bound path is temporarily unusable or its budget is exhausted, the job waits. The CLI displays the binding, the reason for waiting, and, if known, the next possible time. If a final response is missing, a regular queue retry with the same binding follows after the current attempt.

Re-evaluate the route before every attempt. For bound jobs, transport maps and route hooks must not replace the stored assignment. The instance restricts write permissions for these jobs accordingly. If a mandatory requirement conflicts with the binding, the job waits with a recorded reason. Do not pin remote MX hosts. Recheck DNS, loop prevention and TLS requirements. With `auto` or NAT, the recorded local choice alone does not establish a particular public source IP.

**Confirmed responsibility for NAT and `auto`.** Operators must ensure a stable, exclusive mapping to the public source IP and verify the address observed by an external peer. SwitchPost neither discovers the public IP nor provides a separate configuration setting for it. Local rate limits, durable route bindings and exclusive handover of the IP and counter state still apply.

**Operator inputs.** Require positive integer member weights and explicit finite limits on every enabled rate profile. The 95/5 split is illustrative. For an eligible unbound job, use a stable hash of instance, queue ID, recipient ID and group generation to select an interval in the cumulative weight total. Exclude ineligible members before selection. Persist the winner, never the transient hash as a substitute for the binding. Use explicit sender rules only. No history-based reassignment or automatic detection of new customers.

**Sender selection tests.** Use both an inbound message and a locally generated DSN with a null reverse-path. Expect `etabliert` with the first rule and selection through `standardversand` without it. Check the recorded selection reason because the group can also choose `etabliert`. Swap `neuer-kunde.example` between the envelope sender and the From header and verify that only the envelope domain matches. Test a specific destination, both map and hook orders, and a retry after removing the `smtp.empty_envelope_sender` rule. The binding must survive the reload.

**Acceptance of binding and budget check.** For free budgets over many time windows, measure the shares per recipient and evaluate the fixed customer domain separately. For 49 out of 50 consumed slots, let two local workers of the owner compete for the last slot. Only one may receive it. For the order not yet bound, check the selection of `etabliert`. An order already bound to `neu` waits with a visible reason. During retry, change the pod and reverse the weights via reload. The route and the defined outbound IP must remain even in the case of a competing route selection via map or hook. Only unbound orders use the changed weights. Consider an MX change and a stricter TLS requirement despite binding. Trigger a pod change in the middle of the time window for 49 out of 50. As long as the old pod can send or the counter value is missing, the replacement must remain blocked. After exclusive takeover, exactly one slot may remain. The external peer must see the same IP. For 100 independent outbound deliveries, exhaust a local domain rate and check the free rates of the remaining outbound deliveries as well as the aggregated measured values. Test the common domain parallelism within a queue separately. Test both sequences of map and hook. Reject unknown members, empty groups, non-positive weights, and simultaneously set route and group references during loading.

**Implementation status (M12.1, December 23, 2026).** `smtp.route_groups` and `smtp.sender_routes` are built as described, for recipients on the relay host that route selection left there. Deliver chooses before the first attempt and stores the route with the recipient. The hash covers the instance, the queue ID, the recipient's position and the group's members with their weights. A member is left out while the queue pauses its route or its source has no budget for the recipient's domain; when none is left, the recipient takes its share of all members and waits there. A bound recipient never moves, so a member that fails after the choice keeps the recipients it has. Deliver logs the rule, the group, the route and the members left out, and `route preview` with the queue ID, the recipient's position and the members left out repeats the choice under the same group. Tests: `TestSenderRoutes`, `TestRouteGroup`, `TestRouteGroupPaused`, `TestPreviewSenderRoutes`.

#### Local delivery rates per source IP and recipient domain

**Required.** In addition to the total limit of the exclusive outbound IP, a separate local budget applies to each configured combination of this IP and final recipient domain. The domain of the effective envelope recipient after expansion and rewriting is decisive. Two domains behind the same MX or hub count separately. Even with the same profile, each combination leads to its own counters. Only the profile values are defined globally. Synchronization of outbound delivery rates between egress instances is omitted.

**Proposed syntax.** Routes use the same `smtp.bind_ipv4` and `smtp.bind_ipv6` fields as instances. The example shows the domain rules. The overall IP limit is set separately via `smtp.source_ip_limits`.

```yaml
smtp.rate_limits:
  standard:
    smtp.windows:
      - smtp.window: 1m
        smtp.max_recipient_attempts: 100
  langsam:
    smtp.windows:
      - smtp.window: 1m
        smtp.max_recipient_attempts: 10

routing.routes:
  internet:
    routing.transport: smtp
    smtp.next_hop: mx
    smtp.bind_ipv4: "192.0.2.10"
    smtp.bind_ipv6: disabled
    smtp.destination_limit_map_ref: zielprofile
    smtp.default_destination_limit_ref: standard
core.instances:
  egress:
    smtp.rate_state_directory: "/var/lib/switchpost/egress/rates"
    lookup.maps:
      zielprofile:
        lookup.type: static
        lookup.entries:
          partner.example: langsam
    routing.defaults:
      routing.relayhost_ref: internet
```

**Profile selection.** The route refers to a map of the same instance. Its hit names a profile in `smtp.rate_limits`. Only a genuine miss selects the default profile. Unknown static references prevent activation. In the case of a technical lookup error or an invalid dynamic result, temporarily defer the affected recipients and indicate the error. A profile change does not reset running counters.

**Counting outbound SMTP commands.** This budget applies only to external delivery by the egress instance. A limit belongs to a source address and to a route: an internal SMTP handoff uses a route without `smtp.default_destination_limit_ref` and `smtp.destination_limit_map_ref` from an address without `smtp.source_ip_limits`. Separate limits apply to the [internal handoff](#idle-time-and-overload-during-internal-handoff). Each `RCPT TO` sent externally counts once in every applicable window of both limits, including on 4xx, 5xx, missing replies and each retry. Before sending, atomically reserve the permitted subset locally against the overall IP budget and the affected IP/domain pairs. Account for each command separately with PIPELINING. Release capacity in both budgets for commands known not to have been sent. If the write outcome is uncertain, conservatively count those commands. A connection failure before any RCPT consumes no recipient budget. This accounting does not affect the handling of the transport error itself.

**Waiting.** When the rate limit is exhausted, the bound job waits until the next available time. Local waiting counts neither as an error nor as a delivery attempt and does not trigger a retry backoff. Do not occupy an outbound delivery slot during the waiting time. Let other executable targets proceed. The [inbound quotas](#sliding-window-rate-limits-for-inbound-mail-and-submission) remain unchanged.

**Acceptance tests.**

- For empty minute windows and at least 50 free IP slots for 25 recipients at `partner.example` and 40 at `shop.example`, allow exactly 10 and 40 respectively. The remaining 15 partner recipients wait without increasing the attempt counters. If there are only 49 free IP slots, a maximum of 49 commands may go out in total. Check two domains with the same default profile against separate counters.
- Reserve four commands. Send two in full, leave the third write uncertain and verify that the fourth was never written. Count three against both budgets. Neither a 451 nor a 550 refunds capacity. Sending RCPT again later consumes another slot. If the connection drops before the first RCPT, release all four reservations.
- Test a genuine miss, timeout and unknown profile separately. Only a miss selects `standard`. Preserve consumed and uncertain amounts in the active window when ownership changes.

### Transport and protocol exchange

SwitchPost implements its own SMTP client for MX and relay delivery and its own LMTP client for downstream delivery services. They share scheduling and result storage. The [LMTP client defined by RFC 2033](https://www.rfc-editor.org/rfc/rfc2033.html) uses LHLO and expects one final reply per accepted RCPT, in order, after the end of the data. If it receives 250 followed by 452, defer only the second recipient. If the reply sequence breaks off, only handoffs still awaiting replies are uncertain. Use LMTP as the initial ShardPost delivery interface. Enable final-delivery reporting only after the actual backend passes the durability and header ownership tests in section 9.

A route describes transport, next hop, source address, EHLO name, TLS requirements, and if applicable, an allowed relay profile. The outbound delivery service only aggregates recipients if instance, route, security profile, reverse-path, and required content variant match.

| Phase | Intervention possibility | Behavior in case of limits or errors |
|---|---|---|
| Due time and route | Send directly via MX, via a relay, or to a local transport based on instance, sender, recipient, domain, or previous history | Block loops, invalid destinations, and unknown specified profiles |
| DNS and destination selection | Respect MX preferences, identify permitted addresses and fallback destinations | Defer on transient DNS errors. Check resolved addresses against the network allowlist as well |
| Connection and greeting | Control source IP, concurrency, time limits, and reuse of a connection | In case of connection errors, only attempt equivalently secured alternatives |
| EHLO and TLS | Check capabilities, negotiate TLS, and send EHLO again after STARTTLS | No plaintext delivery if TLS obligation is violated |
| Outbound SMTP AUTH | If configured, authenticate the service account after verifying the relay host over TLS | On failure, defer and notify the operator before sending any MAIL command |
| Before MAIL FROM | Determine final group and reverse-path, generate content variant, sign last | Limit changes to this transaction |
| MAIL FROM and RCPT TO | Evaluate replies per command and defer or complete individual recipients | MAIL errors affect the group, RCPT errors only the corresponding recipient |
| DATA and final response | Transfer only for accepted recipients, wait for definitive response | The last SMTP response applies jointly for the remaining recipients |
| After the attempt | Save result, throttle destination, determine next scheduled time or report | A failed observer must not trigger outbound delivery of confirmed messages again |

#### Outbound SMTP AUTH for a fixed relay host

**Confirmed.** Authentication is optional for a fixed SMTP relay host. Without `smtp.auth`, SwitchPost never issues AUTH, even if the relay offers it. With the block present, the route requires exactly one service account and successful authentication before MAIL FROM. The provider verifies this account independently of inbound submission authentication.

```yaml
routing.routes:
  provider:
    routing.transport: smtp
    smtp.next_hop: "smtp.provider.example:587"
    smtp.tls_policy: verify
    smtp.auth:
      smtp.mechanism: plain
      smtp.username: "versand@example.org"
      smtp.password: "${file:/run/secrets/provider-password}"
routing.defaults:
  routing.relayhost_ref: provider
```

**Credential boundary.** Reject missing or empty credentials, unreadable secret files, MX targets and configurations without mandatory TLS server identity verification at load time. An invalid reload leaves the last valid configuration active. Bind credentials to the configured route, hostname and port. Never forward them to an MX or a changed destination, even if a hook selected it or the IP address matches. Reuse an authenticated connection only for the same verified endpoint, service identity and compatible credential generation. Never reuse it for a route without authentication.

On port 587, issue EHLO, negotiate [STARTTLS](https://www.rfc-editor.org/rfc/rfc3207.html#section-4), verify the certificate chain and hostname, then issue EHLO again. Use [SMTP AUTH](https://www.rfc-editor.org/rfc/rfc4954.html#section-4) only if the protected session advertises the configured mechanism. In the example, [PLAIN](https://www.rfc-editor.org/rfc/rfc4616.html#section-5) runs exclusively inside the verified TLS channel.

**Failure handling.** On a runtime failure, defer the affected jobs under normal queue limits and notify the operator. This includes missing STARTTLS, certificate mismatch, missing AUTH or mechanism, timeout and [535 invalid credentials](https://www.rfc-editor.org/rfc/rfc4954.html#section-6). A 535 rejects the service login and does not establish a permanent recipient failure. Close the failed session. Never retry anonymously, downgrade TLS, substitute another mechanism or switch to another route as a fallback. Record the route, failure stage and safe status code. Keep secrets, AUTH payloads and credential-bearing diagnostics out of logs, traces and alerts.

**Implementation status (M4.4 WP-3b, December 21, 2026).** `smtp.auth` with `smtp.mechanism: plain` is implemented. Load checks refuse an incomplete block, mx, Unix-socket and LMTP next hops and any policy other than `verify`; deliver reads the password file at every activation, so a rotated password takes effect at the next reload and an unreadable file keeps the last generation. An explicitly empty block is refused like an incomplete one. The client logs in only when the TLS session has a verified certificate chain, whatever its caller configured, with the mechanism of the second EHLO; it sends the initial response while the AUTH line stays within 512 octets and otherwise answers an empty challenge (RFC 4954 §4), and deliver refuses an account whose response line would exceed 12,286 octets. It writes the credentials only on the AUTH lines and defers every failure, an unexpected challenge and a timeout included, as `smtp.auth`; a TLS failure keeps its `tls.<kind>` reason. Deliver warns `outbound session failed before the service login completed` once per attempt with the route, the stage (`auth` or `tls.<kind>`) and the code; `ClientAuth` is redacted in text, `%#v`, structured logs and JSON (`TestClientAuth`, `TestClientAuthLineLimit`, `TestRelayAuth`, `TestRelayAuthFailures`, `TestRouteAuthSecret`, `TestAuthWarnOnce`). Credentials are bound to the route: `Auth` and the next hop come from the same route of one generation, route selection moves a recipient to another lease of another route, and mx routes never carry credentials. `smtp.auth` is neutral for outage control, as "defer under normal queue limits" says, so refused credentials are tried again by each due recipient at its retry pace; a provider that locks accounts after failures needs the route paused by hand until outage control per credential exists (M4.5 alerts). An authenticated session is reused only within the same route, configuration and origin view (M11.2), so never after its credentials changed. Not covered by a test: a destination changed by route selection and an MX on the relay's address (both judged by reading), a reload with an unreadable password file (shared with every protected file at activation), and other mechanisms.

**Acceptance tests.** Verify the command order at the test relay with and without the block. Reject an absent password at load time. Simulate a bad certificate, a mechanism offered only before TLS, a timeout and a 535. Check for deferral and an operator alert without MAIL, fallback or secret disclosure. Change the destination through a hook, try an MX on the same IP and reuse a connection after credential rotation. Verify that neither credentials nor authenticated session state cross the intended boundary.

#### Reusing outbound SMTP connections

**Confirmed.** The SMTP client decides after each transaction before `QUIT` whether to continue working on the same connection. With `smtp.enabled: false`, it ends the session after each transaction. With activated reuse, `smtp.max_transactions` limits the number of transactions per connection. 50 is an example value. The setting applies per route.

```yaml
routing.routes:
  internet:
    routing.transport: smtp
    smtp.next_hop: mx
    smtp.connection_reuse:
      smtp.enabled: true
      smtp.max_transactions: 50
      smtp.idle_timeout: 0s
core.instances:
  egress:
    routing.defaults:
      routing.relayhost_ref: internet
```

**Internet egress.** `smtp.idle_timeout: 0s` is the default for public MX destinations. The explicitly allowed zero means no idle wait time. Only a compatible subsequent job that is already immediately ready for outbound delivery may take over the connection. The [slot allocation](#delivery-slots-and-overload-control) remains decisive. If suitable work is missing or the client would have to wait for a [local rate budget](#local-delivery-rates-per-source-ip-and-recipient-domain), it sends `QUIT` immediately in an intact session.

**Internal SMTP handoff.** For an internal route from submission to egress, the operator can explicitly set a short, positive, and finite idle time. For the [SMTP relay host egress-ost](#relay-hosts-for-grpc-and-smtp), suitable work may arrive for up to two seconds after the end of a transaction. Unsuitable jobs do not extend the period. The waiting connection occupies no active delivery slot and holds no recipient job in reserve. If resources are needed for other destinations, the client may close them earlier.

**Before every reuse** the instance, target host and port, actual peer, bound outbound IP, EHLO identity, TLS specifications and credentials, authentication state and identity as well as required extensions must match the new job. A matching target IP alone is not sufficient. All pending responses must be evaluated and the session must be ready for a new MAIL. A disrupted or unclear session is excluded. The smaller limit from local positive `smtp.max_transactions` and potentially offered [MAILMAX according to RFC 9422 §4.1](https://www.rfc-editor.org/rfc/rfc9422.html#section-4.1) applies. Every sent `MAIL FROM` counts even in case of rejection. An RSET does not reset the counter.

**Connection end.** Upon reaching the limit, expired wait time or disabled reuse, terminate the intact session in an orderly manner. Any possibility of reuse ends with the sending of [QUIT according to RFC 5321 §4.1.1.10](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.10). Wait for the 221 response within its own finite period and then close. This separate response period also applies even with `0s` idle time. A missing 221 after confirmed message acceptance does not trigger a retry. A missing final response to the message itself remains an uncertain handoff case.

**Test cases with scriptable SMTP peer.**

- At the public MX, process two transactions over the same connection if the subsequent work matches immediately. Without subsequent work, when the rate is exhausted and reuse is disabled, expect QUIT immediately. Insert a new job between QUIT and 221. It requires a different connection. Omit 221 after confirmed acceptance and prove exactly one delivery.
- Internally with a simulated clock, use the same session after one second, reconnect after two seconds. During the wait time, serve another target also with only one outbound delivery slot. Reject negative idle times and non-positive transaction limits during loading.
- With local 50 and MAILMAX=2, terminate after one rejected and one successful MAIL. Check the opposite boundary case with local two and higher or missing MAILMAX. Make target, source IP, EHLO, TLS policy and AUTH identity individually incompatible and exclude reuse in each case.

**Implementation status (M11.2, December 22, 2026).** Built as described. Deliver keeps the connection of a slot for the slot's next lease (`0s`) or in a pool of the process for the idle time, and compares the configuration generation, route, next hop, exchanger and TLS demands before it reuses one. RSET precedes every further MAIL. The queue leases as before and gives no preference to work for an open connection, so with `0s` a mixed queue reuses less. Tests: `TestSessionReuse`, `TestSessionStale`, `TestSessionReuseTLS`, `TestConnectionReuse`, `TestConnectionReuseIdle`, `TestConnectionReuseMX`, `TestLinkKey`, `TestStartInterval`.

### Optional internal handoff over gRPC and Protobuf

Between own SwitchPost instances with **separate logical queues**, gRPC with Protobuf is intended as an optional transport, for example from Ingress or Submission via a hub to Egress. With a shared queue, reservation of the existing recipient job by an authorized worker is sufficient. An additional transmission and a second queue ID are then omitted. SMTP remains available internally as well and is the standard for external servers. Higher throughput and shorter handoff times are measurement goals.

**Handoff contract.** A versioned Protobuf service transmits the message with the recipient decisions and a common final response. A handoff ID can correlate the attempts of this logical hop. Transport attempts each have their own attempt ID. The metadata contains the source and destination queue, source session, source queue ID, source submission path, declared original origin, message type, for own reports the reference to the original, reverse-path, stable recipient identifiers, original and effective addresses, DSN parameters, visibility, TLS requirements, original acceptance time, remaining delivery budget per recipient with reference time, hop history as well as length and checksum of the outbound delivery version. Unknown required contract features prevent acceptance before the commit.

**Trust boundary.** Both services authenticate each other, for example using [gRPC with mTLS](https://grpc.io/docs/guides/auth/). The destination instance checks which operations and destinations the authenticated service may use for each source queue. User, client and policy metadata document provenance. They confer no local AUTH, relay or administrative privileges. The destination applies its own rules and enforces existing safeguards. Only an authenticated internal peer explicitly authorized to pass on provenance may assert a verified origin. The destination records verified details with the local queue job. Without verified provenance the message is not trusted as system-generated. The original submission path remains part of the record. A queue ID supplied by the source remains an external reference. Only the destination queue manager may publish a local job.

**Data stream.** After the metadata check, the source sends the unchanged mail bytes of the respective outbound delivery variant in limited blocks. Finite limits apply to block size, total scope, parallel streams, buffers, and deadlines. [Flow control](https://grpc.io/docs/guides/flow-control/) limits the supply for slow recipients. The target checks completeness and checksum before the release. A successful write call or gRPC transport status alone does not prove acceptance.

**Common acceptance semantics for SMTP and gRPC.** The target first decides on admission per recipient. A temporarily rejected address remains open at the source, a permanently rejected address is treated according to its DSN rules. Without admitted recipients, there is no acceptance. For all admitted recipients of a transaction, **a single final outcome** applies subsequently as per SMTP DATA. The preliminary admission of individual recipients does not yet confirm queue acceptance.

- **Confirmed.** Only after durable, atomic acceptance of content, envelope, and all admitted recipients into the target queue may the target respond positively. From the commit onwards, it bears the further delivery and DSN responsibility for this copy. The source closes these recipients after locally secured positive final response. A submission already confirmed receives no subsequent SMTP error.
- **Confirmed failure.** In the event of a temporary error, send a definitive temporary rejection only if later release of that copy is also ruled out. The source retains the affected recipients for the regular queue retry. The destination must neither deliver the rejected copy nor generate a DSN for it.
- **Uncertain local commit.** The destination resolves the publication state idempotently with its QueueStore using the same local acceptance ID, even after a restart. If the outcome is still uncertain at the deadline, end the exchange without an application-level decision. Cancelling an RPC does not prove that the write was cancelled. [Local recovery](#proposed-handling-of-an-uncertain-inbound-commit) is still required.
- **Missing final reply.** In the event of cancellation or [expired RPC deadline](https://grpc.io/docs/guides/status-codes/) without a clear final result, the source keeps the affected recipients open as uncertain. Recipients already safely excluded remain excluded. After the end of the current attempt, a regular queue retry follows with a new attempt ID under the existing deadlines and limits. No parallel retries, no automatic transport switch, and no immediate retry by the RPC library.

**Deliberate limit.** If the egress crashes after the commit but before its response, it can deliver its copy after recovery. The subsequent attempt by the source can generate another copy. The duplicate delivery risk applies to both transports. There is no mandatory subsequent status query and no long-term acceptance record at the relay host. Correlation via queue and attempt IDs does not guarantee cross-transport deduplication.

**Implementation status (M4.4 WP-2, December 20, 2026).** The common acceptance semantics are qualified on the SMTP path: a lost final reply after the terminator marks the recipients as a possible handoff and is never resent at once (`TestNoReplyAfterTerminator`, `TestRiskAndShutdownBudget`), a lease that expires with the handoff possible stays uncertain and is retried only after the lease (store contract `expireUncertain` on the file store and PostgreSQL), a renewal lost before the risk and a stale report after it are fenced (`TestRenewalLostBeforeRisk`, `TestStaleReportAfterRisk`, `TestTwoDeliverProcesses`), a lost publication reply at the receiving side resolves by acceptance ID (`TestLostPublishReply`, `TestCommitOnLostConnection`), crashes under load keep every recipient's outcome (`TestCrashRecoveryUnderLoad`), and the ShardPost submission path counts a lost final reply as unknown with exactly one job (`TestShardPostSubmission`).

**Implementation status (M8.1, December 22, 2026).** The gRPC handoff is implemented and stays optional; SMTP is the default between instances and the only path to external servers. A route with `routing.transport: grpc` names the endpoint, the instance behind it and one login method; the receiving instance opens `grpc.relay`. The contract is `internal/relay/proto/switchpost/relay/v1/relay.proto`: one stream per handoff with the envelope, the admission per recipient, the content in blocks of at most 64 KiB with length and SHA-256, and one final reply.

- **Receiving side.** The receive role pins one configuration generation for each RPC, authenticates it (a client certificate again against the client CAs of now), checks the source queue and the recipient domains the service may use, and then runs the handoff as a transaction on the listener name `grpc`: the same MAIL, relay, recipient, content and end-of-message rules, hooks, Milters, limits and quotas as SMTP. The service login is no SMTP login, so `smtpd.authenticated` stays false; a relay rule for external recipients names `smtpd.listener_in_ref: [grpc]`. The Received field has no `with` clause, because its keywords are registered for mail protocols. Provenance is checked for form, never trusted: `grpc.origin_delegation` is refused at load, and nothing the source declares makes a message system-generated.
- **Sending side.** The deliver role keeps one channel per route and configuration generation, marks the handoff risk in the queue before the end of the content, and maps the replies exactly like an SMTP transaction. A lost final reply is an uncertain handoff that waits for the regular retry. `grpc.max_rpc_attempts` within `grpc.window` counts per process and route, every started call included and a reload notwithstanding; a call beyond it, or beyond the concurrency limits and their short waiting list, leaves the recipients in the queue without an attempt. Neither the library nor SwitchPost repeats a call by itself, and nothing falls back to SMTP.
- **Quota per service.** `routing.per_service` counts messages, accepted recipients and bytes at the publication in the queue, over gRPC and over SMTP submissions under the service's `grpc.smtp_accounts`. The bytes are those the service sent, before any field was added. A handoff charges this quota only, never the instance's quotas per account or client address. The check and the charge are one step of the release, so there is no separate reservation to reconcile.
- **Tests.** `TestGRPCHandoff`, `TestGRPCHandoffRefusal`, `TestGRPCHandoffLostReply`, `TestGRPCHandoffOutage` and `TestGRPCServiceQuota` run two complete instances on the file store and PostgreSQL; `internal/relay` tests the three login methods, key rotation, malformed and cut streams, limits and the idle channel; the store contract tests the byte quota.
- **Comparison with SMTP.** `TestRelayComparison` handed 2,000 queued messages per run from one instance to another on the same machine (Linux container on arm64, PostgreSQL stores with synchronous commit, TLS with a verified server on both sides) twice on December 22, 2026. Handoffs per second, SMTP against gRPC: 2 KiB with one slot 74 and 75 against 73 and 75, with eight slots 94 and 77 against 92 and 60; 50 KiB with one slot 55 and 43 against 64 and 67, with eight slots 95 and 117 against 84 and 112. Neither transport is ahead beyond the spread between the runs, and more slots barely help either: the durable acceptance sets the pace, not the transport, although SMTP opened a TLS connection per message. The second run shared the machine with other tests. The goal of a higher throughput is therefore not shown on one host; a network with a long round trip was not measured. SMTP stays the default. One connection per message counts against `smtpd.max_tls_starts` of the relay host, which an internal hop at that rate must raise.
- **Deviations.** The metadata carries the source instance, queue ID, provenance, DSN parameters, TLS requirements, original address and remaining lifetime; the receiver keeps the source queue ID in its log only and applies its own queue lifetime. The hop history is the message's own trace fields.

#### Idle time and overload during internal handoff

**Common limits.** For separate queues, the same functional authorization applies to Submission → Egress via internal SMTP and gRPC. The [submission rate](#sliding-window-rate-limits-for-inbound-mail-and-submission) is only charged upon the original acceptance. For the internal handoff, the destination limits messages, recipients, and unchanged message bytes per authenticated source service across both paths combined. The identity originates from the verified service registration. An additional connection or a transport switch does not create a new quota. For a common queue, the internal transmission including its counters is omitted.

For each local job durably accepted, the receiving instance charges its service quota one message, its length and its admitted recipients exactly once. It checks and charges in the same transaction that publishes the job, so nothing has to be reserved before or reconciled after an uncertain commit: the quota says what the QueueStore says. A message that no longer fits is deferred before it is published. A copy accepted again after a lost reply counts as another local job. This does not consume the original submission quota again. Neither internal RCPT commands nor RPCs consume the [external RCPT budget](#local-delivery-rates-per-source-ip-and-recipient-domain).

#### Relay hosts for gRPC and SMTP

**Confirmed terminology.** A relay host is a named forwarding destination. Handoff still refers to the transfer of responsibility for each recipient. Under `routing.defaults`, the sending instance uses `routing.relayhost_ref` to select its external default from global `routing.routes`. Specific routes and explicit selections by the transport map or route hook take precedence according to `smtp.route_selection`. Defer if a required source fails. The default applies only if no specific route was selected. The [stable binding](#weighted-route-groups-and-limits-per-source-ip) applies here too. Never switch destinations or protocols automatically on failure, overload or an uncertain handoff.

**Read example for load tests.** The `submission` instance uses gRPC to `egress-west` by default, the independent `submission-intern` instance uses SMTP to `egress-ost`. The names are freely selectable. The numbers are discussion values. The gRPC concurrency limits under the instances apply per process across all its channels. The `egress` block shows the receiving role. Their limits per authenticated service apply independently of the internal transport.

```yaml
routing.routes:
  egress-west:
    routing.transport: grpc
    grpc.endpoint: "egress-west.internal.example.org:9443"
    grpc.destination_instance: egress
    grpc.auth:
      grpc.method: shared_secret
      grpc.service_id: submission-west
      grpc.secret: "${file:/run/secrets/submission-west-v2}"
    grpc.rpc_timeout: 30s
    grpc.idle_timeout: 15m
    grpc.keepalive:
      grpc.interval: 5m
      grpc.timeout: 20s
      grpc.permit_without_stream: true
    grpc.window: 1m
    grpc.max_rpc_attempts: 300
  egress-ost:
    routing.transport: smtp
    smtp.next_hop: "egress-ost.internal.example.org:25"
    smtp.tls_policy: verify
    smtp.connection_reuse:
      smtp.enabled: true
      smtp.max_transactions: 50
      smtp.idle_timeout: 2s
core.instances:
  submission:
    routing.defaults:
      routing.relayhost_ref: egress-west
    grpc.max_active_transfers: 16
    grpc.max_active_per_egress: 8
    grpc.max_waiting: 8
    grpc.wait_timeout: 200ms
  submission-intern:
    routing.defaults:
      routing.relayhost_ref: egress-ost
  egress:
    grpc.relay:
      grpc.allowed_methods: [shared_secret]
      grpc.services:
        submission-west:
          grpc.allowed_methods: [shared_secret]
          grpc.permissions: [submit, health]
          grpc.source_instances: [submission]
          grpc.secret: "${file:/run/secrets/submission-west-v2}"
          grpc.previous_secret: "${file:/run/secrets/submission-west-v1}"
          grpc.previous_secret_valid_until: "2027-01-15T12:00:00Z"
    grpc.max_active_transfers: 32
    grpc.max_waiting: 0
    grpc.keepalive_policy:
      grpc.min_interval: 5m
      grpc.permit_without_stream: true
    routing.per_service:
      routing.window: 1m
      routing.max_messages: 100
      routing.max_recipients: 500
      routing.max_bytes: 104857600
```

**Trust.** Mutual service authentication remains required for both relay hosts. The excerpt shows the gRPC login during a [key rotation](#service-authentication-on-the-internal-grpc-relay-host). Trust anchors and the separate SMTP service access are omitted. For SMTP, `verify` requires TLS with a valid CA chain and matching name of the relay host. Verification of the target server alone does not authorize a source service. For gRPC, TLS with verification of certificate chain and target identity is mandatory. In addition, the service login for each RPC is required.

**Demand and idle time.** Submission opens a channel to the logical egress only after stable route selection and upon actual demand. Other matching RPCs share the authenticated channel via multiplexing. There is no precautionary full mesh. The 15 minutes of idle time begin with the end of the last active RPC. A new RPC ends the idle time. Before closing, atomically check that no stream is active and remove the channel from assignment. The local RPC deadline applies independently of that. The [SMTP rules for MAILMAX and QUIT](#reusing-outbound-smtp-connections) apply exclusively for SMTP.

**Optional keepalive.** After five minutes of transport-side inactivity, Submission may send an HTTP/2-PING with a 20 second response deadline in the example. Without an active stream, both sides must explicitly allow this. The client interval must correspond at least to the permitted server interval. PING and ACK do not extend the functional idle time. An ACK occupies neither free acceptance capacity nor a permanent handoff. In case of transport loss without a final response, the regular queue retry applies. See [gRPC Keepalive](https://grpc.io/docs/guides/keepalive/) and [Go parameters](https://pkg.go.dev/google.golang.org/grpc/keepalive).

**Concurrency and overload.** The submission process allows a total of 16 active transfers, of which at most eight are per logical egress across all connections. At most eight others wait for up to 200 ms in total. The [worker admission](#shared-worker-management) skips blocked targets and holds no active slots for them. When the waiting list is full, further jobs remain in the source queue. A directly executable job for another target may use a free slot. Waiting does not extend the total deadline.

The egress process protects itself independently with at most 32 active acceptances across all clients. `grpc.max_waiting: 0` expressly excludes a second waiting list here. Temporarily reject if capacity is missing before acceptance. Limits for buffers, bytes, staging, and service quotas apply simultaneously. The source schedules again after overload with limited backoff and jitter, without fast loops or switching to SMTP to bypass a limit.

Every started RPC counts in the technical call window of the gRPC relay host, including a subsequent queue retry. A separate query service for earlier handoffs is omitted.

**Acceptance tests.**

- Test both standards separately. Evaluate a specific route as well as map and hook in both orders before the standard. Reject unknown relay host references, duplicate names, and transport-foreign settings during loading. Do not trigger a connection attempt to East if West fails. If East has an incorrect TLS name, do not switch to plaintext or to West. After reload, check the binding of already assigned jobs.
- Connect only actually selected egress targets. Start two streams, terminate the first, and check during the second that no idle timeout is running. Close after 15 minutes from the end of the second RPC despite successful PINGs using a simulated clock. Start a new RPC shortly before expiration in a second run and protect beyond the old closing time. Test missing PING release, missing response, and separate RPC deadline.
- Distribute eight transfers to A across several channels. Queue eight more for A and use the eight available slots for B. Remove waiting requests when their deadlines expire. Use multiple submission processes to fill all 32 inbound transfer slots at the egress. Defer one further transfer before acceptance without putting it on a waiting list. Also enforce tighter byte and staging limits.
- Allow A and B, temporarily reject C, and permanently reject D. If there is a joint positive final response for A and B, only retry C. If there is a secure temporary error for A and B, also reschedule these and exclude a delayed release at the target. Do not send a second response to the client after confirmed submission.
- Exhaust the joint service quota via SMTP and check the same service via gRPC, then vice versa. Demonstrate deadlines, limited call rate, and regular queue retry when the stream and waiting list are full. When the queue is shared, expect neither an internal transfer nor a second booking.

#### Service authentication on the internal gRPC relay host

**Required.** The [Relayhost egress-west](#relay-hosts-for-grpc-and-smtp) authenticates against the client via TLS. The client selects exactly one authentication procedure. It must be permitted on both the receiving listener (`grpc.relay`) and for the service. On every new RPC, the egress checks authentication and authorization with the current state, even in the case of channel reuse. Missing, incorrect, contradictory, or ambiguous credentials do not release identity. No anonymous usage, no automatic procedure switching, and no assumption of the identity of a previous RPC. This service authentication is separated from SMTP AUTH via Nauthilus.

- **`shared_secret`.** A cryptographically random key of 32 to 512 octets per stable service ID is sufficient without an identity provider. The client sends the service ID and credential as protected [gRPC metadata per call](https://grpc.io/docs/guides/auth/) within TLS. This is an application-level authentication, not TLS-PSK. The egress checks only the keys of this service locally. After length checking, compare all permissible keys of the same length in [constant time](https://pkg.go.dev/crypto/subtle#ConstantTimeCompare) without early hit termination. The ID alone is not a credential.
- **`mtls`.** The listener checks the client CA, certificate chain, validity, and [suitability for client authentication](https://pkg.go.dev/crypto/x509#VerifyOptions). Explicitly authorized DNS or IP SANs of the verified leaf certificate must lead uniquely to a service. SNI names the server destination. A different service ID sent by the client is inadmissible. Check the valid mapping for every new RPC on existing channels.
- **`oauth2`.** The service obtains a short-lived access token via [Client Credentials](https://www.rfc-editor.org/rfc/rfc6749.html#section-4.4) and sends it as a [Bearer token](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1) with every RPC. Renew before expiration. The egress checks validity, issuer, audience, service mapping, and required rights, particularly the signature for [JWT access tokens](https://www.rfc-editor.org/rfc/rfc9068.html#section-4). In the event of an identity provider failure, an existing token may only be used until expiration and only if the check remains successful. Thereafter, or if validation is no longer possible, the job remains temporarily in the queue. No fallback to another credential.

**Rights.** `submit` allows handoffs only for authorized source queues and destinations. `health` allows exclusively the status check of the service. Neither permission implies the other. The stable service ID remains the reference point for quotas across key and procedure changes. A role alone does not allow access to another service’s jobs.

**Rotation.** The file references for `grpc.secret` and `grpc.previous_secret` are only permitted in fields designated for this purpose. No keys, tokens, or login metadata in logs, traces, errors, or CLI outputs. First, explicitly reload the new key as `grpc.secret` and the previous one as `grpc.previous_secret` with a mandatory absolute UTC deadline `grpc.previous_secret_valid_until` on all recipients. After successful activation on all recipients, switch the senders to the new key via reload. Both keys are only valid during the planned overlap for the same service. From the specified time, the old key is invalid even without a new reload. Restart and reload do not extend the deadline. Subsequently remove the old field pair. A missing deadline or unreadable required keys prevent activation. The previous generation retains its original expiration limits.

**Acceptance tests.** Verify old and new credentials on the same channel before, during, and after rotation with simulated time. Restart in the transition window and subsequently reject the old key despite a reused connection. Test invalid server certificate, unauthorized method, missing credential, incorrect service ID, ambiguous SANs, SNI without client credential, and unauthorized handoffs from unauthorized source queues. In case of IdP failure, use a still verifiable token until expiration and then defer without a downgrade. Test both rights individually and check the diagnostic outputs for secrets.

### Transport decisions per route and MX

**Outbound delivery.** For direct internet delivery, the effective recipient domain after the authorized forwarding is the starting point for MX resolution and MTA-STS. Each candidate is checked in MX order with its own hostname, port, and its own TLSA finding. A fallback MX does not inherit the check success of its predecessor. Without an applicable obligation, opportunistic TLS is the default option. No candidate may be secretly retried in plaintext due to an occurred check error.

**Inbound delivery.** The local MX offers STARTTLS and the certificate chain intended for its name. For DANE, the operator publishes DNSSEC-secured TLSA data for the respective MX service. For MTA-STS, the recipient domain publishes the DNS identifier and the HTTPS policy with its permitted MX names. Certificate changes must be coordinated with the TLSA data and their cache lifetimes. These publications are addressed to foreign senders. They do not authenticate a submitting client. SwitchPost must be neither the authoritative DNS server nor the HTTPS host of the policy for this purpose.

#### TLS maps for partner connections

**Confirmed.** Inbound delivers a partner identifier directly as the value of the current connection. Outbound, a policy map selects a named TLS profile for the logical next hop. Both directions use the existing lookup adapters with static data, socket map, or gRPC. Only the outbound map provides a dynamic profile reference.

**YAML proposal.** The static entries show the complete mapping. The three hexadecimal SHA-256 values are placeholders. The input is the DER encoding of the SubjectPublicKeyInfo of the respective leaf certificate, as per the [SPKI calculation according to RFC 7469 §2.4](https://www.rfc-editor.org/rfc/rfc7469.html#section-2.4).

```yaml
tls.profiles:
  gateway_inbound:
    tls.min_version: "1.2"
    tls.certificates:
      - tls.chain: "${file:/etc/switchpost/tls/gateway.example.org/fullchain.pem}"
        tls.private_key: "${file:/etc/switchpost/tls/gateway.example.org/key.pem}"
    tls.client_auth: require_and_verify
    tls.client_ca_file: "/etc/switchpost/tls/partner-client-ca.pem"
routing.routes:
  partner-out:
    routing.transport: smtp
    smtp.next_hop: "relay.partner.example:25"
    smtp.policy_map_ref: partner_tls
  fixed-hub:
    routing.transport: smtp
    smtp.next_hop: "hub.example.org:25"
    smtp.tls_policy: verify
  internet-mx:
    routing.transport: smtp
    smtp.next_hop: mx
core.instances:
  gateway:
    core.hostname: gateway.example.org
    lookup.maps:
      kunden_zertifikate:
        lookup.type: static
        lookup.entries:
          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": kunde_nord
      partner_tls:
        lookup.type: static
        lookup.entries:
          "relay.partner.example:25": partner_relay
    smtp.tls_profiles:
      partner_relay:
        smtp.tls_policy: fingerprint
        smtp.spki_sha256: ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]
    smtpd.listeners:
      partner-in:
        smtpd.protocol: smtp
        smtpd.addresses: ["192.0.2.40"]
        smtpd.port: 25
        smtpd.tls_mode: starttls_required
        smtpd.tls_profile_ref: gateway_inbound
        smtpd.identity_map_ref: kunden_zertifikate
    smtpd.relay_default: reject
    smtpd.relay_rules:
      - smtpd.when:
          smtpd.listener_in_ref: [partner-in]
          smtpd.partner: kunde_nord
        smtpd.action: permit
```

**Inbound.** The mandatory listener requires STARTTLS and verifies the client certificate in the TLS handshake against the configured client CA. If the certificate is missing or invalid, the handshake fails. Only after successful verification does SwitchPost use the SHA-256-SPKI of the verified leaf as the key for `kunden_zertifikate`. A real miss on this listener leads to `reject`, a backend error leads to a temporary rejection. Only a valid hit provides the value `kunde_nord` for the current connection. An additional inbound profile block is omitted. Only the explicit rule under `smtpd.relay_rules` compares the value via `smtpd.partner` and allows the relay on `partner-in`. If no match is found, `smtpd.relay_default: reject` applies. Neither the identifier itself nor a valid certificate grants SMTP AUTH or automatic relay rights.

**Implementation status (M10.4, December 22, 2026).** The inbound part is built: the identity is asked at each MAIL, also on listeners with `verify_if_given`, where an unknown key is no partner instead of a refusal ([configuration](docs/configuration.md)). Tests: `TestPartnerIdentity`, `TestPartnerXClient`, `TestPartnerConfig`.

**Outbound delivery.** After final route selection, including any hook, and before connecting or reusing a connection, SwitchPost queries `partner_tls` with the logical `smtp.next_hop` including the port. The map value `partner_relay` dynamically references exactly one block under `smtp.tls_profiles` in the same instance. The next hop remains a literal map key. In the example, the first pin represents the current key and the second the next key. A miss for this partner or a service error results in `defer`. With `fingerprint`, TLS must succeed and the public key in the server’s leaf certificate must match at least one of the two pins. The pins are an independent trust anchor. Even a valid public certificate chain cannot override a pin mismatch. If STARTTLS is unavailable, verification fails or neither pin matches, send no message data and defer without weakening the policy or trying plaintext. Repeat verification if the destination changes. Neither hook permissions nor a pooled connection may bypass the partner binding.

**Alternatives and errors.** Instead of `smtp.policy_map_ref`, the route can contain the policy including parameters directly in the route block, such as `smtp.tls_policy: fingerprint` with `smtp.spki_sha256`. For fixed targets, `verify` checks the CA chain and the [reference name](https://www.rfc-editor.org/rfc/rfc9525.html#section-6) of the configured host. For the direct internet route, DANE and MTA-STS apply according to the following sections. Unknown static map or profile references prevent activation. An unknown or unsuitable dynamic profile reference of the outbound map leads to a temporary error with alarm. No fallback to a weaker default profile.

**Implementation status (M12.2, December 23, 2026).** The outbound part is built: `smtp.tls_policy: fingerprint` with `smtp.spki_sha256`, `smtp.tls_profiles` and `smtp.policy_map_ref` over every map type. The pins never satisfy REQUIRETLS, which [RFC 8689 §4.2.1](https://www.rfc-editor.org/rfc/rfc8689.html#section-4.2.1) ties to a certificate chain or DANE. On an mx route the logical next hop is the recipient domain, a genuine miss keeps the route's own policy, and `verify` asks for a certificate that names the exchanger. Published policies stay in force beside the operator's: a TLSA record or an enforced MTA-STS policy and the pins must both match. A connection serves another message only under the same profile. Tests: `TestPolicyMapFixedHop`, `TestPolicyMapMX`, `TestExchangerTLS`, `TestPolicyMapChecks`.

#### Proposed separation of Go interfaces

| Role | Task and result |
|---|---|
| Sources via small interfaces like `TLSASource` and `STSSource` | Provide DNSSEC status, TLSA records, or STS document with origin, target reference, retrieval time, validity, and error. Missing, non-applicable, and erroneous information remain distinguishable |
| `TransportPolicy` | Derive a test plan per candidate from message identifiers, authorized routes, local specifications, and findings. It names permissible identities, required proofs, deadlines, and reasons for exclusion |
| `TLSVerifier` | Verify the plan based on STARTTLS, actually negotiated TLS, certificate chain, and the procedure-specific identity rules. Evaluate the new EHLO separately after TLS |
| `DeliveryEvaluator` | Use the findings to decide whether to proceed, try another candidate, defer delivery or report a permanent failure. Pass the recorded result to the queue and operational diagnostics. The adapter to the separate TLS-RPT service processes the findings asynchronously and must not change the delivery decision |

**Implementation status.** The sources are interfaces (`MXResolver`, the STS source); planning (`MXConfig.plan`), the TLS policy of a candidate (`target.clientTLS`) and the evaluation (`run.collect`) are functions with these responsibilities and no interfaces, since each has one implementation.

Another source can be added via its own finding type and explicit combination rules. A numerical ranking such as "highest TLS level wins" is not sufficient for this. DANE can bind a key immediately, MTA-STS requires an authorized MX name and PKIX, and REQUIRETLS additionally requires a commitment to forwarding. The order of data retrievals determines no precedence. An unknown required proof must not generate a release.

#### DANE and MTA-STS in normal delivery

Use [configurable resolver profiles](docs/status.md#configurable-dns-resolvers) with separate DNSSEC findings, time budgets, and regulated behavior for DANE errors. A DNS timeout must not trigger a switch to an unverified trust source.

1. **DNS and destination binding.** Under [RFC 7672 §§2.1–2.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.1), temporarily defer delivery if MX selection cannot be resolved. For a securely identified SMTP destination, determine the TLSA base name using the DNSSEC and alias rules, for example `_25._tcp.mx.example.net`. A TLSA record alone for an insecurely determined MX does not authenticate its association with the recipient domain.
2. **DANE per candidate.** Securely validated, usable TLSA records require TLS and matching evidence according to the TLSA usage. Apply the respective binding and naming rules for DANE-EE and DANE-TA. A secure, nonempty set consisting entirely of unusable records still requires encryption but does not by itself authenticate the peer. With authenticated denial of existence or an insecure result, DANE alone imposes no TLS requirement. For bogus or indeterminate results, or if a required TLSA lookup fails, skip this candidate or defer delivery if no alternative remains.
3. **Precedence.** Neither a successful MTA-STS check nor a valid public certificate chain can override failed DANE validation. See [RFC 8461 §2](https://www.rfc-editor.org/rfc/rfc8461.html#section-2). Where DANE authentication succeeds, we propose relying on that evidence when combining policies. Where DANE does not prescribe authentication, an active STS check remains authoritative. Any DANE encryption requirement remains in force even in STS testing or none mode.
4. **STS retrieval and cache.** For example.net, evaluate the TXT record under `_mta-sts.example.net` and retrieve the policy via `https://mta-sts.example.net/.well-known/mta-sts.txt` using PKIX, matching SNI, and without redirects. A changed `id` triggers a new retrieval. Only a valid successor replaces the previous state. Until `max_age` expires after a successful retrieval, a valid policy remains during DNS or HTTPS failure. A failed attempt does not extend the period. Without a valid cache and without a successfully obtained policy, no STS obligation applies. Other requirements continue to apply. See [RFC 8461 §§3–5](https://www.rfc-editor.org/rfc/rfc8461.html#section-3).
5. **STS modes.** In `enforce` mode, the MX must match an allowed pattern, offer STARTTLS and present a PKIX certificate valid for the MX name. Use the MX name for SMTP SNI. If validation fails, try another eligible MX or temporarily defer delivery if none remains. Check for an updated policy before declaring permanent failure due to STS. In `testing` mode, record the same findings without blocking delivery solely on that basis. A successfully retrieved valid policy with mode `none` disables STS enforcement.

**Implementation status (M12.3, December 23, 2026).** Three parts complete M3.4. The policies in force may live in PostgreSQL for deliver processes on several hosts (`smtp.sts_state_profile_ref`), and one that cannot be read keeps protection as before. Each role keeps resolver answers in memory for the lifetime of their records. `dns.dnssec: local_validator` validates in the process itself: `internal/dnssec` walks the chain from the root, checks NSEC and NSEC3 proofs and bounds the work a zone can cause. Compared with a validating resolver over all 1435 top level domains (3 questions each), it differed only for zones signed with SHA-1, which it treats as unsigned. The attempt record holds the DNS, TLSA and MTA-STS evidence. Tests: `TestResolve`, `TestTampered`, `TestParentSideProof`, `TestDenialRules`, `TestReturnCode`, `TestWildcardReach`, `TestForeignClass`, `TestWorkIsBounded`, `TestCache`, `TestStore` (PostgreSQL), `TestPolicyMapMX`, `TestRealPostgreSQL`.

**Routing and connection reuse.** For a configured smarthost, verify the relay’s identity against its own transport profile. Its acknowledgment proves acceptance for that hop alone. Never apply the recipient domain’s direct MX requirements to an arbitrary relay name or bypass them by silently changing routes. Establish responsibility for the next public MX hop for each relay. Recompute the plan after changes to nextHop, port, MX resolution or trust profile. Reuse an existing connection only if the actual verification evidence, EHLO capabilities and current destination binding satisfy the new plan. Reconnect if evidence is missing.

#### REQUIRETLS and explicit exceptions

The [MAIL parameter in RFC 8689 §§3–4](https://www.rfc-editor.org/rfc/rfc8689.html#section-4) requires a protected session. SwitchPost retains the requirement for all recipients and alias branches through routing, queueing and retries. It takes precedence over `TLS-Required: No`. For normal MX delivery, DNSSEC or MTA-STS name validation must authenticate the MX binding. Authenticated TLS, proof of identity matching the destination and an EHLO advertisement of REQUIRETLS after TLS are also necessary. Include the parameter again on outbound MAIL FROM.

If one candidate fails, check the remaining eligible MX hosts. If no path satisfies REQUIRETLS, do not transmit the message. Once failure is definitive, generate a failure report under §4.2.1, for example with 5.7.30 if support is missing. Handle temporarily inconclusive DNS results separately. The [special rules in §5](https://www.rfc-editor.org/rfc/rfc8689.html#section-5) apply to bounces, particularly protection of the return path, a null reverse-path and RET=HDRS even if FULL was requested.

Without the MAIL parameter, `TLS-Required: No` signals according to §4.2.2 that a published recipient policy alone should not prevent transmission. Continue attempting STARTTLS. Independently of this, an authorized scanner may specifically relax a TLS request within the MTA hook contract. Neither the header nor a grant replaces the target resolution or a required identity proof for REQUIRETLS. Capture exceptions with their source separately from normal test cases.

**Implementation status (M4.3 WP-1, December 20, 2026).** Cleanup tags a message whose own header section has exactly one `TLS-Required` field reading `No` (any case, folded or not, also at the end of a message of header fields only; an over-long value never tags; RFC 8689 §3) and whose MAIL had no REQUIRETLS (§4.1); a second field, another value or the field in a body part leaves it untagged, and a header change by a binding is judged anew. The tag travels with the job in both stores (PostgreSQL schema version 23, `sp_job.tls_optional`) and holds for every recipient and retry. On an mx route a tagged message skips the TLSA lookups and the MTA-STS policy of the recipient domain, as if the client supported neither (§8.4); the exchangers, the destination guard and the route's own STARTTLS policy stay, STARTTLS is still negotiated where offered, a route with `tls_policy: dane_only` keeps its DANE demand, and deliver logs each tagged attempt (`TestMXTLSOptional`, `TestTLSRequiredTag`, `TestTLSRequiredJob`). The basis is §8.4; §4.2.2's wording to follow a policy that is present yet not fail on it is not done: the policy is not consulted at all. A route that encrypts or verifies keeps doing so for tagged messages (`TestMXTLSOptional` row "route encrypts"). A failed handshake still never continues in cleartext (the outbound TLS floor), so "do not fail if this is unsuccessful" is met for opportunistic routes, whose certificate is not checked, but not for a peer whose handshake itself fails. The header is honoured from any sender, also on mail an alias forwards, as §3 and §8.4 describe it as the sender's decision; there is no switch to ignore it, and the route's `tls_policy` is the operator's lever. A binding granted to add or change header fields can therefore add the tag, which is the same decision made by configuration the operator wrote; the MTA hook `relax` right, lets a scanner lower a route's own TLS requirement (M14.3) but never that of a REQUIRETLS message (`TestOverrideBounds`).

#### Separate TLS-RPT service

**Confirmed architecture decision.** For [SMTP TLS Reporting according to RFC 8460](https://www.rfc-editor.org/rfc/rfc8460.html), the MTA pods bundle outgoing transport findings locally and hand off limited partial aggregates idempotently to a logically common, horizontally partitionable service. Only this service sends external TLS reports. Its failure must not block the mail path. Recipient domains announce reporting targets via `_smtp._tls` and `rua`. Use the scoped reporting contract in section 9. Operators configure organization membership and, for reports by mail, the route; a report goes only where the reported domain's own record says. For the operator’s receiving domains, the publication of a reporting address and the evaluation of third-party reports are separate operator tasks.

**Two time windows.** [RFC 8460 §4.1](https://www.rfc-editor.org/rfc/rfc8460.html#section-4.1) recommends a full UTC day from 00:00 to 24:00 as the reporting period. This is not a limitation to one outbound delivery every 24 hours. [§5.1](https://www.rfc-editor.org/rfc/rfc8460.html#section-5.1) provides for an optional unique file identifier for simultaneously generated reports from different sources for the same policy domain. In case of failed transmission, [§5.5](https://www.rfc-editor.org/rfc/rfc8460.html#section-5.5) recommends retries for up to 24 hours from the first outbound delivery attempt with exponentially increasing intervals. The start of the next reporting day does not shift this deadline.

- Summarize the results for each reporting organization, policy domain, and UTC day according to the actually checked policy including its version. Identify successful and failed sessions as well as error types. A shared connection with many recipients counts once within the same policy context. A new connection attempt is a separate event.
- **Aggregate locally.** MTA pods close partial aggregates when they reach a time, size or entry limit and at midnight UTC. Each batch contains only new increments. Its identifier, composed of the authorized source, run ID and sequence number, stays the same on retry. New batches receive a new run ID after a restart.
- **Process asynchronously.** A separate, logically shared service checks the source’s authority to report for the organization. It stores the deduplication record and counter update together before acknowledging receipt. Reusing an identifier for different content is a conflict. The deduplication period covers the permitted retry window. Local buffering, handoff time and retries are bounded. Count data lost to overload and raise an alert. The mail path waits for neither the service nor report delivery.
- **Distribute horizontally.** The service partitions by reporting organization, policy domain and UTC tag. Different policy contents and MX findings remain distinguishable in the report. Very large groups can first be distributed across multiple sub-partitions by source and subsequently merged based on unique sub-states. Use UTC day boundaries and one durable aggregate namespace per reporting organization. An additional event bus is not a requirement.
- **Send externally.** Only the reporting service creates and sends the external reports. After a limited follow-up for delayed data it fixes the considered sub-states and saves a stable report ID with outbound delivery status per target. Another worker takes over the same job in case of failure. A lost external confirmation can lead to re-transmission despite internal deduplication. Subsequent gaps remain visible.
- Reports contain summarized transport data according to RFC 8460. Do not export any mail content, envelope addresses or internal queue IDs. The complete internal operational log remains. A DSN concerns a specific delivery. A TLS report can also contain successful connections and errors in testing mode.
- HTTPS or SMTP are options for outbound delivery. For own SMTP error reports the narrowly limited exception from [RFC 8460 §5.3](https://www.rfc-editor.org/rfc/rfc8460.html#section-5.3) for DANE and STS errors applies. It must not be transferred to user mail. Failure and retry of the report submission remain independent of the delivery status.

**Implementation status (M12.4, December 23, 2026).** The service sends reports to `https` and `mailto` targets, the latter signed with DKIM by itself and tagged `TLS-Required: No`; OpenDKIM verifies the signature (`make milter-qual`). Several services share an organization on PostgreSQL: a day is fixed under a lock that waits for batches being stored, and a report is claimed by one service at a time. `TestSharedServices` runs four services on repeated batches and finds one report per policy domain and day, with every session reported or counted as late. Receiving foreign reports over HTTPS is off by default; they are kept and summed up as claims and change nothing. Tests: `TestMailReports`, `TestMailNeedsTLS`, `TestJournalContract`, `TestSharedContract`, `TestSharedServices`, `TestSharedTakeover`, `TestReceiveReports`, `TestReceiveBounds`, `TestRunReceive`.


## 5. Queue, retries and delivery status

### Storage decision and shared contract

`QueueStore` defines the lifecycle of a message and its recipient jobs. **Confirmed.** For servers and shared queues, implement `PostgreSQLQueueStore` as the preferred backend ahead of Redis. Transactional publication and the ability to store large messages in chunks are the deciding factors. `FileQueueStore` remains the choice for small local deployments without a database. `RedisQueueStore` with Sentinel or Cluster remains an optional alternative. All three stores must support the same application-level handoffs and failure cases. Specify their failure models separately.

| Operation | Common commitment |
|---|---|
| Prepare and publish | Reserve queue ID, secure immutable content and publish envelope with all recipients jointly. Prepared jobs are invisible to workers |
| Clarify commit | Distinguish between accepted, securely discarded and still uncertain via stable job ID and content checksum. Repeated requests must not cause a second publication |
| Reserve and extend | Accept only one due open recipient while checking state and deadline. Store attempt, token and expiry jointly |
| Update an attempt | Only a valid reservation allows the worker to mark the handoff, defer delivery or complete the job. Update state, index and any DSN job together |
| Recovery and release | Locate expired reservations, isolate uncertain results and release content only after completion of all references |

Before sending the final 250 after DATA, SwitchPost must be able to recover the content, envelope and all recipient jobs from durable storage under the agreed failure model. The queue ID alone does not prove a commit. If write acknowledgment is uncertain, neither send a positive reply nor blindly retry under a new ID. The store must resolve the outcome. An SMTP client can still resubmit the message. If the shared store is unreachable before any operation that could publish the message, apply backpressure or reject temporarily. After that point, the reply rules below apply if the outcome remains unresolved. Automatic fallback to an empty local queue is prohibited because it would create two independent sources of truth.

#### Queue storage per instance

**Confirmed.** Each instance explicitly selects its QueueStore. PostgreSQL and Redis connections are globally named profiles. The profile describes the access to the respective data set. The stable `queue.namespace` designates the logical queue therein regardless of the instance name. All pods of the same logical queue use the same bundle and namespace. Independent queues in the same bundle require separate namespaces even if they use different profile names. A renaming of the instance does not change the namespace.

**Preferred server profile for PostgreSQL.** The following example uses a write point, a separately defined TLS profile with server verification, and database access restricted to the queue. The time values, the pool size per queue process, and the maximum block size of 1 MiB are examples. For pool wait time, connection establishment, all write steps, and confirmation, the remaining handoff deadline applies collectively. The profile does not define a replication topology.

```yaml
postgresql.profiles:
  mail-primary:
    postgresql.endpoint: "postgres-rw.internal.example.org:5432"
    postgresql.database: switchpost
    postgresql.username: switchpost-queue
    postgresql.password: "${file:/run/secrets/postgresql-password}"
    postgresql.tls_profile_ref: postgres-client
    postgresql.connect_timeout: 2s
    postgresql.statement_timeout: 3s
    postgresql.pool_size: 16
core.instances:
  egress:
    queue.handoff_timeout: 10s
    queue.store:
      queue.type: postgresql
      queue.profile_ref: mail-primary
      queue.namespace: egress-prod
      queue.chunk_bytes: 1048576
```

**Local and optional alternative.** The following example shows the local file store and, for egress, alternatively the confirmed Redis cluster profile. The two egress examples are separate configurations. The same namespace in different stores does not connect data sets.

**Confirmed structure of the cluster profile.** The directories for the persistent submission queue and the temporary cleanup area `/var/spool/switchpost/submission/tmp` are separate. The egress profile uses three start addresses for cluster detection and refers to the separately defined TLS profile `redis-client`. Time limits and pool size are example values. `redis.pool_size` applies per queue process and Redis node. For the entire handoff, a common deadline of `queue.handoff_timeout` applies. It includes all connection attempts as well as all read and write operations. With each retry, only the remaining time is available.

```yaml
redis.profiles:
  mail-cluster:
    redis.mode: cluster
    redis.addresses: ["redis-01.internal.example.org:6379", "redis-02.internal.example.org:6379", "redis-03.internal.example.org:6379"]
    redis.username: switchpost-queue
    redis.password: "${file:/run/secrets/redis-password}"
    redis.tls_profile_ref: redis-client
    redis.connect_timeout: 2s
    redis.read_timeout: 3s
    redis.write_timeout: 3s
    redis.pool_size: 16
core.instances:
  submission:
    queue.handoff_timeout: 10s
    queue.store:
      queue.type: file
      queue.directory: "/var/spool/switchpost/submission/queue"
  egress:
    queue.handoff_timeout: 10s
    queue.store:
      queue.type: redis
      queue.profile_ref: mail-cluster
      queue.namespace: egress-prod
```

Unknown PostgreSQL, Redis, or TLS profiles prevent activation. In the event of a faulty reload, the previous state remains active. In the event of a failure, there is no silent switch to another store or namespace. Every change of the store type requires a planned migration. `switchpost-queue move-store` performs it (M15.5): the target is filled and compared in full before the source closes, and a phase recorded in each store keeps an unfinished target and a source that was left from being served (`internal/queue/move.go`). Declare the storage failure profile and qualify it against section 9 before enabling production acceptance. The connection profile alone provides no durability guarantee.

<a id="proposed-handling-of-an-uncertain-inbound-commit"></a>

#### Handling of an uncertain inbound commit

**Acceptance boundary for all three stores.** Never silently permit rollback of an acknowledged state. Faults outside the declared profile require isolation and reconciliation.

Do not add a mandatory local queue in front of Redis. The selected store alone decides the outcome for a stable acceptance ID itself. Two independent publication points would introduce another possible handoff failure. A provisional content file in cleanup does not authorize delivery.

**Single decision.** Assign the acceptance ID before the first publication attempt and bind it to the instance, queue ID, envelope including all recipients and content checksum. Different data under the same ID is a conflict. From “prepared”, exactly one of two durable final states is reachable, “released” or “aborted”. Release makes the complete job visible to workers atomically. An abort prevents any later publication under this ID, even by a write already in progress. “Uncertain” describes what the caller knows. It is not a third published state.

| Proof before SMTP deadline | Response after DATA | Further behavior |
|---|---|---|
| Durable publication confirmed in the agreed failure model | 250 as long as the dialog is still open | Only use the existing publication |
| Publication securely excluded, for example by confirmed permanent cancellation | Appropriate negative final response, for example 451 in case of temporary storage error | Never send or generate a DSN for this operation |
| Write operation or cancellation still unresolved | Close connection without SMTP final response after limited clarification period | Continue clarifying under the same ID. Do not create a new internal copy |

**Clarification.** A conditional cancellation asks and decides in one step: it either cancels for good or answers that the release has won, and which job it made. A separate query first would only add an answer that may be outdated at once. Perform cancellation and release conditionally against each other. If release wins, a delayed cancellation must not delete the job. If cancellation wins, a delayed commit must also fail. A missing key, timeout, or empty replica state does not prove a cancellation. Only clear negative final decisions when old writers and retries are securely excluded. An expired ID must not create a new job: a preparation past its deadline can no longer be published, and a request whose deadline is older than the record's grace period is refused (`TestContract`, "a preparation ends with its time"). When the caller's time ends without an answer nothing has to be continued: the store holds the only truth, released or, at the deadline, aborted.

- **FileQueueStore.** The exclusive writer maps both decisions in the journal. The respective final state is only occupied after confirmed synchronization. In case of an unclear write error, lock the affected operation until the journal check. The recovery must also reconstruct the cancellation lock.
- **PostgreSQLQueueStore.** Release and cancellation compete for the same locked acceptance record. Only clarify at the relevant write state after loss of the commit response. A missing entry on a replica does not prove a cancellation.
- **RedisQueueStore.** Release and cancellation check the same prepared record including generation in the same hash slot. The cancellation leaves a permanent lock entry. A commit must not create a missing prepared record. A successful Redis operation alone does not prove persistence across a failover. If the cancellation lock is not detectable in the required failure model, the response remains unresolved. A stronger commitment requires an additionally robust proof of decision.

**Why the limit is necessary.** After a negative final response, the server must not deliver this operation later. See [RFC 5321 §4.2.5](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2.5). Conversely, a lost response can lead to a new SMTP submission even though the first release was successful. The internal ID does not prevent a second independent SMTP transaction. Neither the Message-ID nor the same content alone prove a duplicate.

### Releasing message content and removing queue jobs

**Required for all QueueStores.** A recipient may finish, the last content reference may be released and the active job may be removed at different times.

1. **Mail content including attachments.** Every version and shared blocks remain protected as long as recipients, other versions, or reports require them. As soon as the last required reference expires, release the content promptly. Mark the deletion in the same persistent state change and exclude new references from this generation. The background task deletes idempotently in limited groups, secures its progress, and continues from the remaining stock after interruption. Remove the marking only after complete cleanup.
2. **Active queue job.** Durably record each recipient’s state, attempt count, last error, due time, hold and recovery data. After partial success, retain completion markers so that a restart reschedules only outstanding recipients that are due. Remove the job only once every recipient is complete and all required follow-up jobs are durably recorded. If a DSN still needs the original bytes, it takes its own protected reference before release. Holds, open reservations and uncertain outcomes prevent premature removal. Existing safeguards and retention periods for commit resolution, abort markers and stale writers remain in force. Do not partition the active queue by age or delete jobs solely based on age. Exhaustion of the delivery budget triggers normal completion processing.

**Implementation status (M2.5).** Both stores mark released content for deletion in the state change that released the last reference: the file store with a timed `content_released` journal record, PostgreSQL with an `sp_deletion` row (schema version 3) that holds the bytes still to delete and the persisted mark time. The message leaves the message count at the mark; its bytes leave the byte count only as the reclaimer deletes them, each batch and its counter change in one transaction or one durable record, so capacity always equals what is stored. A full deletion backlog therefore delays new acceptances (temporary refusal), never weakens a limit. The reclaimer runs in the queue's maintenance tick between lease expiry and sweep, in bounded batches for at most a quarter of a second per `queue.reclaim_interval`. An aborted preparation goes through the same path; a write that restarts on its own acceptance deletes its old blocks in bounded transactions after clearing the seal. The file store makes the unlink durable by a directory sync before it records the deletion; a crash in between repeats the unlink. A job, its acceptance answer and its rows stay until the mark is gone. A stale reader on PostgreSQL that finds blocks missing ends with an error and no integrity alarm. A failed recipient whose report is still pending keeps the content unmarked; the operation that clears the obligation and releases the content together arrives with DSN generation.

**Completion log.** Once processing is complete, structured log entries need only the queue ID, a privacy-preserving recipient identifier and the result code for each recipient. A sequence number scoped to the job is suitable. Exclude addresses, free-form diagnostics and message content from these entries. The queue keeps no separate archive table for this purpose. Retain the technical records needed for safe operation independently. The log cannot replace recovery state.

### PostgreSQLQueueStore for shared queues

**Implementation status (M2.2).** One queue process owns a namespace at a time, by a session advisory lock and an owner epoch every transaction checks; a frozen owner is fenced once its sessions end. Several queue processes on one namespace came with M15.2, without `SKIP LOCKED`: selection takes no locks, and the lease checks its recipients under the lock of their job. The endpoint may be a host with verified TLS since M12.3.

**Large messages.** The queue manager receives the sealed version from cleanup as a bounded stream. For each acceptance ID, there is a preliminary record with namespace, write generation, and deadline. The bytes reside in numbered, immutable `bytea` blocks with a unique combination of namespace, acceptance ID, and block number. Small groups are written in short transactions. Each write operation checks the still open state and the generation under the same lock as the release. Identical retries are idempotent, differing bytes are a conflict. Block size and the number of simultaneously buffered blocks are limited. Neither a single database field nor the memory must accommodate the entire mail.

**Atomic release.** Check sequence, length, and content checksum continuously during writing. The final short transaction locks the acceptance record, checks the seamless block sequence, and reconciles the total size and checksum with the sealed version. It links the immutable content with the envelope, all recipient jobs, locks, due times, and durable commit status under the same acceptance ID. Only the joint commit makes the complete job visible for delivery. Prepared blocks are accessible exclusively via the preparation path. An SMTP final confirmation additionally requires the durability demanded by the failure model.

**Reservation and outbound delivery.** An index by namespace, status, due time, and recipient identifier supports selection. Competing queue processes read due recipients without locks; the lease then locks the job and checks every recipient again, and a manager that lost the race selects anew. The selection serves only for work distribution. Secure the joint capacity limits within the same transaction and store attempt token, generation, and limited reservation per recipient. Send only after commit. Extensions and results compare status, generation, token, and deadline conditionally with the namespace's time, which each queue process keeps from the database's clock, after the lock was granted. Result, capacity release, and if applicable DSN job are saved jointly.

No database transaction remains open during SMTP or LMTP network operations. The outbound delivery reads the bound version via the queue manager in limited block groups. Database access ends in each case before writing to the connection. References protect the blocks until the completion of the required delivery and report processes. If blocks are missing or damaged, lock the affected version, terminate the transfer without positive handoff, and alert operations.

**Cleanup and recovery.** Restore persisted state after a restart, check expired reservations according to the joint procedure, and isolate possible SMTP acceptances. Clean up expired preparations only after secured status clarification and conditional permanent cancellation. In doing so, invalidate the write generation and maintain the cancellation lock. Delete orphaned blocks in limited groups so they can be recovered. Active uploads remain protected until their preparation's deadline, uncertain processes and referenced versions beyond it.

**Operations and failover.** A local transaction alone does not guarantee that acknowledged data survives a change of primary. Prerequisites include durable storage, enabled `fsync` and an appropriate [WAL and commit profile](https://www.postgresql.org/docs/current/runtime-config-wal.html#GUC-SYNCHRONOUS-COMMIT). To retain acknowledged state after losing the primary, operators must ensure [synchronous replication](https://www.postgresql.org/docs/current/warm-standby.html#SYNCHRONOUS-REPLICATION) with durable WAL acknowledgments and restrict failover to eligible successors accordingly. This also applies to aborts and delivery results. Asynchronous replication leaves a window for data loss. Fence off old writers and workers and verify acknowledged state before resuming operations. If the history is uncertain, block the affected queue and reconcile it against independent evidence. Do not automatically resend messages in bulk. Exactly-once SMTP delivery is not guaranteed.

**Implementation status (M15.3 and M15.4, December 23, 2026).** SwitchPost does the client's part (`internal/queue/pgstore/durability.go`). `remote_write` and `remote_apply` are the commit level of every transaction; the store checks that a synchronous standby is configured and connected, bounds the wait of each commit, treats one without confirmation as unknown, and stops when the server gives up waiting for the standby, because that write is on the primary alone. A new or joining owner writes before it reads, so it confirms nothing the standby lacks. The timeline of the last owner is kept beside its epoch: with `local`, a promoted or restored server is refused until the operator accepts its timeline. At the start the role waits for a server that takes writes. Transactions that accept mail leave a share of the pool to dispatch. `contrib/pgtest/ha.sh` runs the store on a primary with a streaming standby through the loss of the standby, its return and a promotion.

**PostgreSQL completion.** Once all final recipient results and required follow-up jobs are durably recorded, the queue manager removes completed job and recipient rows with a regular `DELETE` in a short transaction. Preserve pending deletion records, required locks and references held by follow-up jobs. Never cascade deletion into content blocks that are still needed. After the last reference is gone, delete the marked blocks in bounded, resumable batches.

After a DELETE, [Autovacuum](https://www.postgresql.org/docs/current/routine-vacuuming.html#VACUUM-FOR-SPACE-RECOVERY) can release the space of old row versions for reuse as soon as no relevant transactions require them anymore. The table file usually remains the same size. The [pending deletion bytes and the age of the oldest cleanup](docs/telemetry.md#measurement-contract-by-area) describe the logical backlog. Even an empty backlog proves neither an immediate physical deletion nor a corresponding return of memory to the operating system.

### FileQueueStore for a single host

A local process holds the exclusive write right to the spool. Multiple local workers obtain their reservations via this process. A proposed immutable content file with a checksum as well as a sequential journal for envelope, recipient states, and reporting obligations. First write content, synchronize, and durably record the directory entry. Afterwards, synchronize a complete, verifiable commit set in the journal. Only then release jobs and report success to the input.

The due time index can be reconstructed from a secured checkpoint and the journal. Upon startup, first secure exclusive access, replay valid entries, detect incomplete journal ends, and check content references. Unclear corruptions lock the affected data. Release orphaned files only after reconciliation with open operations. Shared directories with competing writers and automatic protection against host loss are not intended for this profile.

### RedisQueueStore as an optional alternative

**Implementation status (M4.4 WP-2, December 20, 2026).** The RedisQueueStore is not selected for the intended deployment and is not implemented: `queue.type: redis` is refused at load as not implemented (`TestInvalidConfigurations` row "value not implemented"). The qualified stores are the FileQueueStore and the PostgreSQLQueueStore, both under the store-neutral contract suite. Partition fencing and lost state after a promotion are therefore not exercised; selecting Redis later needs the tests of this section.

[Sentinel](https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/) monitors a primary instance with replicas and organizes the switch of the primary role. [Redis Cluster](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/) distributes data across multiple shards. In both cases, the queue managers work against the responsible primary node for decisions. Replicas may show outdated states.

**Partitioning.** Use one partition per logical queue in the initial Redis profile. The stable queue namespace identifies that partition. Its assignment remains stable across retries and changes to the number of workers. In a Redis cluster, the message, recipient, idempotency proof, due time index, reservation deadline index, and pending reporting obligations receive the same hash tag, such as `{nord:q07:p031}`. This ensures that the keys of a change reside in the same hash slot. A common shard alone is not sufficient for this. Each partition maintains its own sorted indices. A global view for administration and metrics is composed from partial views.

**Atomicity.** A short [Redis function or script](https://redis.io/docs/latest/develop/programmability/) checks all prerequisites and updates the recipient state, reservation, and indices in the same slot without concurrent interference. Check inputs and key types before the first change because a runtime error does not guarantee an automatic rollback of previous write steps. Store large content immutably in advance. For large distributors, make prepared records visible only via a common commit marker. No network access is allowed in the script and no cross-slot transactions are permitted. For a DSN to another partition, the local reporting job remains until the idempotent confirmed handoff.

**Content and durability.** All authorized workers must be able to read the same durably stored bytes. Use a shared durable filesystem with immutable chunked content, namespace isolation and verified crash-safe publication. Redis holds metadata and content references only. A path on the failed inbound node is insufficient. With separate storage, confirm the content first and then publish its reference. Regularly reconcile references with orphaned objects. Neither cache eviction nor an expiring reservation may delete queue data.

**Limits of high availability.** Sentinel and Cluster replicate asynchronously. A failover can lose confirmed submissions, reservations, or completion statuses. The software cannot reconstruct a missing original record from a retry token. An old primary node may still see client traffic during a network partition. In cases of unclear responsibility, pause new handoffs of the affected partition until clarification. A rollback of the data state requires reconciliation and, if necessary, a lock before release.

The selected Redis profile requires an explicit [AOF and synchronization strategy](https://redis.io/docs/latest/operate/oss_and_stack/management/persistence/) and proof of the required confirmations. [WAIT](https://redis.io/docs/latest/commands/wait/) confirms replication progress. [WAITAOF](https://redis.io/docs/latest/commands/waitaof/) can confirm local and replicated AOF synchronization for preceding write operations of the same connection. The actually achieved numbers must be evaluated. A timeout does not undo the write operation. None of these procedures guarantee lossless failover on their own. Before production release, the failure model, tolerable data loss, and recovery time must be documented. If the required model excludes confirmed losses and the profile does not ensure this, an additional persistent backup or a different operating profile is required.

<a id="proposed-resumption-of-service-after-redis-failover"></a>

#### Resumption of service after Redis failover

**Preliminary basis for operation.** Blocking, reconciliation, and targeted release form the starting point. A tolerated loss amount or an accepted loss window is not established thereby.

**Limited failure model.** Normal recovery using attempt tokens assumes that the store has retained all acknowledged state. After a primary change involving a possible rollback, this assumption is unverified. A reachable queue may show a recipient already served as due again or be missing an acknowledged message entirely. Automatic failover restores connectivity. Resuming delivery is a separate step.

1. **Block affected area.** In the event of an unresolved role change, contradictory data state, or lost write confirmation, block the affected partitions for new publications, reservations, SMTP handoffs, and report outbound delivery. In Sentinel operation, this can affect the entire primary inventory. In the cluster, continue operating only demonstrably independent areas. If the delimitation is unclear, expand the block. Record already running handoffs with possible acceptance as uncertain.
2. **Fence off old writers.** Prevent the old primary and affected workers from writing or sending, for example by stopping processes and revoking network access. Keep the interlock that prevents resumption outside the data set that may have rolled back. Allow a new operating generation only after confirming that the old writers are isolated. Neither a token stored in the same rolled-back Redis data set nor expiration of the lease alone suffices.
3. **Reconcile.** Determine the last known consistent state and the window of uncertainty. For each acceptance ID and recipient, reconcile content, envelope, release or abort, actual handoff, completion and reporting obligations against independent evidence verified for completeness. Operational logs may provide clues. Missing log entries do not prove that no transmission occurred. If no reliable baseline exists, treat the entire affected set as unresolved.
4. **Resume selectively.** Preserve verified completions and aborts before rebuilding due times. Reschedule only jobs known to be open, with complete content and no unresolved handoff. Keep conflicts, missing content and possible SMTP acceptances isolated. Require a reasoned decision for each case on recovery or a controlled retry with a risk of duplicate delivery. Never reset all active jobs or old due jobs indiscriminately.
5. **Account for outcomes and resume.** The CLI shows the affected partition, old and new generations, verified and unresolved cases and missing evidence. Resume at limited capacity only after recording authorization and then reconcile again. An acceptance lost in its entirety cannot be detected or reconstructed from Redis alone. Without independent evidence, even the number of missing jobs remains unknown. A deployment profile that must rule out such loss requires adequate durable protection before sending 250.

The documented loss windows of [Redis Sentinel](https://redis.io/docs/latest/operate/oss_and_stack/management/sentinel/) and [Redis Cluster](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/) are the basis. Keep the release interlock outside the Redis failure domain. Require an authenticated external freeze, fencing evidence and a separately retained record of confirmed operations for the affected interval. Where no complete evidence exists, keep the affected partition blocked.

<a id="proposed-distributed-recovery"></a>

### Distributed recovery

1. **Find and reserve.** Workers read small quantities of due candidates from their logical queue in rotating order. Multiple workers may see the same candidate. The store atomically checks the due time, the open state, and the missing active reservation. Only the winner receives the new attempt ID, a unique non-reusable attempt token, and a deadline. The lease time is based on the clock of the responsible store. The attempt ID serves for diagnosis, the token for write permission, and remains out of the log.
2. **Renew.** The worker extends the reservation before the deadline with a safety margin. Every renewal and every result check the queue, recipient, current state, token, and still valid deadline together. In the case of a delayed notification, the write attempt is rejected. In the case of a lost renewal, the worker stops further handoffs and terminates running connections as far as possible. It cannot revive an expired reservation. Even the first assignment stores an immovable end time from the start of the attempt and the absolute maximum duration, limited by the remaining lifetime. Every renewal ends at the latest there. Neither heartbeats nor a reload shift this limit. A time budget remains for result securing. If it is no longer sufficient, no further transmission begins.
3. **Record handoff risk.** Before the irreversible completion of the transmission, such as before the final period in DATA or before BDAT LAST, the worker secures the "acceptance possible" marking for all participating recipients. If a valid reservation is missing for one of them, the joint transmission is aborted before completion. A reserved delivery without this marking can be rescheduled after expiration.
4. **Distributed cleanup.** Each authorized worker can check expired entries of the deadline index in limited groups. A conditional transition compares the observed token and the deadline again. A reservation extended in the meantime remains. Otherwise, only this recipient becomes due again or is locked as uncertain in case of possible acceptance. No global restart run and no blanket reset of active recipient jobs.
5. **Example Q17/B.** Worker West loses its connection to the store during V2. If acceptance was not yet possible, East may reserve V3 after the lease expires. A late result from West cannot overwrite V3 as long as the store has retained its state. If acceptance was possible, East must first handle the uncertain outcome. A token fences off stale writes to the store but cannot recall bytes already sent to a remote SMTP server. A controlled retry can therefore cause duplicate delivery. Q17/A stays complete once its success has been durably recorded.

For each recipient, retain the original and effective address, state, attempt count, due time, remaining delivery budget, route and latest diagnostic. Record each handoff with its attempt ID, timestamp, peer, SMTP code and enhanced status code where applicable. A confirmed handoff to a relay establishes that it has taken responsibility. Delivery to the destination mailbox remains unconfirmed.

### Logical queues and state transitions

The queues are indexed views of a permanent record per recipient. A state change updates the record and due time index together. It does not require a copy of the content.

| View | Entry | Next step |
|---|---|---|
| Ready | Newly accepted, released, or due for retry | Scheduler reserves a limited group |
| Active | Valid reservation with owner and deadline | Secure result or clarify handoff in case of failure |
| Deferred | Temporary error with due time and reason | Reschedule upon due time, complete upon expiry |
| Uncertain | Possible acceptance without a durable result | End the active attempt, resolve local uncertainties and schedule a regular queue retry |
| Held | Local quarantine, administrative hold, or integrity problem | Verified release with documented reason |
| Completed | Accepted or permanently failed | Secure reporting obligations and required references, then release this recipient’s reference |
| Reports | Durable DSN job | Separate submission with a null reverse-path and a finite lifetime |

**Confirmed hold rule for inbound and outbound mail.** A hold pauses the delivery deadline for each affected recipient of an accepted job. A hold imposed at acceptance begins at commit. For example, if four days remain when a later hold starts, exactly four days remain when it is lifted ten days later. The actual age since acceptance continues to increase. Time on hold alone never causes expiration, a bounce, deletion or automatic release. Releasing a hold resumes the same job for outstanding recipients only. Preserve the queue ID, acceptance time, results, counters and attempt limit. This is not a new submission.

**Persistence per recipient.** When transitioning to hold, the QueueStore atomically secures the pause start, remaining budget, and lock, and removes the job from the outbound delivery and expiry scheduling. The budget only counts time outside the pause, including regular retry waiting time. Restart and reload preserve the pause. Only when the last lock is lifted does the new expiry time result from the release time plus the frozen remaining budget. Repeated requests for the same transition only work once. The next independent pause freezes the then remaining budget. A budget already consumed does not come back to life.

**Ongoing handoffs.** The lock prevents new assignments. Ongoing attempts keep their fixed reservation limits. Still avoidable transfers stop, confirmed results are secured, and uncertain handoffs are marked for clarification. The hold preserves this status. Even after release, the scheduler must not blindly resend an unresolved job.

**Implementation status (M2.3).** Both stores keep a lifetime, a lock set, the pause start and the frozen remainder per recipient; a recipient with a lock is held while its underlying state (ready, active, deferred, uncertain) stays recorded. Locks are named (`integrity` for a checksum failure, `operator` for the management API's hold, shared by every operator since M4.5 WP-2), at most eight per recipient. An attempt under way when a hold arrives may still renew and report, but its handoff-risk marker is refused, so it stops before the terminator; a result past the marker is secured. The attempt cap counts real attempts and still applies to a peer's result under a hold; an attempt the hold itself stopped (reason `queue.held`) is not counted. A release never moves a due time earlier: a retry that fell due during the hold is due at the release. The administrative interface came with M4.5, delay notices with M3.5, and holds at acceptance with their limits and warnings with M13.1.

**Implementation status (M2.4).** New work and retries of one message come apart, each in due order, and recipients whose domain has no room are passed over before a bundle is cut (`TestContract`, "blocked recipients hide none"). The 3:1 cycle is evidenced with one slot over completed cycles, including a lease lost to a race and a class whose only candidates are paused. Fanout is bounded by four concurrent leases per queue ID in the store and 50 recipients per bundle. The target outage control runs in the queue process with an endpoint equal to a route's fixed next hop until MX routing (M3.4) widens the key to host, port, source identity and security profile; its table starts empty after a restart, which only reopens endpoints early. For mail exchangers, deliver keeps that key itself (M12.1). A paused route is skipped inside the selection callback, so it costs no attempt and no cursor step. Receiver throttling at occupancy thresholds came with M15.1.

### Delivery slots and overload control

**Confirmed selection per logical queue.** The queue manager distinguishes between initial attempts and due retries. The two central Go constants `newDeliveryWeight = 3` and `retryDeliveryWeight = 1` are located together in one component within the queue manager in the draft. The ratio is a starting value for load tests and can be adjusted in the code. There is no YAML switch for this.

If both groups are continuously executable, the scheduler cyclically assigns three slots to initial attempts and one to a retry. Even with only one outbound delivery slot, the sequence applies over four **successful assignments**. The subsequent delivery success plays no role in this. Neither a new search run nor a change of the responsible pod restarts the sequence. Lost reservation races do not consume a step. If only one group is executable, it receives all free slots without any subsequent catch-up debt. This ensures that no slot remains reserved for an empty group and no permanently executable group starves.

Within each group, the oldest due time among the executable recipient jobs wins. Locked, already reserved, and not yet due jobs are excluded. An overloaded destination must not block other destinations even behind a long series of blocked jobs. To this end, continue limited search windows over the due time indices. Wait without executable work on due time or state change. Limited bundles and an outbound delivery class proposed by Lua must not bypass the selection and limits.

**Resource protection for large messages and distribution lists.** Recipient count and estimated data volume serve capacity planning. They do not change the weight of a successful slot assignment nor the order of the executable jobs. Limit the recipients per bundle and the simultaneously occupied outbound delivery slots across all participating workers per queue ID. Even with multiple target addresses, a distribution list must not permanently bind all available slots during concurrent work. The remaining recipients retain their due time. Re-select after each bundle.

Stream large messages with limited buffers. For parallel transmissions, limit the available buffer bytes and the read and write capacity separately and distribute them between active data streams. A permissible message must progress in parts even if it exceeds the buffer budget. If resources are missing, consider other executable jobs. If only one slot is available, the started SMTP transaction completes within its deadlines. The 3:1 selection guarantees neither a time share nor a share of the data volume.

**Allocation across multiple pods.** First, local worker capacity must be available. Do not reserve recipients in advance for a local queue. For each allocation, the common limits of the logical queue, the recipient domain, and the effective next hop must be observed. If the resolved endpoint changes within the bound route, secure the target capacity again before connection establishment. In case of a conflict, release local slots and unnecessary quotas and check further targets. The pods coordinate the progress of the cycle per logical queue without a global priority queue. Advance the durable 3:1 cursor only in the same operation as a successful lease and capacity allocation. Serialize that operation through the file journal owner, a PostgreSQL transaction locking the queue cursor and capacity rows in stable order, or a single Redis slot operation. Test crashes on both sides of publication. A failed claim never spends a turn. Local egress rate windows remain separate from this queue-wide concurrency decision.

**Inbound overload.** The inbound service starts a goroutine per SMTP connection only after admission at the process and listener level. Limit simultaneous TLS handshakes additionally, even with STARTTLS. If capacity is missing, temporarily reject the dialog only in the permissible protocol state or close the connection before the start of the dialog. No plaintext error on an implicit TLS port.

**Example.** The parallelism of each component is finite and configurable. The following limits apply locally per responsible process, for the listener additionally within the inbound process.

```yaml
core.instances:
  ingress:
    smtpd.max_connections: 800
    smtpd.max_tls_handshakes: 40
    smtpd.listeners:
      public-mx:
        smtpd.max_connections: 600
    lookup.max_parallel: 64
    lookup.max_waiting: 32
    lookup.wait_timeout: 200ms
    cleanup.max_parallel: 16
    cleanup.max_waiting: 8
    cleanup.wait_timeout: 500ms
    smtp.max_parallel: 32
```

Lookup and cleanup only accept short waiting lists with a fixed deadline. The earlier limit from the waiting period and the remaining job budget applies. Waiting entries hold small job references instead of large mail copies. The separate limits for temporary files and bytes continue to apply. Temporarily defer before acceptance if the waiting list is full or the deadline expires. Remove aborted work from the waiting list and release local slots exactly once. If the commit is uncertain, status clarification remains required. During reload, complete running operations with their generation and previous deadline, and suspend new admissions until the reduction is complete if limits are lowered.

**Outbound delivery under sustained load.** Independent workers and reserved capacities for CPU, memory, file descriptors, and database accesses secure outbound delivery, reservation renewal, and result recording even with a full input. For example, limit the number of parallel database accesses for new acceptances so that connections and processing capacity for the queue work remain free in the pool and server-side across all pods. Even with the maximum number of pods, the total budget must be sufficient. Database transactions remain short and end before network dialogs.

Above a configured occupancy limit, the receiver throttles new transactions. Above a second limit, it temporarily refuses them. It only opens again below a lower release threshold. Already confirmed messages remain. During recovery, the checks of the selected store and the rules for expired reservations apply. A checksum error leads to a halt and recovery from a verified copy.

**Implementation status (M15.1, December 23, 2026).** The queue manager reads the store's own counters every second and moves between open, throttled and refused by `queue.overload` (`internal/queue/service/overload.go`). Its answer to each prepared message carries the wait; receive keeps the last answer for ten seconds and applies it at MAIL, before rules, filters and lookups cost anything, and it repeats a refusal for two seconds, after which one transaction asks again. Only a new transaction meets either: prepared messages finish, and delivery, results, reports and alerts are never held back. `queue.max_staged_bytes` and `queue.reserve_bytes` bound what is not published yet and the space the file store keeps for its journal.

The administration offers search by instance, queue ID, recipient status, destination and age as well as an explanation based on the existing operational events. Mass actions first show the hit count and bind the execution to the checked selection and version. A hold stops new reservations. Already transferred data cannot be recalled. A final administrative cancellation requires a separate permission, justification and decision on reporting obligations. A new submission receives a new ID with reference to the original.

**Implementation status (M16.2, December 23, 2026).** `queue.Change` is the operator's change of open recipients in both stores: due now, bound to another route, or ended with `admin.cancelled` and a decision on the failure report. A recipient under way keeps its result, and one that may have been handed over is never moved to another route. Cancelling is the separate right `queue_cancel`. The bulk commands list first, name what they showed by a digest of queue IDs, versions and recipients, and change it with one audited request per job on condition of the version listed. Instead of a new submission with a new ID, a retry keeps the job, its ID, history and obligations.

### Example with two recipients

A logged-in sender submits a message to anna@example.net and ben@example.org. Both RCPT commands receive 250. After durable storage, SwitchPost confirms DATA with 250 and the queue ID Q17. As in the [telemetry example](docs/telemetry.md), this instance uses a 30-minute first retry interval with no jitter for this trace. The default initial interval is five minutes.

| Time | Anna | Ben |
|---|---|---|
| 10:00 | Q17/A is due for direct MX delivery | Q17/B is due for the contractually specified relay |
| 10:01 | The MX responds to DATA with 250 2.0.0. A is completed | The relay responds to RCPT with 451 4.7.1. B remains in the queue |
| 10:31 | No further attempt | Only B retries on its stored route. The relay responds to DATA with 250 2.0.0. B is completed |

Had the relay responded with 550 5.1.1 during the second RCPT, only B would have permanently failed. The queue manager would store the error and the job for a delivery report together. The report to the envelope sender mentions Ben and the diagnosis. Anna receives no second copy. With the same destination in a joint transaction, only Anna would be included in the subsequent DATA after a 250 for Anna and a 451 for Ben.

### Retries and expiration

**Confirmed queue configuration.** For an early second attempt after greylisting, the configurable default value of `queue.initial_interval` is five minutes. [RFC 5321 §4.5.4.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.4.1) generally recommends at least 30 minutes and allows for differentiated, variable strategies. SwitchPost deliberately starts earlier and extends the intervals exponentially. For ordinary mail, `queue.max_age` under `queue.retry` defaults to `120h` (five days) and is configurable. The RFC generally recommends allowing at least 4–5 days before giving up and does not prescribe an exact default. A hold pauses the delivery clock. Restarting never resets it. All other numbers below, including the limit of 48 attempts, are examples.

```yaml
core.instances:
  egress:
    queue.retry:
      queue.initial_interval: 5m
      queue.max_interval: 4h
      queue.jitter_percent: 10
      queue.max_attempts: 48
      queue.max_age: 120h
    queue.concurrency:
      queue.max_active_deliveries: 200
      queue.max_per_recipient_domain: 10
      queue.max_per_next_hop: 25
```

**Simultaneous limits.** Across all pods of the same logical queue, at most 200 deliveries may be active simultaneously in the example, of which at most 10 per effective recipient domain and 25 per next hop. If multiple domains share a hub, their joint load counts toward its limit. An assignment requires free capacity in all three budgets. Additional pods do not multiply any of these budgets. `queue.max_attempts` and `queue.max_age` apply to each recipient job independently of the processing pod. The delivery deadline pauses during a hold. Locally generated DSNs follow the same lifetime unless the instance explicitly overrides it.

**Fixed algorithm.** Use the configured initial interval after the first temporary failure. For each consecutive temporary failure, double the base interval without jitter up to the configured maximum. Use saturating arithmetic to avoid overflow. Only then add a random amount between zero and `queue.jitter_percent` percent of the base interval. Even after rounding, the scheduled delay must be at least the base interval and at most `queue.max_interval`. Do not carry the added jitter into the next doubling. Measure the interval from the end of the failed attempt. Persist the next due time, the basis for its calculation and the reason for the failure together.

A transaction skipped because of a mandatory hook increments the temporary failure counter used to calculate the delay, but does not increment the count of delivery attempts actually started. Even a worker failure must not trigger an immediate retry loop. Retain a traceable record of any permitted scheduling suggestion from route or delivery. A proposed time in the past must not trigger a tight retry loop. Before each assignment the scheduler checks the positive limits on waiting time, capacity and expiration.

**End of retries.** The first actual delivery attempt counts toward the attempt limit. After its exhaustion or upon expiration of the lifetime, no new attempt is started. If the next due time is at or after the expiration point, the scheduler only schedules the expiration check. An uncertain outcome remains documented as such. A time limit does not prove a rejection by the peer. For final errors, the reporting obligations from section 5 apply. The expiration of a DSN does not generate another DSN.

**Configuration changes.** Upon commit, the original acceptance time, initial delivery budget, and attempt limit are stored per job. Each locally generated DSN starts its own delivery clock at its own queue commit. Resolve the effective instance value of `queue.max_age` under `queue.retry` (default `120h`) unless a positive finite `queue.dsn_max_age` is set in that block. Omitting the override inherits the full configured duration, even when the original message has expired. Show the effective value and its source in the CLI. Restart, profile change, release, and reload do not reset age or counters. Stored due times retain their drawn jitter. New interval parameters apply at the next calculation. The history shows the configuration version used at each time.

**Lifetime acceptance tests.** With a simulated clock on each store, expect 120 hours for both job types by default. Change the instance to 192 hours and verify that new mail and new DSNs inherit 192 hours. With an explicit DSN override of 72 hours only new reports use 72 hours. Remove the override and verify inheritance resumes. Reject zero and negative durations. Generate a report when the original expires and verify its full independent budget across reload, hold and restart. Keep the attempt cap independent and never generate a recursive DSN.

**Calculation example.** The base intervals are 5, 10, 20, 40, 80, 160 and thereafter each 240 minutes. With 10% jitter, the first retry becomes due after 5:00 to 5:30 minutes. Even after 5:30 minutes, the next base remains at 10 minutes. At the upper limit, the planned interval remains at 240 minutes. Missing capacity can delay the actual start.

**Uncertain handoff.** If the connection breaks after the end of the data before the response, the next hop may have already accepted the message. The same risk exists in the event of a crash between the received 250 and the locally saved result. The state is marked as uncertain and repeated in a controlled manner. SMTP and the internal gRPC mail handoff can cause duplicates in this window. Even a lost 250 at the input can trigger a new submission. See [RFC 5321 §§4.5.3.2.6 and 6.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-6.1).

**Reports.** A Delivery Status Notification (DSN) uses a null reverse-path and includes results for each affected recipient. If the original reverse-path is already null, do not generate another failure DSN. Such failures remain visible to operators. A stable key per recipient and report event prevents duplicate local generation on restart. Release the original content only after all recipients have reached a final state and all required report data has been secured. See [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464.html).

### Bounces and requested reports

**Origin of reports.** A DSN generated by the core receives its own queue ID, `origin = system` and `message_kind = dsn`. The report refers to the original job with instance and queue ID as well as the affected recipient events. In contrast, a DSN received at the MX has `origin = external`, even after handoff by an internal hub. Neither a null reverse-path nor headers, internal IP addresses, PROXY details or mere transport via SMTP or gRPC justify system origin. The origin check remains independent of the DKIM2 check and protection against bounce loops. Even in the case of a failed own DSN with a null reverse-path, no further error DSN is generated.

A rejection in the ongoing SMTP dialog goes directly to the submitting client. SwitchPost generates no additional bounce for rejected recipients. After acceptance, the notification obligation applies for final errors or expiration of the due time, observing the reverse-path and the requested reports. Example Q17 assumes the usual error notification.

In the case of negotiated [DSN extension according to RFC 3461](https://www.rfc-editor.org/rfc/rfc3461.html), the queue stores ENVID and RET per envelope as well as ORCPT and NOTIFY per recipient. NEVER suppresses reports, otherwise SUCCESS, FAILURE and DELAY determine the desired events. At the next hop, these parameters are only transmitted if DSN extension is offered. Without support, the forwarding rules from RFC 3461 §5 apply. A relay success must not appear as confirmed mailbox delivery. Incoming reports are ordinary mail to their recipient, or go to the service that validates them; the queue draws no conclusion from them. An external queue ID alone authorizes neither a status change nor a new delivery.

**Implementation status (M3.5 WP-1, December 20, 2026).** Receive offers DSN on every EHLO and LHLO session and checks RET, ENVID (xtext, at most 100 decoded octets), NOTIFY (NEVER alone or SUCCESS, FAILURE and DELAY once each) and ORCPT (address type and xtext); a bad value gets 501 5.5.4. RET and ENVID travel with the job (both stores; PostgreSQL schema version 14), NOTIFY and ORCPT with each recipient's origin. With DSN offered, MAIL may be 100 octets and RCPT 530 octets longer than 512 on both sides (RFC 3461 §3, §5.4). Deliver sends the parameters only to a next hop that offers DSN: NOTIFY is the union of a recipient's visible origins, each split alias origin without SUCCESS (NEVER when every origin asks for none), so a merge never loses a direct request; an automatic copy gets NOTIFY=NEVER and its lease leaves with the null reverse-path at every next hop, because NOTIFY=NEVER binds only DSN-capable hops and a later hop could still report the copy to the sender (§5.2.7.4); a copy therefore carries no sender in its outbound envelope; a recipient added by an envelope change gets none; ORCPT is the first received one, or, for a recipient no origin names directly, the received address as `ORCPT=rfc822;…` when it is ASCII (§5.2.1(d)). The queue trims a lease to one control frame; the remaining recipients follow in the next lease. Reports themselves, the relayed report for a next hop without DSN and the expanded report follow in later work packages.

**Implementation status (M3.5 WP-2, December 20, 2026).** A final failure owes the envelope sender a report only for a visible recipient whose paths ask for it: a path without NOTIFY (the default FAILURE,DELAY) or with FAILURE; NOTIFY=NEVER or SUCCESS or DELAY alone owes none, on a peer refusal and on expiry alike (both stores; PostgreSQL schema version 15 column `sp_recipient.no_report`). The queue manager scans the jobs that owe a report, builds one RFC 3464 `multipart/report` per job (a human-readable part, `message/delivery-status` with Reporting-MTA, Original-Envelope-Id, Arrival-Date and per recipient Original-Recipient, Final-Recipient, Action, Status and Diagnostic-Code, ENVID and the ORCPT address decoded from xtext, and the returned header section as `text/rfc822-headers`, which ends where cleanup's header section ends (cleanup's own trace field aside), at the first empty line or before the first line that is neither a field nor a continuation; receive and the queue accept only an ORCPT a report can carry (no control character or invalid UTF-8 after decoding, a non-ASCII address only with the `utf-8` type and then written in RFC 6533 utf-8-addr-xtext, at most 900 octets written out, an address type of atext only); an ORCPT an older build stored that a report cannot carry leaves the field out, and the report still goes; a header section over 256 KiB is left out), and submits it through cleanup's normal guarded path as the `queue` role, which cleanup accepts only from `core.queue_uid`. The report has the null reverse-path, no session facts, origin `system` for `cleanup.before_queue`, a local Received field and `Auto-Submitted: auto-replied`; it goes to the received reverse-path (never the canonical sender) over the route of a served domain or else the relay host. Its publication carries a link to the original and its covered recipients and clears their obligation in the same durable step; if any covered recipient no longer owes a report, nothing is published, so a crash before or after publication neither loses a report nor sends it twice, and the original's content is released with the last obligation. A report covers at most 4,000 recipients, so its link fits one control frame; the rest follow in the next report. A report that cannot be generated (no route, cleanup unavailable or refusing) stays owed and is tried again with a backoff from 10 seconds to 10 minutes; rounds sweep all pending jobs in queue ID order with a cursor, so failing jobs never hide others. On the upgrade to this version, an obligation an older build recorded for a recipient that owes none (PostgreSQL derives `no_report` from the stored paths) is dropped at recovery and the content it kept is released. On a host where the receive and queue roles share one user, cleanup cannot tell them apart on its socket; with separate users the queue user is admitted for its reports only and refused the receive role. Deferred to WP-4 with the double bounce: a terminal path for a report that can never be generated (no route for the sender), which until then stays owed and keeps its content, headroom for reports in a full queue (a report is a normal publication and may be refused at the message or byte limit), and an age limit for obligations an older build left. Whether a recipient reached through a confidential forward is reported under its received address instead of the final one is decided with WP-3 and WP-5. The work packages below added what was missing here.

**Implementation status (M3.5 WP-3a, December 20, 2026).** A delivery (LMTP or a final-delivery route) or a relay owes the envelope sender a success report for a visible recipient with a path whose NOTIFY names SUCCESS and whose origin was not split over several recipients (a split alias is answered by the expanded report, WP-3c); a delivery or relay to a next hop that offered DSN owes none, because that hop received NOTIFY and answers it (RFC 3461 §5.2.2, §6.2.1); deliver reports the hop's DSN extension with each result, also when an egress budget held back part of the transaction. A positive reply counts as `delivered` only on a route marked `smtp.final_delivery`; LMTP alone is a relay. A path no single RCPT caused (an added recipient) neither asks for a success report nor counts as a split. The human-readable part gives no failure reason for a success, and a report with any failure keeps the undelivered subject. Success and failure obligations of one job share one report (`Action: delivered` or `relayed`, `Status: 2.0.0`, the ORCPT of the path that asked for the report) and the same publication, retry and release rules; the content stays until the last report is published. PostgreSQL schema version 16 adds `sp_recipient.success`, derived at ingest and, on the upgrade, from the stored paths of jobs with an open recipient (one statement per job); a failure the retry limits decide honours NOTIFY in the same transaction; the recovery step that drops obligations an older build recorded now touches failed recipients only. The report returns the header section, as for failures. Results now carry a `dsn` field, so deliver and the queue manager are upgraded together, as for earlier wire additions.

**Implementation status (M3.5 WP-3b, December 20, 2026).** `dsn.delay_notice` (`dsn.enabled`, default true; `dsn.after`, default 4h, from 1 second to 31 days) is modelled per instance for the queue role; the other `dsn.*` settings followed in the next work packages. Each report round records, for open recipients accepted at least `dsn.after` ago whose paths ask for it (a visible path with an origin and no NOTIFY or one with DELAY) and whose job has a reverse-path, the delay notice obligation together with its generation marker in one durable step (file store journal record `delay`; PostgreSQL schema version 17 columns `delay`, `delay_pending` and `delay_done`, `delay` derived at ingest and, on the upgrade, for open recipients). The marker is never cleared, so neither a restart nor a retry records the notice again; a final result drops a notice not yet sent. A delay notice is a report of its own (`Action: delayed`, Status from the last reply or 4.0.0, `Will-Retry-Until` the recipient's lifetime end unless held, subject "Delayed Mail (still being retried)") whose publication, marked `delayed` in the report link, discharges only the open recipients' delay obligations; a job's final obligations are reported first. The notice returns the header section. A delay notice always carries a class 4 status (the last reply's only when it was 4xx, with its Diagnostic-Code; otherwise 4.0.0 and neutral wording). Recipients under an operator hold are not marked (a hold is no delivery delay; they are marked once released), a recipient whose lifetime has ended waits for its failure report instead, and a recipient published before origins were kept counts as its own direct origin without NOTIFY. The scan runs at most every sixtieth of `dsn.after`, between one second and one minute, and records all of a round's obligations in one journal write; a store failure while recording stops the role like any maintenance failure. Disabling `dsn.delay_notice` stops new marks; notices already recorded are still sent. A cleanup older than this change refuses a delayed report link, so such notices are retried until it is upgraded. `nextDsnAt` from an authorized hook followed in WP-7a (below).

**Implementation status (M3.5 WP-7a, December 20, 2026).** An outbound hook with the grant `/envelope/to/*/nextDsnAt` may set `nextDsnAt` while a recipient is deferred, at route or delivery. A subscription that also names transmit is refused. Deliver reports it with the deferral as `delay_at`, and the queue rejects it on any other outcome as malformed. The queue keeps it per recipient (file store update field `delay_at`; PostgreSQL schema version 20 column `delay_at`) as the time when a delay notice not yet recorded becomes due. That replaces `dsn.after` past acceptance, earlier or later. Each report round marks a recipient with such a time once it has passed, and the rest at the interval as before. A later deferral without a time keeps it. A time for a notice already recorded is ignored, so it never produces a second notice. It changes neither the lifetime nor the retry schedule, and the other conditions for a notice still apply (DELAY requested, a reverse-path, not held, `dsn.delay_notice` enabled). An older file store replays the journal field as unknown and falls back to the interval. An older queue manager, however, rejects a newer deliver's report that carries `delay_at`, because the queue socket decodes strictly. That would leave the whole result batch unrecorded, so upgrade the queue role before deliver, or both together. A scanner's time alone, at route for a recipient that is already deferred, is no decision: the attempt goes on, and the time joins the result only if that is a deferral. Not yet handed to deliver: the current `nextDsnAt` before a change.

**Implementation status (M3.5 WP-3c, December 20, 2026).** An alias split over several recipients answers a path whose NOTIFY names SUCCESS with an expanded report ([RFC 3461 §5.2.7.3](https://www.rfc-editor.org/rfc/rfc3461.html#section-5.2.7.3), [RFC 3464 §2.3.3](https://www.rfc-editor.org/rfc/rfc3464.html#section-2.3.3)), because the targets receive NOTIFY without SUCCESS (WP-1). Expansion happens at RCPT, so the obligation is recorded with the publication, carried by the first visible target of each such origin (`queue.Envelope.ExpandedOrigins`; file store release record field `expand`, PostgreSQL schema version 18 column `expand_pending`); a null reverse-path owes none, and jobs published before this version owe none. The obligation holds whatever the targets' results and keeps the content until it is published. An expanded report is a report of its own after the job's final obligations and before a delay notice: one row per split origin with `Action: expanded`, `Status: 2.0.0`, `Final-Recipient` the alias address as the sender gave it and `Original-Recipient` its ORCPT; its publication, marked `expanded` in the report link, discharges only those obligations. The report never names the targets ("SMTP reject footers and soft bounce"). A target that also has a direct path forwards that path's ORCPT, never the alias's, so a DSN-capable next hop cannot pair the alias with it. A report counts rows against its bound of 4,000, so a target carrying several split origins adds one row each. An expanded report that can never be generated is part of the terminal path deferred to WP-4. A cleanup older than this change refuses an expanded report link, so such reports are retried until it is upgraded.

**Implementation status (M3.5 WP-4, December 20, 2026).** A generated report or alert (null reverse-path, `queue.ReportOf` set) that fails finally, on a refusal, at the attempt cap or at expiry, keeps a final obligation (`queue.Envelope.OwesFailureReport`; PostgreSQL derives it from `sp_job.report_of`, no schema change), while any other message with a null reverse-path owes nothing. The queue manager answers a failed bounce (a final report) with one administrative alert to `dsn.double_bounce_recipient`, else the instance's `core.postmaster` (both now in the queue view): a plain `text/plain` message with `Auto-Submitted: auto-generated`, the report's and the original's queue IDs and, per failed report recipient, its address and reason; it is no DSN and carries no part of the original. The alert's publication discharges the report's obligation (`ReportOf.Alert`, exclusive with Delayed and Expanded). An undeliverable delay notice or expanded report is routine and only discarded with the log (reason `notice_undeliverable`), and so is a bounce whose destination the alert cannot carry (`invalid_destination`). Without a destination, the failed report is discarded with the warning `undeliverable report discarded`; a failed alert is discarded with `undeliverable alert discarded`. Each entry names the queue ID, kind and reason of the discarded object. Neither causes a DSN or another alert. `Store.DropReports` is the terminal path. It checks and discharges like a publication carrying the link, records the end durably (file store journal record `drop`), and releases content that no obligation keeps. An obligation that cannot be reported is also dropped with the `report` discard log once its generation has kept failing for at least the longest backoff (ten minutes, counted from the first failure while the job stays pending) and the latest lifetime of the recipients carrying it, each extended by its holds, plus the effective DSN lifetime have passed (`queue.dsn_max_age`, else `queue.max_age`); it is never dropped while such a recipient is held, and the drop ends every kind the recipients carry. The failure history is kept in memory, so a restart of the queue manager postpones a drop by about ten minutes, never advances it. A destination the alert cannot carry is discarded before any route lookup. A report generated in time is published, however late. `queue.dsn_max_age` (1h to 720h; zero and negative values refused) sets the lifetime of a generated report or alert from its own publication; without it, a report inherits `queue.max_age`. Showing the effective value and its source in the CLI follows with the queue CLI. Reserving queue capacity for reports when the queue is full, and bounding the alert volume during a backscatter wave, are deferred to WP-4b. How a confidential forward's report is returned is decided with WP-5.

**Implementation status (M3.5 WP-4b, December 20, 2026).** A queue filled by failed mail must still take the reports that release it. Cleanup marks the preparation of a generated report or alert from its system path (`queuewire.Prepare.Report`), and the queue manager prepares it with `Store.PrepareReport`. Such an acceptance and its content may exceed `queue.max_messages` and `queue.max_bytes` by the report headroom, a twentieth of each limit and at least one (`queue.ReportHeadroom`). Ordinary mail keeps the plain limits. The mark is durable: file store prepare record field `report`, PostgreSQL schema version 19 column `sp_acceptance.report`. A report beyond the headroom is refused like any other publication and retried. An acceptance prepared with the headroom publishes only a report; ordinary mail from it is refused. Prepare now carries a `report` field, so cleanup and the queue manager are upgraded together, as for earlier wire additions. Alerts are not rate-limited: the architecture asks for one alert per failed bounce, and the report headroom bounds how many reports and alerts are queued at once, not how many arrive over time. An operator who expects such waves points `dsn.double_bounce_recipient` at a mailbox with its own filtering.

**Implementation status (M3.5 WP-5a, December 20, 2026).** A generated report with at least one final failure returns the complete original as `message/rfc822` with `RET=FULL` or, without RET, with `dsn.failure_report.dsn.default_return: full`, when the original without cleanup's trace field is at most `dsn.max_full_message_bytes` octets (default 1 MiB) and at most half the report headroom of `queue.max_bytes`, so the report fits next to its retained original even in a full queue. Otherwise, with `RET=HDRS`, for success, delay and expanded reports, and for every report on a REQUIRETLS message, it returns the header section only. A report on a REQUIRETLS message carries REQUIRETLS itself ([RFC 8689 §5](https://www.rfc-editor.org/rfc/rfc8689.html#section-5)), so cleanup now accepts that one session fact on the system path; delivery treats it like any REQUIRETLS message. The report keeps no RET or ENVID of its own. A MIME boundary that occurs in the returned message is drawn again. A report with 8bit content declares `Content-Transfer-Encoding: 8bit` on the enclosing `multipart/report` as well as on the part. Both returns omit cleanup's trace field. The limit is at most 16 MiB, since a full report travels back through hops whose own size limits SwitchPost does not know: keep it below the smallest message size limit expected on the return path. A full report refused for its size causes a double-bounce alert today; regenerating it headers-only after such a refusal is deferred to the reply catalog (WP-6).

**Implementation status (M3.5 WP-5b, December 20, 2026).** `dsn.templates` and `dsn.template_ref` are implemented as specified above. The body is the paragraph per failed or delayed recipient; recipients of other kinds in the same report keep the English text. The opening line stays; the closing reference is left out once a template paragraph is used, since the template places `{queue_id}` itself. The subject follows the leading type, failure before delay, and may use only `{queue_id}`. Every `{` and `}` must belong to a known placeholder; there is no escape. Texts are valid UTF-8 without control characters (the body may break lines), with a subject of at most 150 octets and body lines of at most 500 octets. A rendered line above 900 octets or with a control character falls back to the English text. The template paragraphs of one report are bounded to 16 KiB; further recipients get the English text. Non-ASCII text goes as UTF-8 in quoted-printable and the subject as RFC 2047 encoded words, so the report needs no 8BITMIME for its text. The reload class is `next_attempt`, like the other report settings.

**Implementation status (M3.5 WP-6a, December 20, 2026).** A recipient whose temporary failure leaves its lifetime passed or its attempt cap reached now records the local reason for the end, `expired` or `attempts.exhausted` (lifetime first), and keeps the last reply in its code fields. Its failure report says `Action: failed` with `Status: 5.4.7` and carries the last temporary reply as `Diagnostic-Code`, as in the [status table](docs/status.md); before, the report repeated the last 4.x.x status for a failed recipient. Both expiry sweeps record `expired` as well. A possible handoff that is never confirmed ends with its own reason, `handoff.uncertain`, so the uncertainty stays evident; its report says failed with 5.4.7, words the delivery as not confirmed rather than undelivered, even with a template, and names no positive or absent reply as diagnostic. The original's content reference already lasts until the report is durably stored ([WP-2](#releasing-message-content-and-removing-queue-jobs)). Confidential forwarding (AR7) is not affected yet: no confidential profile exists, and reports keep naming the effective recipient until one does.

#### Delay notices, success reports and undeliverable bounces

**Confirmed.** By default, SwitchPost generates one delay notice four hours after acceptance for each eligible recipient still pending. Each instance can change the interval or disable notices with `dsn.enabled: false`. If NOTIFY is absent, the default is FAILURE,DELAY. If NOTIFY is present, it must include DELAY to allow a delay notice. Success reports require an explicit request via `NOTIFY=SUCCESS` or a valid combination including SUCCESS. `NOTIFY=NEVER` stands alone and suppresses all DSNs for that recipient. See [RFC 3461 §4.1](https://www.rfc-editor.org/rfc/rfc3461.html#section-4.1) and [§5.2](https://www.rfc-editor.org/rfc/rfc3461.html#section-5.2). An authorized hook can reschedule a pending notice via `nextDsnAt`. The queue persists the report job and its generation marker together. Neither restarts nor subsequent retries generate the notice again.

```yaml
core.instances:
  egress:
    dsn.delay_notice:
      dsn.enabled: true
      dsn.after: 4h
    dsn.double_bounce_recipient: "mail-ops@example.org"
```

**Failure report.** Temporary delivery failures initially trigger retries. On permanent failure or queue expiration, send the permitted failure DSN for the affected recipients only to the original envelope sender from MAIL FROM, never to the From header address. If NOTIFY is present, it must include FAILURE. The DSN itself uses a null reverse-path. Never send a bounce in response to a null reverse-path.

**Administrative double-bounce alert.** A temporary failure to deliver a locally generated bounce follows its DSN retry profile. Only permanent failure or expiration triggers a single separate administrative alert to a configurable destination. This alert is distinct from a DSN and does not automatically include a copy of the third party’s original message. `dsn.double_bounce_recipient` overrides the effective `core.postmaster` address, which may be inherited. If no destination exists, end processing by logging the undeliverable bounce as discarded. If the administrative alert itself fails permanently after any temporary retries or expires, log that alert as discarded. In either case, the terminal entry includes the queue ID, reason and type of the object actually discarded. Generate neither a DSN nor another administrative alert.

**Acceptance tests.** Use a simulated clock and restart before and after the four-hour mark. Expect exactly one notice for a still-pending recipient and none for completed recipients. Test a custom interval, disabled notices, absent NOTIFY, FAILURE alone, SUCCESS alone, combinations of events and NEVER separately. Verify failure report destination and scope with a different From header, partial success and expiration. Test a null reverse-path, temporary and permanent bounce delivery failures and DSN expiration. Verify a single administrative alert across restarts with both inherited and overridden destinations. For a missing destination or permanent alert failure, verify the corresponding discard log and termination of the chain.

#### Optional templates for failures and delays

**Confirmed.** Without configuration, SwitchPost uses built-in English templates. An instance can select a freely named block under `dsn.templates` with `dsn.template_ref`. Subject and text are individually overwritable per report type. For every missing field and every omitted report type, the English default applies.

```yaml
dsn.templates:
  kundenpost:
    dsn.failure:
      dsn.subject: "Delivery failed"
      dsn.body: |-
        Your message to {recipient} could not be delivered.
        Reason: {reason} ({status_code})
        Reference: {queue_id}
    dsn.delay:
      dsn.subject: "Delivery delayed"
      dsn.body: |-
        Delivery to {recipient} has been delayed.
        Reason: {reason} ({status_code})
        We will try again.
core.instances:
  egress:
    dsn.template_ref: kundenpost
```

**Limits.** The templates only shape the subject and the human-readable text. The engine continues to decide on report obligation, status codes, machine-readable MIME part, RET, REQUIRETLS and size limits. The [SMTP reject footers](docs/status.md#safe-text-customization) are independent of this. No free execution of expressions or unchecked adoption of foreign diagnoses.

**Placeholder syntax.** `{recipient}` is the address the report recipient is authorized to see, `{reason}` a locally worded explanation, `{status_code}` the established DSN status and `{queue_id}` the original job’s queue ID. When several recipients are affected, render a separate paragraph for each permitted recipient with that recipient’s own result. Restrict the shared subject to report-wide information such as the queue ID. Never disclose unrelated recipients, hidden alias targets or other recipients’ Bcc addresses. Produce separate reports where visibility rights differ.

**Validation.** Check references, permissible fields and placeholders during loading. Unknown or ambiguous names, invalid placeholders and line breaks in the subject prevent activation. Even after inserting the checked values, check the subject for CR, LF and other control characters as well as the output for length. A faulty reload leaves the last valid version active.

#### Returning the original message in locally generated failure reports

**Required per instance.** `dsn.failure_report` determines the scope of the third MIME part of self-generated DSNs with at least one finally failed delivery. The setting changes neither the reporting obligation nor the RET parameter transmitted when forwarding the original message. The SMTP envelope of the DSN itself contains no RET ([RFC 3461 §6.1](https://www.rfc-editor.org/rfc/rfc3461.html#section-6.1)).

```yaml
core.instances:
  egress:
    dsn.failure_report:
      dsn.default_return: headers
      dsn.max_full_message_bytes: 1048576
  internes-relay:
    dsn.failure_report:
      dsn.default_return: full
      dsn.max_full_message_bytes: 5242880
```

**Selection according to [RFC 3461 §4.3](https://www.rfc-editor.org/rfc/rfc3461.html#section-4.3) and [§6.2](https://www.rfc-editor.org/rfc/rfc3461.html#section-6.2).** Only in the absence of a RET does `dsn.default_return` apply with the default `headers`. An explicit `RET=HDRS` allows only headers even with local `full`. With `RET=FULL` or effective default `full`, return the complete original message including attachments up to and including `dsn.max_full_message_bytes`. Above that, return only the headers, no truncated body. The bytes of the original version to be embedded including headers and the separator line before packaging as a report are decisive. The positive finite limits of 1 and 5 MiB are examples. Pure success or delay messages contain at most the headers.

**Protection and storage.** REQUIRETLS mandates a headers-only return even for FULL under [RFC 8689 §5](https://www.rfc-editor.org/rfc/rfc8689.html#section-5). Privacy, Bcc isolation, DKIM2 and the version authorized for the recipient remain binding. Keep a separate reference to the headers or complete content until the report is durably stored. Once the necessary data is independently secured, release the original reference. A headers-only return is built from the original in the same step that stores it, so the original stays complete until then and no longer. [Block reclamation](#releasing-message-content-and-removing-queue-jobs) must wait until the last use.

**Acceptance tests.** Without RET for small mail, expect only headers for `egress` and the entire mail for `internes-relay`. Both standards with explicit HDRS and FULL override. Check one byte value below, exactly on and one above the limit per instance. Test REQUIRETLS with FULL, pure delay message, hidden recipients and unchanged RET forwarding at the DSN-capable hop. During restart during report generation, obtain the required original version and check the reference release after securing.

### DKIM2 and the DSN return path

**Own integration.** For DKIM2, a separate connection to a DKIM2 daemon is intended. It includes the entry check, the formation of recipient-specific copies, the signing of the final outbound delivery versions, as well as the checking and signing of delivery reports including the embedded original data. SwitchPost assigns the copies to the authorized recipients, maintains Bcc limits, and is responsible for the queue, report generation, and reverse-path. The role chain with the pinned daemon is qualified with `make dkim2-qual`.

The basis is the [working group draft-ietf-dkim-dkim2-spec-11, section 16](https://datatracker.ietf.org/doc/html/draft-ietf-dkim-dkim2-spec-11#section-16), which the pinned daemon implements (M3.5 WP-7c; draft -09 was tested on December 16, 2026). The following rules concern the draft profile. In particular, its security guarantees only apply after successful preliminary verification of the original message.

1. **Generation.** The reverse-path results from the decoded `mf=` of the highest-numbered DKIM2 signature of the original. If the reverse-path is empty, no DSN is generated. The signature domain of the DSN must match a recipient domain from `rt=` of the same original signature according to the relaxed comparison rules of the draft.
2. **Construction.** The DSN itself has a null reverse-path, its own Message-Instance and DKIM2-Signature fields and three parts in multipart/report. The human-readable text and message/delivery-status are followed by the unmodified original or its headers. The queue must therefore distinguish the version received at ingress from later filter and delivery variants.
3. **Verification.** If the report and the embedded message are DKIM2-signed, SwitchPost has the DKIM2 daemon check in particular the signature domain of the first DSN signature against the last original recipients, its own last original signature based on `d=` and `mf=`, as well as the embedded header hashes. If verification fails, forwarding is prohibited. Before acceptance, 550 with 5.7.x is intended for this, and 4xx for temporary DNS problems.
4. **Optional forwarding.** A forwarder removes references to the forwarding destination from the text and status, restores the previous message without its own changes and signatures, and uses only the original headers if the body is not reconstructible. A new DSN with exactly one signature of its own and one Message-Instance is sent to the previously determined hop. Without DKIM2 fields in the original, the classic DSN processing applies.

Use the capability-separated DKIM2 contract and evidence lifecycle below. Only enable operations verified against the selected daemon build. The hook event `dsn` provides a processing point. SwitchPost remains responsible for correct assignment, verification, and loop avoidance.

**DKIM2 adapter qualification.** Pin the daemon version and negotiate separate verification, recipient-copy, signing and generated-report capabilities. Bind each response to the instance, immutable input digest, operation and authorized recipient subset. Check every returned variant before sealing. Keep keys in the daemon. A response is bound to its request by the request itself, one exchange on one authenticated connection, and by the digests of the batch contract where one request covers several copies. SwitchPost keeps no correlation evidence of its own: a returning report is validated by the daemon against the signatures the embedded message carries, and a return address of the forwarding service against its own signed plan. A required capability failure defers the operation. Invalid output never replaces the source.

The pinned `dkim2` tag `v0.5.0` (commit 7b9dcf55, draft -11; `cmd/dkim2d/README.md` and `docs/specs/openapi/dkim2d.yaml`) documents `POST /v1/dsn/switchpost/sign` for the local failure-report generator. Use its dedicated loopback HTTP/1.1 endpoint and separate `server.switchpost_dsn_sign_capability_file`. Only that generator can send `X-DKIM2-SwitchPost-DSN-Sign-Capability` with the protected 32-byte value encoded as unpadded base64url. Exclude it from traces, logs, generic workers and SMTP input. Apply no Postfix-specific exception. Test wrong capability, externally supplied report, cross-instance replay, changed bytes, hidden recipients and signing failure against the pinned daemon before enabling each operation.

**Implementation status (M3.5 WP-7c1, December 20, 2026).** `internal/dkim2` is the client of the pinned daemon for the routes `/v1/process`, `/v1/sign`, `/v1/revise` with its batch form, and `/v1/dsn/switchpost/sign`.
- It accepts an `http://` loopback IP literal with a port, the daemon's loopback listener mode, or since M12.5 an `https://` private IP literal, its private-network mode.
- Each route has its own 32-byte capability, sent as unpadded base64url, and two routes may not share one.
- Each route has its own 32-byte capability, which formats and logs as redacted.
- It uses HTTP/1.1 without keep-alive, proxy, redirects or compression.
- Every request carries the exact message bytes and the envelope as RFC 5321 paths: `<addr>`, and `<>` for the null path. The daemon's limits apply: 2,000 recipients and 256 octets per bracketed path.
- An answer is used only if all of these hold:
  - it is strictly decoded: exactly one JSON value, no unknown or duplicate member, and the processing results are objects;
  - it names API v1, draft -11 and the route's operation;
  - result and disposition are coherent: pass with accept or continue, fail or permerror with reject, temperror with tempfail;
  - its action plan is closed. A signature is Message-Instance, DKIM2-Signature and at most one X-DKIM2-Info, in that order, only on an accepted pass. Processing gives at most one Authentication-Results, only when one was asked for and only for the requested authserv-id. No value may contain a control character.
- Reject and tempfail stand even on HTTP 200.
- HTTP 204 means unsigned, and its rules depend on the route:
  - on sign, no policy applies and no reason is given;
  - on the report route, it must carry one of the three closed reasons;
  - revise never answers 204.
- HTTP 413 is a distinct error, because a retry would get the same answer.
- 503, 408 and a body that times out are temporary. Broken framing is an invalid answer. Any other refusal or invalid answer is an error that names the route and status only, never a capability or the message.
- WP-7c2 calls the sign route from deliver, WP-7c3 the process route from receive (next paragraphs). Transit revision and report signing follow with WP-7c4.

**Implementation status (M3.5 WP-7c2, December 20, 2026).** Originator signing of submitted mail.
- `dkim2.daemon` per instance: `dkim2.enabled`, `dkim2.endpoint` (`http://` with a loopback IP literal and a port), `dkim2.tenant` (the daemon's tenant pattern), `dkim2.sign` with `dkim2.sign_capability` (a protected file of the daemon's 32 raw bytes, read by deliver at start) and `dkim2.timeout` (100 ms to 30 s, default 3 s). An enabled daemon without `dkim2.sign` or `dkim2.verify` (WP-7c3) is refused. The proposed keys for copies and report signing stay refused as unknown fields.
- The queue marks a lease for signing when the instance signs and the message was submitted by an authenticated account (`Envelope.Account`). A generated report or alert and automatic copies are never marked. Such a lease carries one recipient, and the others stay due for their own leases. The envelope cannot prove which recipients are blind, so each signed copy names only its own recipient in `rt=` (draft -11 §10.6; dkim2d signs one recipient per copy for the same reason). The cost is one transaction per recipient.
- Deliver signs a marked lease once per attempt, before any connection:
  - the exact stored bytes, the outbound reverse-path and the recipient, the configured tenant and the reverse-path's domain in lower case as the signing domain;
  - the accepted plan's fields are prepended above the topmost field, each fold point the daemon marks restored as CRLF TAB, and SIZE declares the signed copy; a field with a physical line over 998 octets refuses the plan;
  - every exchanger tried in the attempt gets the same signed bytes.
- A null reverse-path (except of `dkim2.null_sender_accounts`, M12.5 below), an address literal or an internationalized address leaves unsigned, as does the daemon's 204 ("not my domain"). A daemon error or invalid answer (`dkim2.unavailable`), reject or tempfail (`dkim2.refused`) defers before any connection. HTTP 413 fails the recipient permanently (`dkim2.too_large`, 554 5.3.4).
- Upgrade deliver first or both together: an older deliver refuses a lease with `sign` as an unknown field, so a copy is never sent unsigned by accident.
- Deliver holds a signed copy in memory for the attempt and never reads one over `dkim2.message_bytes` (default 32 MiB, the daemon's `server.message_bytes`): it fails with `dkim2.too_large` without a daemon call. `dkim2.working_set_bytes` (default 512 MiB, at least four times the message limit) bounds what all attempts hold together, four times each copy's length from the read to the attempt's end; an attempt waits for room before it fetches the content, at most 30 seconds (then `dkim2.busy` defers it), keeps only the copy and its fields once the daemon has answered, and drops the copy before it returns the room, and the end of the attempt, a lost lease or shutdown interrupts both the wait and a stalled read. Set `dkim2.message_bytes` to the daemon's value and at least the instance's message limit, or larger submitted mail bounces.
- A request the daemon refuses (HTTP 4xx other than 408 and 413, for example a wrong capability) defers as `dkim2.rejected` and logs an error, apart from an outage (`dkim2.unavailable`).
- Signing runs before the connection on every attempt, so a destination that stays down costs one daemon call per retry and recipient. Copies to local routes (LMTP) are signed as well; a later work package may restrict signing to routes that leave the instance.
- The capability is read at start. A daemon generation with a new `sign.cap` needs a deliver restart.
- The role chain is qualified against the pinned daemon with `make dkim2-qual`. Report signing, transit revision and fan-out batches follow below.

**Implementation status (M3.5 WP-7c3, December 20, 2026).** Inbound verification ("Verify before modifying").
- `dkim2.verify` with `dkim2.process_capability` (the daemon's `process.cap`, its own protected file: a configuration naming the sign capability's file for it is refused, so a leaked value never opens a second route) and `dkim2.authserv_id` (the Authentication-Results authority; empty is `core.hostname`, compared without regard to case). Receive reads the capability at start.
- Receive verifies every message of a session without an authenticated account, on every listener; submitted mail is signed on the way out instead. Such a transaction is spooled, and RCPT stops at the daemon's 2,000 recipients with 452 4.5.3, so an envelope never fails after DATA.
- At the end of DATA, before any end-of-message rule, Milter change, MTA hook or Lua entry, receive keeps the message exactly as received, with MAIL FROM and every RCPT as the client wrote them (the bare `<Postmaster>` without its brackets), and removes every received Authentication-Results field whose authserv-id is the configured one ([RFC 8601 §5](https://www.rfc-editor.org/rfc/rfc8601.html#section-5); a token or a quoted string, compared without regard to case or one trailing dot) in one rewrite. The end_of_headers rules then see the header without those fields, as do Milter filters and MTA hooks, which read the spool at the end of the message, so their index-based changes address the header they saw. Fields of other authorities stay.
- The daemon's process route is called last, over the kept bytes: after every rule, filter and hook has decided and after cleanup accepted the transaction, right before the content transfer; a header that their changes made unusable defers before the call, and a refusal by the daemon cancels the transaction at cleanup. A deferral by a local rule or by cleanup's admission therefore leaves no record at the daemon, and the client's retry is not reported as a replay (draft -11 §15.1: a re-sent message the daemon has seen once is rejected). Only a local disk error while writing the daemon's field, a failure of the transfer or the commit, or a lost 250 can still meet the replay check on retry; that is inherent in replay counting. The consequence is that the end_of_headers and end-of-message rules do not see the daemon's result.
- accept and continue go on, with the daemon's field, if any, on top of the header as it is then, its fold points restored. A filter of `smtpd.finding_sources` (M17.4) may report SPF, DKIM, DMARC and ARC under the same authority.
- reject refuses (`message.denied`, 550 5.7.1); tempfail, an outage, a refused request or an answer outside the contract defer (`message.deferred`, 451 4.7.1). A refused request (a wrong capability) logs an error. The daemon's HTTP 413 is 552 5.3.4, because a retry gets the same answer. Nothing is published in any refusal, and the session continues.
- A message over `dkim2.message_bytes` is refused unverified (552 5.3.4, "Message too large to verify"), because accepting it would let large mail bypass the check; soft bounce makes it 451 4.7.0 like any local policy refusal after the content. With verification, `dkim2.message_bytes` is thus the effective size limit of all mail no account submitted; configuration warns (`signing_limit`) when it is below the message limit, and EHLO still advertises the message limit.
- A verification holds four times the message length of `dkim2.working_set_bytes` from the end of DATA until the daemon has answered, taken at once: a smaller first reservation that grew before the call would let concurrent sessions deadlock. The charge therefore also covers the end-of-message stage, while only the kept copy exists; slow filters with large messages can make other verifications wait. One message always fits, because the working set is at least four times `dkim2.message_bytes`. The budget belongs to the receive role and is shared by all its configuration generations; deliver has its own, so the setting bounds each role process. The wait for room and the daemon call end with the session deadline.
- Limits: forged fields are removed only in verified transactions and on an instance with `smtpd.finding_sources`; elsewhere mail an account submitted and mail of an instance without `dkim2.verify` keep them. Unauthenticated internal relays are verified but never signed. A reject is logged without the daemon's reason.
- The daemon's disposition is all receive takes from it, and mail an account submitted is not verified.

**Implementation status (M3.5 WP-7c4a, December 20, 2026).** Signing generated reports.
- `dkim2.sign_reports` with `dkim2.dsn_capability` (the daemon's SwitchPost DSN capability, a third protected file; configuration refuses one file for two routes, also across instances, so no other role reads it). An enabled daemon may run report signing alone.
- Only the queue manager holds the capability: its report generator signs each failure, success, delay and expansion report right after building it and before submitting it to cleanup, and nothing else asks the DSN route. Delivery workers never see the capability. The administrative alert is not signed; it answers no original signature.
- The request is the exact built multipart/report, the null reverse-path and the one recipient, the original's reverse-path, which the daemon requires to equal the reported signature's decoded `mf=` (rule 1 above). The daemon chooses the signing domain from that signature's `rt=` (draft -11 §16.2) and checks the report's From; SwitchPost names no domain. Cleanup's trace field then goes above the signature, like any later hop's.
- The delivery-status part follows the RFC 3464 grammar's order, extension fields last (`X-SwitchPost-Queue-ID` after Arrival-Date, Will-Retry-Until after Diagnostic-Code): the daemon's strict profile refuses another order.
- The daemon's 204 (`unsigned_original`, `delivery_status_identity_unavailable`, `delivery_status_from_not_authentic`) and a final refusal (reject, permerror) send the report unsigned, as a classic RFC 3464 notification. The daemon's default refuses every report on an original without a DKIM2 signature; following it would drop ordinary bounces, which is worse than the bounce without DKIM2. A report that returns neither the original nor its headers (two parts) and one over `dkim2.message_bytes` leave unsigned without a call. Each unsigned report is logged with its reason.
- tempfail, an outage, a refused request (wrong capability), an answer outside the contract and a full working set keep the report for the generator's next attempt, with its backoff. Once signing that report (the job's obligation of one kind) has failed for 10 minutes (the generator's longest backoff; earlier failures of other kinds and of the job's other reports do not count), the report leaves unsigned, logged as a warning; the terminal path waits for that. After an outage or a timeout the generator leaves the daemon alone for 30 seconds, so a hung daemon costs one timeout, not one per report; an invalid answer concerns only its report. A refusal is logged with the daemon's result and disposition. The double-bounce alert is never signed. Signing holds four times the report in the queue role's own `dkim2.working_set_bytes` while the daemon works.
- Limits: the embedded original is the stored copy, which may carry the receiving Authentication-Results field and Milter, hook or Lua changes; a changed body or signed field makes the daemon refuse, and the report leaves unsigned. The recipient linkage needs an Original-Recipient or Final-Recipient in the reported `rt=`: Final-Recipient is the received address (WP-7c5c), and Original-Recipient appears only with ORCPT; an envelope change of the sender breaks the `mf=` match (BR4). Both end unsigned. Whether the daemon accepts the plain case, only top fields added, is part of the qualification run (WP-7c5); enable report signing after it.

**Implementation status (M3.5 WP-7c4b, December 20, 2026).** Transit revision of one-to-one forwards.
- `dkim2.forward` with `dkim2.revise_capability` (the daemon's revise capability, its own protected file, read by deliver alone) and `dkim2.forward_return` (a local part, such as `forward-bounces`).
- The queue marks a copy forwarded and gives it a lease of its own when all of these hold: nobody submitted the mail and it is no generated report; the reverse-path is not null (the daemon never revises `<>`); the route is no final delivery and no LMTP; the recipient has one visible path whose received address it replaced; that received RCPT led to no other recipient; and it is the message's only such forward on an onward route, because two revised copies of one message without the exploded flag read downstream as a replay (draft -11 §12.5). The lease carries the received MAIL FROM, this copy's received address (the daemon checks it against `rt=` as a subset) and the forwarder-owned reverse-path `forward_return@<received recipient's domain>`.
- Deliver reads the copy whole. Without a DKIM2-Signature field in its header section it leaves unchanged with the received reverse-path, as classic forwarding: the daemon revises only what it can verify. Otherwise deliver calls `/v1/revise` with the received envelope as `incoming_smtp`, the outgoing envelope (the forwarder-owned reverse-path and the one recipient) as `smtp` and the received recipient's domain as the signing domain, so `d=` and `mf=` align and custody follows the received `rt=`. The daemon's fields go on top and the copy leaves with the forwarder-owned reverse-path, without the originator's ENVID, RET, NOTIFY and ORCPT: under a new reverse-path they are not derived from the original (RFC 3461 §5.2.7.1, §5.2.7.4), so the queue owes a requested success report itself, as for a next hop without DSN.
- Bounces from later hops return to that address, never to the originator, so later hops never report a hidden destination back (draft -11 §16; rule 4 above makes passing them on optional). The operator provides a mailbox or alias for `forward_return` at every domain that forwards. A failure of the copy before it leaves is still reported by SwitchPost to the received reverse-path, as before.
- A refusal (reject, permerror) fails the copy with 550 5.7.1 (`dkim2.revise_refused`): forwarding a signed message the daemon refused to vouch for would pass a failed verification on (rule 3). tempfail, an outage and a refused request defer; a copy over `dkim2.message_bytes` fails with 554 5.3.4. An older deliver refuses the lease field.
- A copy the daemon cannot take is not marked and leaves unrevised: a path over 254 octets, a non-ASCII sender or received address, or an address literal as the received domain. The forward test compares the local part exactly and the domain without regard to case, so a local-part rewrite is a forward. A recipient-triggered bcc rule on the received address makes the forward a fan-out, which is not revised.
- The daemon verifies the stored copy, which carries local changes (Milter, hooks, Lua). A change to signed content makes it refuse, and the copy then fails with 5.7.1 where it would have been forwarded with `dkim2.forward` off. Enable forwarding only where filters leave the signed fields and body unchanged; the qualification run (WP-7c5) covers a content-changing filter.
- Every one-to-one forward gets a lease of its own and is read whole before deliver can see whether it carries a signature; on an alias-heavy instance with mostly unsigned mail this multiplies transactions. A cleanup flag for DKIM2 evidence would avoid it (not implemented).
- Limits: a fan-out revises through the batch route below. Received DKIM2-signed reports at `forward_return` are passed on by the daemon project's adapter (M12.5 below); without it they stay in that mailbox. Whether the daemon accepts the stored copy and the reconstructed received envelope is part of the qualification run (WP-7c5).

**Implementation status (M3.5 WP-7c4c, December 20, 2026).** Fan-out revision through the daemon's batch route.
- `dkim2.batch_revise_capability`, the daemon's batch revise capability, a fifth protected file read by deliver alone, enables `/v1/revise/batch` next to `dkim2.forward`. Without it a fan-out leaves unrevised.
- A message is a fan-out when it has forwarded copies on onward routes (one visible path whose address the copy replaced) and is not the single one-to-one forward the revise route takes: one received RCPT leading to several recipients, or several received RCPTs each forwarded. Two copies revised alone would read downstream as a replay without the exploded flag.
- The queue plans the complete actual copy set: every recipient of the message is one copy, a local one on a final or LMTP route with the received reverse-path (it may merge several received paths), a forwarded one with `forward_return@<its received recipient's domain>` under that domain. A set the batch route cannot take leaves every copy unrevised: an automatic copy (an archive bcc rule disables batch revision for the message), an onward copy that is no forward, more than 32 copies, a non-ASCII or over-long path, an address literal as a received domain, a plan over 48 KiB of the lease frame. Each forwarded copy keeps its own lease, carrying the plan, the received envelope (the received addresses in RCPT order) and its own ID.
- Deliver reads the bounds the daemon advertises (`GET /v1/revise/batch/capabilities`) and sends the stored copy, marked `raw_rfc5322`, as the original and as every copy, encoded once into a request buffer of its exact size. A set over the aggregate or request bound, or over the working set, is not sent and its copies leave unrevised, as without the batch route: the limit is SwitchPost's, not a failed verification. With the daemon's defaults this holds above roughly 17 MB for 3 copies and 2 MB for 32. The answer must name the plan's binding (a SHA-256 over the plan with message digests), the original's digest and a coherent result; an accepted pass carries one output per forwarded copy in request order, each matching the copy's digest, inserted at offset 0, of at most three complete Message-Instance or DKIM2-Signature fields that rebuild the result digest. The copy leaves with its own fields and reverse-path and without the originator's DSN parameters, as a one-to-one forward does.
- Every attempt of every copy asks the daemon again: the daemon signs the whole set each time, and SwitchPost keeps no signed output across attempts (the daemon's client workflow leaves that to the delivery owner). An attempt first holds one copy's charge; once the copy shows DKIM2 evidence it raises the reservation to `4 + 2 × (copies + 1)` times the copy's length of `dkim2.working_set_bytes`, so an unsigned fan-out leaves classically without the batch charge. The cost grows with the square of the forwarded copies: each asks for every signature on every attempt.
- The sign, revise and batch requests carry `message.fidelity: raw_rfc5322`, which the daemon requires; the report route takes none.
- A retry after a possible handoff cannot be told from a duplicate: the receiving daemon refuses every second arrival of a message, the same bytes or a new revision, as a replay (observed in WP-7c5a). If the first copy was accepted and its reply lost, the retry is refused permanently although the recipient has the message (finding F1).
- Outcomes as for a one-to-one forward: a refusal fails each copy with 5.7.1, tempfail and outages defer, a deliverer without the capability defers with `dkim2.unavailable`.

**Implementation status (M12.5, December 23, 2026).** Private network and automatic mail.
- With `dkim2.endpoint: https://<private IP>:<port>` the client speaks TLS 1.3 and verifies the daemon by `dkim2.server_name` and the CA of `dkim2.tls_profile_ref`. The daemon wants a certificate with that one DNS name below an intermediate CA. It signs SwitchPost's own reports on its loopback listener only, so `dkim2.sign_reports` with a private endpoint is refused.
- Mail with the null reverse-path that an account of `dkim2.null_sender_accounts` submitted (automatic replies, Sieve notifications, disposition notifications) is signed for the domain of its one From mailbox, `mf=<>`. Such an account may write any author, so list only a mailbox server's own. The daemon must admit it too (`signing.policy.originator.null_sender: header_from`). A message without one plain ASCII author, one already signed with DKIM2, a delivery status report and one the daemon does not admit leave unsigned, as before; an outage defers.
- Qualified against the pinned daemon (`make dkim2-qual`, "private listener and null sender"): both kinds verify at the destination, and another author's domain, a delivery status report, a daemon without the policy and a server of another name are refused.

- Received signed reports are passed on (draft -11 §16.3) by the daemon project's own `dkim2-dsn-propagator`, which SwitchPost does not duplicate: a transport map sends the return addresses alone to its LMTP socket, one recipient per transaction, and the rebuilt report comes back on a `smtpd.prepared` listener, which verifies and changes nothing. `TestDKIM2RoleChain/propagation` shows it with the pinned programs: a refusal behind the second forwarder reaches the originator as one report signed by the first one, about the address the originator wrote to, without the address behind it.

**Implementation status (M3.5 WP-7c5a, December 20, 2026).** Qualification of the client against the pinned daemon.
- `make dkim2-qual` builds dkim2d v0.5.0 from a read-only checkout without network and runs one daemon per synthetic domain (originator, two forwarders, destination) with its own keys, published by a DNS authority on loopback ([toolchain](docs/developers/toolchain.md)).
- Qualified: originator signing, two one-to-one revisions verified at the destination; a batch revision whose two external copies verify alone, each signing only its own recipient in `rt=` and the forwarder's path in `mf=` (both decoded); a failure report built by SwitchPost's report builder, signed through the SwitchPost route and verified at the originator, also below a later trace field, and signed over a stored copy with receive's trace and Authentication-Results fields on top; a report on an unsigned original, a capability of another route, changed body bytes and a received recipient outside `rt=` refused (the capability as a refused request, the others as fail or permerror with reject on HTTP 200).
- Found and fixed: the client required a Message-Instance in every signing plan; a revision of unchanged bytes answers with DKIM2-Signature alone (draft -11 §9, OpenAPI ActionPlan).
- Observed: the first hop after the originator does not check replay (replay class `not_eligible`); a later hop refuses any second arrival (`replayed`, reject). The client now reads the closed replay class into the verdict, for logs and the qualification.
- Finding F1, fixed: a recipient leased again from the uncertain state keeps `doubt` until it is final (PostgreSQL schema version 21 column `sp_recipient.doubt`; the file store derives it from the journal). A permanent refusal keeps its reason and reply, but the failure report calls it unconfirmed ("Delivery Not Confirmed"); a later local end is `handoff.uncertain`. Upgrade the queue before rolling back: an older binary refuses schema 21, and an older file store build drops the doubt.
- Not yet qualified: the deliver and queue roles end to end against the daemon (the planned copy set, the received envelope from the stored job, a content-changing filter), which WP-7c5b covers on a public test installation.

**Implementation status (M3.5 WP-7c5b, December 20, 2026).** End-to-end qualification against an independent peer.

**Implementation status (M4.3 WP-3, December 20, 2026).** A DKIM2 chain through two SwitchPost forwarders is qualified at role level (`make dkim2-qual`, `TestDKIM2RoleChain`): each forwarder runs the four role programs with its own pinned dkim2d v0.5.0, keys and replay state, in a container without network and with a DNS authority for the synthetic keys. A message the originator signed is verified and revised by both forwarders and verifies at the final receiver; its three signatures carry, decoded, each hop's own `rt=` and `mf=` (the forwarders' return paths). An alias at the first forwarder that expands to two forwards gives two copies, each revised for one recipient at both forwarders; each verifies alone at a receiver that advertises LIMITS RCPTMAX=1, and each copy's three signatures carry exactly its own recipient per hop, so none names the sibling's addresses. A LIMITS split of a revised copy cannot arise: a revised or signed copy always carries one recipient (one recipient per revision and signed lease), so the milestone's split clause is met by construction. A forward the second forwarder refuses at RCPT makes the first one generate a failure report to a sender whose domain arrived as a U-label (with SMTPUTF8, signed by the originator for the A-label paths): the returned header shows the first forwarder verified that transaction, the report names the received recipient and the remote reply, goes to the A-label as an ASCII message, signed with the delivery status key, and verifies at the originator. The client-level qualification (`TestDKIM2Qualification`) runs first in the same target.
- A public test installation for one test domain: all four roles, dkim2d v0.5.0 on loopback, Nauthilus of its own for one synthetic account, an LMTP sink. The peer is an independent public DKIM2 reflector, whose own dkim2d signs with Ed25519.
- Qualified:
  - Originator signing of submitted mail (i=1, RSA). The reflector verifies it, answers with its own hop (i=2), and receive verifies the reflection (`dkim2=pass`) before the sink stores it.
  - A first attempt that ended `mx.unreachable` before the network path existed was signed again on its third attempt and accepted.
  - Fan-out revision through the batch route: two copies to two reflector addresses, both accepted and reflected back with four signatures, verified on receipt. The peer's replay class was `indeterminate`, so this shows acceptance, not how the peer classes exploded copies.
  - One-to-one revision through the revise route, also after the reflector's content-changing hop: the peer verifies the revised copy (`pass`, a different implementation and key type) and then refuses it as `replayed`, because this topology brings the same message to the same verifier twice. Acceptance of a first arrival at a third verifier is not demonstrated here; the local `dkim2-qual` chain (WP-7c5a) covers it between pinned daemons.
  - Signed failure reports on a local refusal of a reflected message, with the whole original (RET=FULL) and with the header section (the default): the daemon's evidence stages pass (`authorized`) and the report leaves signed.
- Finding F2, fixed: the returned header section kept the empty line that ends it, so the text/rfc822-headers part carried a body separator. dkim2d verifies a headers-only original only with header-only framing, and refused every such report at embedded verification. The part now ends with the last header field (RFC 5322 §2.1, RFC 6522 §4), for every report. `dsn.default_return` is unchanged by signing.
- Finding F3, fixed in WP-7c5c (AR7 closed): a report on a forwarded recipient failed the daemon's recipient linkage, because Final-Recipient named the forward target. RFC 3464 §2.3.2 requires the address as the reporting MTA received it, and RFC 3461 §6.3 (e) the recipient address from the envelope; when SwitchPost expanded the alias or rewrote the address itself, that is the received address. Final-Recipient now names the received address of the path that asked for the report, the same path ORCPT comes from (the first asking path with an ORCPT, else the first asking path), for every report row; the forward target stays out of the sender's report. Original-Recipient still appears only with ORCPT (RFC 3461 §6.3 (d)). Members of one fan-out that end alike share one row under the alias address; a partial failure of a fan-out reports the failing outcome under the alias without saying that other targets succeeded. A destination reached by several received RCPTs gets one row, under the first that asked (the first with an ORCPT), as [Reports and blind recipients](docs/addresses-and-provenance.md#reports-and-blind-recipients) states. Upgrade note: a report template's `{recipient}` now expands to the received address as well. On the development stack a report on a refused forward now leaves signed (`authorized`).
- Observed: the queue logs a deliver connection that ends while it streams content as a warning (`queue connection failed`, EOF or reset). The e2e runs show the same and the outcomes are correct; the noise stays for M3.6 logging.
- Deviations of the test installation only: receive served loopback only in that build (public listeners since M5), so a forwarder takes the public port and receive sees `127.0.0.1` as every client; dkim2d keeps replay state in memory; all roles run as one user in one container, so the capability separation of a production installation is not exercised.




## 6. External interface boundaries

| Required interface | Task | Boundary |
|---|---|---|
| Nauthilus Generic Policy API | Retrieve structured decision regarding subject, resource, and context of a stage | SwitchPost checks and executes the decision. No authentication and no direct queue access by the API |
| [Postfix Policy Service](https://www.postfix.org/SMTPD_POLICY_README.html) | Pass SMTP context as attribute pairs and evaluate an action. DUNNO continues the rule list | No content stream and no access to the queue state |
| [Milter](https://www.postfix.org/MILTER_README.html) | Provide events and negotiated macros from connection start to message end. Check permitted changes to envelope, headers, and content before acceptance | Only allow negotiated actions. No control over subsequent outbound delivery attempts |
| MTA Hooks | Involve external services at reception and outbound delivery, including routing, transaction-related content changes, and reports | Only registered phases, authorized data, and explicitly granted modification rights |

### Nauthilus Generic Policy API

**Verified contract.** In the local Nauthilus project, `api/policy/v1/policy.proto` defines the unary call `nauthilus.policy.v1.PolicyDecisionService/Evaluate`. The registration is located in `server/handler/grpcauthority/server.go`. The alternative HTTP contract for `POST /api/v1/policy/decisions` is documented, among other places, in the route test and in `server/openapi/spec_test.go`. SwitchPost selects the transport per connection. A timeout does not automatically lead to a second evaluation via the other transport.

**Division of tasks.** Nauthilus evaluates the submitted request. SwitchPost determines the trusted context and executes the result within the stage. The identity of the calling service remains separate from the identity of the logged-in mail user. The adapter complements Lua, Postfix Policy Service, Milter, and MTA Hooks. It passes neither AUTH credentials nor passwords or access tokens as functional attributes.

**Proposed submission.** After successful SMTP AUTH, the session reports the confirmed user identity U17. For MAIL FROM with `team@example.net`, SwitchPost checks the sender right. For RCPT TO with `anna@example.org`, the next check can use U17 as the subject, the recipient address as the resource, and the envelope sender as an additional attribute. The context contains service, instance, and protocol. For a second recipient, a separate decision is made. A DENY for this recipient leaves Anna's previous RCPT acceptance intact. The specific values for `target.namespace`, `target.action`, types, and permitted attributes must be agreed upon with the respective Nauthilus operator. The example assumes no pre-configured policy targets.

**Introduction per stage.** When the evaluation reaches the entry, the decision is compared with the actually taken local path. In observation mode, SwitchPost executes no obligations and assumes neither advice nor decisions into the message path. Even a failure changes neither the SMTP response nor the route, queue, or retry. The observation uses a limited separate work queue and does not block the stage. Only after evaluating the deviations does the operator activate enforcement specifically for the respective instance and stage. The switch follows the reload contract.

| Result during enforcement | SwitchPost behavior |
|---|---|
| PERMIT | Once obligations have been satisfied, continue checking or grant terminal permission according to the rule mapping. The RCPT example uses continue |
| DENY | In the example, issue a terminal rejection when this entry is reached. At RCPT this affects only the current recipient |
| NOT_APPLICABLE | In the RCPT example, continue applies by default. Only explicit deviations are under `smtpd.overrides` |
| INDETERMINATE, invalid response or outage | Treat the failure as temporary in this example, such as 451 at RCPT. After acceptance, defer only affected jobs that are still open |

**Obligations and advice.** The API returns `obligations` and `advice` with an identifier and typed parameters. Before any effect, SwitchPost checks the complete set against the permitted handlers, parameters, and phase boundaries. Only explicitly supported obligations may be executed. An unknown, contradictory, or unsatisfiable obligation blocks authorization and causes a temporary failure in the example. A DENY remains effective. Advice is non-binding and grants no rights. For repeatable calls, obligations with external effects must be secured against double execution. Transport success or an empty effect is never considered a PERMIT.

**Acceptance boundary.** After the durable commit, a retroactive SMTP rejection is impossible. A DENY before transmission blocks the prohibited transfer. The configured scope determines whether this rules out only the selected route or permanently prohibits delivery. The DSN rules in section 5 apply to permanent failures. After confirmed handoff, the policy must neither rewrite success nor trigger another delivery. If a DSN is pending, a temporary outage affects only the report.

**Operation and evidence.** Each call receives its own `request_id`. SwitchPost checks the returned identifier and links `decision_id`, effect, status, mode, and actually executed measure with session ID, and if applicable, queue and attempt ID, stage, and configuration version. A separate deadline per stage including wait time and retries is limited by the remaining time budget. An exhausted budget does not generate an implicit release. Prometheus and OpenTelemetry measure wait time, call duration, deviations, obligation errors, and failures according to limited categories. Individual identifiers remain excluded from metric labels. The CLI explains historical decisions without a new request. A simulation uses recorded or predefined test responses.

### MTA Hooks and adapter interaction

**Verified status as of December 16, 2026.** The [IETF datatracker](https://datatracker.ietf.org/doc/draft-degennaro-mta-hooks/) lists [draft-degennaro-mta-hooks-03 from December 14, 2026](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03) as an active individual Internet draft with a target standards track. It is not an approved RFC. The adapter shall be tested against this revision. Changes in later revisions require a conscious compatibility decision.

- The inbound phases `connect`, `ehlo`, `mail`, `rcpt` and `data` correspond to the five phases in section 2.3 of the draft. `data` runs after the complete message has arrived and before the final reply. AUTH and the point before DATA are separate internal checkpoints.
- The `route` phase, optional in the draft, is part of the SwitchPost core as described in section 4. `transmit` runs for each SMTP transaction once its envelope is fixed. Content changes apply only to that attempt. `delivery` follows the attempts for a job. `dsn` runs before SwitchPost sends a report it generated.
- Registration limits data and rights per service. The proposed start profile uses HTTPS with certificate verification even locally. The loopback exception provided for in §7.1 remains explicitly configurable. Requests remain authenticated there as well.
- Under the `tempfail` error strategy, section 7 of the draft calls for 421 and connection closure at `connect` and `ehlo`, otherwise 451 for inbound phases. For `route` or `transmit`, defer delivery. A transaction skipped for this reason does not count as an attempt. For `dsn`, the report waits. For `delivery`, the results stand. External services must tolerate repeated calls.

For each phase, the instance determines the order of the adapters. Each permissible change is checked before the next service receives the new view. At the end, SwitchPost checks the non-delegable limits such as instance isolation and protocol validity. An effective delegated decision must not be lost by re-applying the original rule. Errors follow the agreed `onFailure` of the respective subscription.

**Throttling of hook requests.** HTTP 429 concerns the registration with the hook service and says nothing about the sender quota. SwitchPost follows the recommendation from [§6.9](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03#section-6.9) and sends no further requests under this registration for approximately 60 seconds when `Retry-After: 60` is received. Other registrations remain independent. For the failed call and every call omitted during the pause, the respective `onFailure` applies according to [§7.3](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03#section-7.3). With `continue`, the remaining checks continue and a durable queue acceptance counts regularly towards the [inbound quota](#sliding-window-rate-limits-for-inbound-mail-and-submission). With `tempfail`, the phase-related error handling applies. A securely rejected submission does not permanently burden the quota.

### Full adapter for revision -03

**Implementation status (M3.3 WP-5, December 19, 2026).** The inbound stages `connect`, `ehlo`, `mail`, `rcpt` and `data` are implemented and bound with `smtpd.mta_hook_ref` in `smtpd.connect_rules`, `smtpd.helo_rules`, `smtpd.mail_from_rules`, `smtpd.rcpt_rules` and `smtpd.end_of_message_rules`; `hooks.registrations` configures discovery or a direct registration URL, bearer and client certificate, timeouts, renewal and the subscriptions. Grants are accepted only where SwitchPost carries out the change: `/action` (accept, reject, disconnect), `/response` with a capped `/response/delayMs`, `/ext` and, at `data`, `/message/headers`. Refused at load as gaps: CBOR, HTTP/3, quarantine, discard, envelope changes and added recipients, `capabilities`, body and `rawMessage`, `senderAuth`, `queue` and `traceId`. Deviations: SwitchPost sends its own reply for the resulting action (a reject with a 4xx response defers), a reached entry starts from accept (so `hooks.relax` is refused), `tls` is null at `connect` on an implicit TLS listener (so a TLS filter at `connect` is refused), and a failing scanner is only paused after 429 or a failed registration. Every subscribed stage must be named by its list. The [completeness table](docs/developers/mta-hooks-03.md) lists every rule with its evidence.

**Implementation status (M14, December 23, 2026).** Every rule of the revision is built or answered in the [completeness table](docs/developers/mta-hooks-03.md): CBOR, HTTP/3, nested filters with the Email conditions, withheld EHLO extensions, `relax` for a quarantine, the pause of a failing scanner, the whole message with its changes at `data`, `transmit` and `dsn`, session facts, addresses changed at `mail`, `rcpt` and `data`, extension data and `traceId` kept with the message (PostgreSQL schema versions 42 and 43), and the five direct route properties. Deviations that stay: the connect list runs before the handshake of an implicit TLS listener, so that a refused client costs none; a refusal ends the rule list before a scanner is reached, so only a quarantine can be relaxed; ESMTP parameters are not granted; a peer's reply text never reaches a scanner; SwitchPost hands `traceId` to no other MTA. The paragraph above describes the first stage.

**Connection establishment and lifecycle (§§2–4, 7–9).** The adapter supports discovery and direct configuration, negotiation of JSON and CBOR, HTTP/1.1, HTTP/2 and HTTP/3, TLS from 1.2 including 1.3, bearer authentication and TLS client certificates. It manages registration, retrieval, expiration, renewal and deletion. Foreign origins require explicit configuration. Redirects are not followed. A registration may reduce read fields and grants but may not silently change subscriptions or expand rights.

**Rights and data (§§4.1–5.9).** The instance configures ordered subscriptions per registration with phases, filters, visible `properties`, allowed `grants` and error strategy. The confirmed scope is decisive. Each grant covers its path and its subtree. In case of overlaps, the most specific path wins, and at the same depth, the concrete segment before the placeholder wins. `values` limits strings including allowed patterns, `max` numbers or the serialized size. `relax` allows the less strict direction for ordered fields and is off by default. Also, optional session, authentication, message, queue and extension data must be mappable according to their phase availability.

**Reception (§§5.9, 6.1–6.5).** All combinations valid per phase from `accept`, `quarantine`, `reject`, `discard` and `disconnect` are supported, with SMTP response and delay. For connect and ehlo, quarantine and discard are omitted. For ehlo, offered capabilities can be restricted. For mail, rcpt and data, the respective envelope rights apply, and for data also recipient additions and content changes. An initial rejection within the reached adapter enters the chain and can be revoked with a suitable `relax` on `/action`. If a scanner sets a terminal action, the chain of this phase ends. For rcpt, reject and discard only affect the current recipient.

### Outbound MTA Hooks and the scope of revision -03

**Implementation status (M3.3 WP-7a, December 19, 2026).** `route`, `transmit` and `delivery` are implemented in `switchpost-deliver`; `smtp.outbound_hooks` orders the registrations, each with only outbound stages. Grants: `/envelope/to/*/status` with explicitly named values (deferred, failed, discarded), `/response` and, at route and delivery, `/nextAttemptAt`. A discarded recipient is final without a report; a tempfail failure at route or transmit defers without counting an attempt, while the failure count still bounds repeated skips; an uncertain handoff and automatic blind copies are never shown. Peer reply text never reaches a scanner; a scanner's next attempt time is at least the initial retry interval away. Route selection by name followed in M3.4 WP-9a (section 4, M3.4 implementation status). Refused at load as gaps: direct route fields, `nextDsnAt` (since M3.5 WP-7a implemented, section 7 "Delay notices"), the `dsn` stage (since M3.5 WP-7b implemented, see below) and content changes at transmit.

**Implementation status (M3.5 WP-7b, December 20, 2026).** A report the queue manager generated reaches deliver with the original's queue ID in the lease (`report`). Deliver runs only the `dsn` stage for such a report, before each attempt, and matches and reconciles the report as a whole; `route`, `transmit` and `delivery` never see a report. The request's `queue.id` is the original's ID with `expiresAt` null; the report's own ID stays the request context and the log's `queue_id`. Every report recipient is shown as accepted, without the last attempt's reply. A dsn scanner sees neither the report's kind (failure, delay, success, expanded) nor its content, so a discard grant suppresses every kind alike. An administrative double-bounce alert is no DSN: it carries no `report` field and passes the ordinary outbound stages, so no dsn grant can suppress it. On the upgrade, reports stop passing route, transmit and delivery scanners: a scanner that must see reports needs a `dsn` subscription. A grant stands in a subscription for `dsn` alone and may only set `discarded`, which ends that recipient without a report; under `tempfail` a failing scanner holds the report back as a skip without counting an attempt, and the failure count still lengthens the delay. The original's report obligation was already discharged when the report was published, so discarding suppresses that report for good. The lease field is new. Upgrade the queue role first, or both roles together, never deliver first. An older deliver refuses a lease with `report`, so reports simply wait for its upgrade. A newer deliver behind an older queue role gets no `report`, so reports silently take the ordinary stages and a dsn checker is never asked. WP-7a already needs the queue role first. Still gaps: the report's content as a property and content changes or signing (as at transmit). The [completeness table](docs/developers/mta-hooks-03.md#outbound-stages-wp-7a) lists the evidence.

All section numbers in this subsection refer to [MTA Hooks -03](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03). The most important difference to reception lies in §§6.4–6.5. By default, there is no global `action`. The scanner proposes changes to the state of individual recipients. A recipient already confirmed as `delivered` cannot be reopened by any of these hooks.

**Invocation and visibility (§§2.3–2.5, 4.1, 5.2–5.8).** A job comprises the recipients of a message processed in a run. The stable `queue.id` applies across all participating hosts and jobs of the same queue. If the data-hook already receives it, it must remain identical until the final report. `queue.expiresAt` provides the currently calculable expiration limit, if available. During a hold, no fixed expiration time is available for the affected recipient job. For separate instances with local IDs, a shared scanner requires an additional unique instance context.

For `route` and `delivery`, the applicable subscription is checked for each recipient. A service can therefore receive multiple invocations for separate subsets of a job. For `transmit` and `dsn`, the relevant transaction or the report as a whole is reconciled. The services run in the configured order. Each sees the already modified state within its read permissions. If all recipients of the invocation are discarded, the outbound chain ends prematurely.

| Phase | Data and scope | Permissible intervention with appropriate permission |
|---|---|---|
| `route` before each attempt (§§5.4, 6.5–6.6) | Current recipients with `originalRecipient`, `attempts`, `lastAttempt`, route, response and scheduled times. The last attempt may include the time, peer, source IP and TLS result | Select and persist a route for an unbound recipient, defer, fail or discard the recipient. For deferred recipients, schedule the next attempt and the next delay DSN |
| `transmit` per SMTP transaction (§6.7) | Exact reverse-path, specific recipient group and message to be sent after splitting | Change or sign content per transaction. Only change recipient status in the envelope. The content change is discarded, the status change remains |
| `delivery` after all partial deliveries for the job (§§6.5–6.6) | Results including successful and failed subsets covered by the respective subscription | Make pending outcomes more restrictive, reschedule deferred recipients, or suppress the DSN by discarding failed recipients. Successful handoffs cannot be recalled |
| `dsn` before its own report (§§5.2, 6.5, 6.7) | Envelope and content belong to the DSN, `queue` refers to the reported original message | Process the report for this transmission or discard its recipient and thereby suppress the report. The local report ID remains separate from the original ID |

**Status rules (§6.5, Table 5).** In route, transmit and delivery, `accepted` and `deferred` may transition to `deferred`, `failed` or `discarded`. Only delivery also allows a transition from `failed` to `discarded`. For dsn, the only permitted transition is from `accepted` to `discarded`. A diagnostic in `response` can explain a deferral or failure. Only route and delivery may change `nextAttemptAt` and `nextDsnAt` if the resulting status is `deferred`. The latter field schedules the delay report and does not determine when the queue entry expires. Outbound hooks cannot change addresses, add recipients or remove array entries.

**Route selection (§6.6).** Whoever implements the route must support `name`. Permissible profile names can be restricted via `values`. In the draft, individual overrides for `nextHop`, `port`, `mxLookup`, `sourceIp`, and `tls` are optional and required for SwitchPost. A null value inherits the setting of the profile or the default route. A profile may contain credentials, but the transmitted route object never contains them. After resolving the specifications, different routes require separate SMTP transactions. SwitchPost grants route selection only before binding. Subsequent attempts retain that route and explicit source IP. Other authorized actions remain available. Even for a route determined by the scanner, the loop check must apply.

The order of values in the MTA-Hooks field `route.tls` is `none`, `opportunistic`, `required`, `verified`. Only the last level requires an authenticated peer in addition to encryption. The draft allows a downgrade even below a published target specification with `relax`, except when the REQUIRETLS parameter is set. SwitchPost supports this right per grant on the TLS path. Without effective `relax`, a downgrade remains prohibited. With this right, a scanner can also set `none` and thus omit STARTTLS, as far as §6.6 permits. The instance logs the exception with the old and new value, recipient, and registration label. This order applies to the grant check. The combination of concrete proofs follows Section 4.

**Responses and errors (§§6.1–6.3, 7.2–7.3).** 204 means unchanged. For 200, the patch list is applied to a copy. Read access by test, copy, and move must also be covered. The adapter checks all actually changed values against paths, value lists, size limits, types, and phase rules. A patch may not change `message` and `rawMessage` simultaneously. The `decidedBy` field is set by the MTA. A single invalid operation discards the entire patch and triggers the subscription's error strategy.

In the event of network errors or HTTP-5xx, limited retries with increasing intervals and jitter within `timeoutMs` are possible. After expiration, an invalid patch, or unsuccessful calls, `continue` leaves the state unchanged and continues the chain. The phase rules described above apply to `tempfail`. An HTTP-retry of the same request retains the request ID. After a restart, the same processing step may occur with a new request ID. Permanent side effects require a functional key from queue, recipient, attempt, and processing step.

### SwitchPost-specific decisions and postmaster scenarios

The following specifications are proposed for SwitchPost. Revision -03 defines no separate outbound hooks for DNS, TCP connection, EHLO, STARTTLS, or individual responses to MAIL and RCPT. These interventions remain local rules from Section 4. Also, the mapping to LMTP, the "uncertain" state, reservations, and administrative locks require their own rules. Additional data can reside in limited, agreed `ext` namespaces according to §5.8. They do not create new standardized phases.

- **Explain a route.** Before binding an eligible recipient, a service may choose between two authorized relay profiles. After two connection failures for an already bound Q17/B, neither Lua nor a hook may replace its route. The postmaster sees the binding, registration label, last error and effective TLS level. If a direct IP address falls outside the grant, discard the entire patch.
- **Trace partial delivery.** In example Q17, one job requires two transactions and therefore two transmit calls per matching service. Only then does delivery run for the job with the corresponding recipient views. Anna remains complete. The service may schedule the next attempt for 10:31 only for Ben. The delay DSN has its own schedule.
- **Distinguish failures.** If the mandatory signer fails before transmission on retry, B remains deferred under tempfail. The skipped attempt increments only the local hook error counter. If an observer fails after a successful 250, B remains complete. A mandatory checker for outbound reports must run at dsn so that only the report waits on failure.
- **Control suppression.** The discarding of accepted messages or reports is blocked by default. A narrowly defined exception requires a reason, the responsible registration and a traceable entry per recipient. The queue manager first secures actual handoffs and then the permitted changes to open results and reporting obligations. During recovery a still open delivery call may not trigger an SMTP retry.

## 7. Isolation and operations

Separate role processes with minimal rights per instance are required. As an implementation, we propose separate operating system accounts per role and instance. The listener determines the instance via a fixed configured binding. Sender, EHLO, header and external responses cannot change the instance.

- Each instance possesses its own queue directories, local maps, Unix sockets with restrictive rights, TLS keys, Nauthilus access, and hook registrations. No shared connection or decision caches across instance boundaries.
- Separate quotas for storage space, open files, RAM, connections and parallel deliveries limit the consequences of an overload. Acceptance pauses before memory exhaustion. Space remains reserved for already accepted recipient jobs and reports.
- Administrative accesses check the authorization for the specific instance. Hold, release and re-triggering are logged with actor and reason. A manual retry only captures open recipients.
- Metrics show queue age, due recipients, uncertain handoffs, TLS and adapter errors per instance. Addresses and contents do not belong in metric labels. Full diagnoses are available in the operation log.

The model assumes a trusted host administrator and a common kernel. For independent operators with increased protection requirements, separate virtual machines should be evaluated.

### Operational logging and identities

The local comparison shows two connectable conventions. ShardPost binds the `session_id` and the endpoints to a JSON logger with `log/slog` (internal/logging/logging.go). Nauthilus supports JSON and text and uses `session` for the session identifier (server/log/logger.go and server/definitions/const.go). For SwitchPost, we propose structured slog events with identical field names in JSON and text. A format change must not remove identifiers.

| Identifier | Assignment and validity | Example |
|---|---|---|
| `session_id` | Upon acceptance of the connection, before PROXY and TLS. For JMAP, a server-side origin identifier per submission. Store as metadata per message and carry forward across node changes, retries and report generation | S8 can submit Q17 and Q18 in an SMTP session |
| `queue_id` | As soon as the write path to disk is fixed, before the first associated write operation, even with preliminary spooling in Cleanup. Stable across all attempts for this message | Q17 remains Q17 even if another worker takes over |
| `attempt_id` | Assigned before the route check for the respective delivery attempt and carried forward until result securing. A new attempt always receives a new ID | Q17/A receives V1, Q17/B initially V2 and V3 upon retry |

**Identity and acceptance are separate events.** From the point of assignment, all associated events include the queue ID. A canceled write operation can therefore leave an ID behind. Only the durable commit from section 5 allows the final 250. The history distinguishes between provisionally recorded, permanently assumed, and canceled before acceptance. For an uncertain commit, the recovery check follows first. A data hook receives an already assigned queue ID unchanged.

As granularity, we propose one attempt per recipient and pass. A common SMTP transaction can link multiple attempt IDs. An outbound delivery skipped due to a hook error remains diagnosable with an ID without increasing the delivery counter. A new outbound connection receives its own connection identifier. It does not overwrite the source session even upon reuse. A self-generated DSN receives its own queue ID and a reference to the original and source. The hook view of the original ID from section 6 remains intact.

**Required standard for request and attempt logs.** For the separate [final log](#releasing-message-content-and-removing-queue-jobs), the reduced field scope applies. As with delivery tracking with Postfix, postmasters must be able to trace every request and every delivery attempt without an additional debug mode. JSON and text transport the same original values without masking, hashing, truncation, or privacy-related normalization. Values calculated for searching or delivery are recorded separately and never replace the original.

- **Connection and request.** Capture timestamps, instance, listener, protocol phase, HELO or EHLO, hostnames, IP addresses, and ports of the local endpoint, the actual peer or proxy, and the transmitted client including destination details separately. The source and trust status of the information remain recognizable.
- **Envelope.** Capture the full envelope sender including the null reverse-path and every individual recipient even in the case of rejection or partial delivery. For rewrite, alias resolution, or expansion, map the original and all resulting addresses to each other. Preserve capitalization, address additions, and international spellings.
- **Decision and delivery.** Capture session, queue, and attempt IDs from their respective assignments, rule ID, configuration version, map generation, route, relay with hostname, IP, and port, result, SMTP and extended status code, as well as complete diagnostics. Indicate start, end, queue wait time, connection establishment, transmission duration, total duration, and next due time depending on the phase.

**Secure representation.** Both formats must provide the original metadata byte-exactly upon decoding. Line breaks, control characters, delimiters, and quotation marks are reversibly escaped. For invalid UTF-8 sequences, a clearly marked reversible byte encoding is to be provided. A foreign value must not generate another log line or an additional field. This also applies to forwarding to log collectors.

**Excluded data.** Events originate from typed operational fields. Passwords, tokens, keys, AUTH arguments and dialogues, mail headers and message bodies must not flow in even via error messages, filter responses or debug outputs. No unverified request dumps. If a peer embeds such data into a diagnosis, the exclusion is identified as a separate error. The session ID is a pure correlation identifier. Access and storage are to be regulated per instance. See [OWASP on log protection and excluded data](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude).

### CLI, HTTP contracts and documentation

The CLI client provides local tools based on the model of postmap and authenticated server queries. Use Go and Cobra in the same module, with a separate command tree and no server lifecycle dependency. As an operating concept, explicit instance and server selection, interactive help, shell completion, stable exit codes and optionally readable or structured JSON output are intended. Writing operations receive their own rights and are separated from the diagnosis path.

| Question | Function and limit |
|---|---|
| What is in the map? | Build, validate and query individual keys or lists from local stocks from source data. Query the active server generation separately. A miss differs from a read error. Publication is a separate change |
| How does the running server decide? | View active listeners, rule states, authorized map queries, queue and attempt history instance-bound. A current external query is explicitly identified as live access |
| What does the report look like? | Display [optional DSN templates](#optional-templates-for-failures-and-delays) for the selected instance with synthetic example data as subject and text. No queue entries, external calls or delivery |
| What would happen? | Simulate a single stage or the entire path with isolated inputs and selected configuration state. Use only immutable local data and specified external responses. No real hooks, Socketmap, DNS, Auth or delivery calls, no queue entries, counter changes or reports. Mark missing facts as undefined |
| When does the next attempt follow and why? | Show the stored UTC time, last error, error sequence, base interval, upper limit, applied jitter, possible hook specification, configuration version, remaining attempts and remaining budget per recipient. During a hold, indicate the start of the pause and reason for the block, otherwise the calculated completion time. State the reason in case of block, lack of capacity or completion. Distinguish between due time and actual outbound delivery start |
| What happened then? | Retrieve recorded decisions via session, queue and attempt ID. Show the rule state at that time, the available findings and the final status. Report missing or expired evidence as a gap. No reassessment with today's maps |

The explanation follows every actually executed phase from connection establishment through reception, cleanup and queue to routing, transmission, retry and DSN. It shows the checked rule, the original key sequence for operational metadata, hits or errors, the effective grant, changes and the decisive decision for each recipient. Skipped phases carry a reason. Thus, the postmaster can read the 451 from the V2 attempt for Q17/B at that time and separately check how a new relay profile would work today.

For each own HTTP API, an [OpenAPI contract](https://spec.openapis.org/oas/latest.html) describes operations, inputs, responses, errors, authentication and required rights including instance reference. Authorization occurs server-side for each operation. CLI and server are tested against the same contract. For externally defined protocols such as MTA Hooks, their respective specifications remain authoritative.

The [documentation entry](docs/README.md) grows with the functions. Changes to behavior, configuration, error cases and CLI help are documented in the same work step. For commands using Cobra, the release pipeline can optionally generate manpages from the command tree. The [Cobra package doc](https://pkg.go.dev/github.com/spf13/cobra/doc#GenManTree) provides `GenManTree` and `GenManTreeFromOpts` for this. The generator should manage without server start. CI checks the links and contracts as well as the completeness of subcommands when generation is activated.

**Implementation status (M16, December 23, 2026).** Every role serves one management API with the same steps for its configuration (`internal/manage`), and the queue manager passes them on for remote operators. `switchpost-receive admin decisions` reads what a session decided from the records of the last sessions, `admin map` asks an active map, and `switchpost-receive simulate` runs the session's own code over a described transaction; services outside answer from a file, and a missing answer leaves the step undefined. The way out is `switchpost-deliver route preview`, the report `switchpost-queue dsn preview`; the content rules of cleanup are not simulated. `TestDecisions` compares a live decision with its simulation. Requests and attempts are logged in full (`TestRequestLog`, `TestAttemptLog`), with every time in the unit `logging.timing_unit` names. `switchpost-rollout` brings a signed configuration to several nodes or to none (`TestRollout`: two instances, one of which loses a role during the rollout). Changes a role builds once at its start still need a restart and refuse the preparation, so the draining and fencing of incompatible transitions stays with the operator.

### Read-only MCP endpoint

An AI assistant can help an operator to find out what happened to a message. It needs the same evidence as the operator, and it must not get more rights than reading. The optional program `switchpost-mcp` offers the read operations of the management API as tools of the [Model Context Protocol](https://modelcontextprotocol.io/specification/) (MCP) over HTTP. Mail never depends on it.

**One source of truth.** The endpoint is an ordinary client of the management API. It has no operation of its own on queue, history, maps or configuration, and it builds the tools from the [contract](docs/api/admin-v1.yaml): each `GET` operation with the permission `inspect` is a tool with the contract's text and parameters. `instances_list` is the only addition; it collects the status of all roles. A new read operation of the contract without a tool fails a test. Operations that pass a request on to another role are left out, because the endpoint reaches every role itself.

**Two independent bounds on rights.** The role's socket identifies the endpoint by its user ID and grants what `admin.roles` gives that user, which is `inspect` and nothing more. So a fault in the endpoint cannot hold, release or cancel a job or activate a configuration. The endpoint in turn decides which person may ask about which instance. An instance that a person may not see gets the same answer as one that does not exist.

**Instances.** One process serves the instances in `mcp.instances`, each by its runtime directory and the user IDs that must serve its sockets. They may belong to different configuration files. Every request names its instance, and a role refuses one meant for another.

**Authorization.** The endpoint is an OAuth 2.0 protected resource. A client finds the issuer through the resource metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)), which the challenge of an answer 401 names. The endpoint asks the issuer about every token ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662.html)), so a revocation takes effect with the next request, and checks the result again itself:

- the issuer is the configured one, and the token has not expired;
- the token was issued to a client in `mcp.clients` for a user. A client's own token is refused;
- its audience is that client and this resource, and nothing else ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707.html)). A token for another service does not work here, and one that would also work elsewhere is not accepted;
- it has one of the scopes, and `mcp.principals` names the person or one of their groups.

An issuer that does not answer leads to 503, never to access. The endpoint keeps no token and passes none on. Tokens travel over TLS only: the listener has a certificate, or it answers only the reverse proxies in `mcp.trusted_proxies` that end TLS. It checks the host and refuses requests from web pages of other origins, which protects against DNS rebinding.

**Untrusted content.** Senders choose addresses, host names and replies that end up in results, and could write instructions for the assistant into them. The endpoint says in its instructions and in every tool that results are data. That is advice to a model and no protection; the protection is that no tool can change anything. Message content is never available, as in the management API.

**Limits.** Requests are bounded in number (altogether and per person), size, nesting and time, and results in size. The same number bounds the questions to the issuer about tokens not verified yet, of which one client address gets at most half. A result that is too large is refused with a hint and never cut, so that nobody takes a part for the whole. Invalid tokens are counted per client address. At each management socket the endpoint uses at most half of the places, so the operator's commands always get through. A request body that two JSON readers could understand differently is refused before the protocol library sees it.

**Evidence.** Every tool call and every refusal leaves a record with person, address, tool, instance and result, at a level no `logging.level` filters. It holds no token, argument or result. Counters and a histogram per tool follow the [telemetry contract](docs/telemetry.md), and a call can be traced.

**Implementation status (M19, December 25, 2026).** `internal/mcpserver` implements the endpoint for the protocol versions 2026-07-28, 2025-11-25 and 2025-06-18 with the official Go SDK, which importcheck confines to this package. Sessions, server-sent streams, prompts and resources are not offered, because no tool needs them. The configuration is [`mcp.service`](docs/configuration.md).

### Horizontal scaling

A load balancer distributes new sessions across stateless receiving nodes. Each SMTP session stays on its original node. RedisQueueStore uses the stable job ID to distribute messages across logical queue partitions. All recipients of a message initially stay together. Sending nodes fetch due recipients in bounded batches. Additional nodes pick up available work only if their egress identity permits it, without scanning the entire queue.

Many queue managers can serve the same logical queue. The reservation per recipient is the coordination unit. A change of the PostgreSQL or Redis primary role is a memory event and does not grant any worker permanent ownership of a partition.

In the event of slot shifts, clients update the target mapping and clarify unconfirmed operations based on their ID before repeating them. The [local outbound delivery rates per output](#weighted-route-groups-and-limits-per-source-ip) remain with the exclusive owner. Shared concurrency limits of the queue and fair selection prevent an overloaded target from displacing the remaining queues.

**Implementation status (M15.2, December 23, 2026).** Several queue processes serve one PostgreSQL namespace with `queue.shared: true` (`internal/queue/pgstore/shared.go`). They hold the namespace lock in shared mode, so an owner that does not share excludes them and they exclude it. The first one repairs and migrates as the only owner, raises the epoch and then shares the lock; the others join that epoch, but only beside one that serves: a second lock says so, and where nobody does, the newcomer founds the namespace with every check. Limits stay exact without a common lock: a manager judges them at the queue's cursor, and its lease commits only if no other lease moved the cursor since; otherwise the turn starts again. A route's start interval is a row of its own. All of them go by the database's clock, measured every second, and hand their workers times of the worker's own host. One manager leads for ten seconds at a time and expires, sweeps, reclaims, escalates and reports; the operations are conditional, so a leader that wakes up late does no harm. Endpoint pauses and egress budgets stay with each manager. `TestSharedManagersRace` runs three managers against one namespace, `TestSharedManagers` two whole instances of which one manager is killed and one frozen.

### Infrastructure by operational need

On a single host, each instance can use durable local storage, the built-in scheduler and local counters. PostgreSQL is preferred for server deployments. Redis, etcd and Kafka are optional. The standalone mail path requires none of them.

| Component | Sensible use | Limit and failure behavior |
|---|---|---|
| PostgreSQLQueueStore | Preferred shared server queue with block-wise content storage | No replacement queue. Check persistence and allowed successors according to section 5 |
| RedisQueueStore | Common authoritative queue state with Sentinel or Cluster | No replacement queue in case of failure. Persistence and failover limits according to section 5 |
| Redis as cache | Optional separate counters for inbound checks and short-lived caches | Defer if a required shared inbound check fails. Durable local outbound counters must not depend on an evictable cache. Cache eviction must not affect queue data |
| etcd | Optional for the distribution of configuration versions | No mail data. Reservations occur in the QueueStore and do not require an external coordinator |
| Kafka | Optional event bus for many independent subscribers of status and operational events | No replacement for the queue. A local event journal is written with the result and published later. Alert on backlog in case of failure, detect retries based on the event ID. In case of lack of space, first limit optional telemetry, then throttle new acceptance |

### Verification checklist by use case and direction

The table is a test plan; the [conformance page](docs/developers/conformance.md) names the tests. For each row, positive and negative dialogues, stored state and expected external effect are recorded. The starting point is the [IANA register of SMTP extensions](https://www.iana.org/assignments/smtp/), the linked RFCs and the use cases of this draft. The update of [SMTP](https://datatracker.ietf.org/doc/draft-ietf-emailcore-rfc5321bis/) and [message format](https://datatracker.ietf.org/doc/draft-ietf-emailcore-rfc5322bis/) is checked for changes before each release.

| Test area | Inbound mail and submission | Outbound delivery and handoff | Evidence still needed or deliberate limitation |
|---|---|---|---|
| SMTP and message format | Check EHLO, HELO, RSET, NOOP, QUIT, null reverse-paths, order and limits | Multi-line responses, HELO fallback only without required extensions, time limits and connection reuse | Test faulty command sequences and connection interruptions per phase |
| VRFY and command scope | Answer valid public VRFY requests for known and unknown addresses identically with 252. Only RCPT TO checks the destination | Do not assume address check via VRFY | No directory access for VRFY. Do not offer nor use TURN, ETRN, ATRN and EXPN |
| SIZE, PIPELINING, ENHANCEDSTATUSCODES, [LIMITS](https://www.rfc-editor.org/rfc/rfc9422.html) | Count actual size, keep responses in order, limits per listener | Observe target limits, assign responses to commands and share recipient groups | Check contradictory codes and limits directly below and above the limit |
| 8BITMIME | Process 8-bit content via DATA with suitable BODY parameter | Negotiate 8BITMIME independently of CHUNKING | Check regular 8-bit message without BDAT in both directions |
| [CHUNKING and BINARYMIME](https://www.rfc-editor.org/rfc/rfc3030.html) | Read DATA and BDAT separately, check LAST and exact byte count | Use CHUNKING also without BINARYMIME. Send binary data only with both extensions via BDAT | Before release of BINARYMIME, prove byte-exact transmission through all filters, queue, retry and delivery path |
| [SMTPUTF8](https://www.rfc-editor.org/rfc/rfc6531.html) | Check international addresses, headers and domain comparisons | Consider next hop capabilities and internationalized DSNs | Handle missing destination support without distorting the address |
| TLS and [REQUIRETLS](https://www.rfc-editor.org/rfc/rfc8689.html) | Check STARTTLS, implicit TLS, certificate rotation, MAIL parameters and TLS-Required headers separately | Check DANE and MTA-STS as required according to section 4. Track REQUIRETLS via propagation | Test fallback MX, policy flow, conflicting evidence and missing support at the relay |
| Separate TLS-RPT service | Decide on publication and evaluation for own domains separately | Check local sub-aggregates, deduplication and exclusive outbound delivery by the service | Verify reporting membership, isolation and transport against section 9 |
| DNS and destinations | Separate temporary resolution errors from negative responses | Check MX priorities, A/AAAA when MX is missing, [Null MX](https://www.rfc-editor.org/rfc/rfc7505.html), DNSSEC, loops and address changes | Null MX must not trigger an address fallback. Simulate resolver failure |
| Identity and abuse | Test Nauthilus, AUTH limits, relay protection, directory lookups, recipient harvesting, alias expansion blowups and slow clients | Enforce sending quotas per account and destination, restrict blocked accounts and limit bounces and loops | No inheritance of another party’s sender privileges after a profile change. Verify service authentication only at the configured relay host |
| Domain check | Have [SPF](https://www.rfc-editor.org/rfc/rfc7208.html), [DKIM](https://www.rfc-editor.org/rfc/rfc6376.html) and [DMARC](https://www.rfc-editor.org/rfc/rfc9989.html) checked externally at the public MX before content changes | Select signing keys per domain, check rotation and forwarding | Define trusted finding sources, DMARC reports and trust in [ARC](https://www.rfc-editor.org/rfc/rfc8617.html) |
| DKIM2 and DSN | Check original, report and reverse-path according to section 5 | Sign per attempt, check NOTIFY, RET, ENVID and ORCPT in case of partial errors | Record draft revision and test classic DSNs separately |
| Local delivery and JMAP | Test account permissions, identical retries and cancellation | Test partial LMTP replies and feedback to EmailSubmission | An inbound LMTP server is currently outside the plan. Qualify the ShardPost LMTP contract before rollout |
| Operation and recovery | Check configuration, reload atomically, rotate certificates, drain instance | Inspect, hold, release, restore and move queues in a controlled manner | Restore test with duplicate check, metrics and alarms before production operation |

**Decision on BINARYMIME (M11.1, December 22, 2026).** It stays off, because its proof fails at the last step. Received content with bare CR or LF could be stored and shown to the filters byte by byte, but it can leave only to a next hop that offers BINARYMIME itself. The qualified mailbox server and Postfix offer CHUNKING without it. [RFC 3030 §3](https://www.rfc-editor.org/rfc/rfc3030.html#section-3) then leaves a conversion to base64, which breaks DKIM, DKIM2 and S/MIME signatures, or a failure report for mail that was accepted. Without the offer a client encodes the content itself. The setting is refused as not implemented until a next hop in use offers it.

**Implementation status of SMTPUTF8 (M3.6 WP-3b, December 20, 2026).** Receive advertises SMTPUTF8 with 8BITMIME by default (`smtpd.extensions` can withhold them) and admits UTF-8 paths only in a transaction whose MAIL carried the parameter (RFC 6531 §3.4; otherwise 553 5.6.7). Domains compare in one spelling, lower case without a trailing dot and with an internationalized domain as its A-label (`config.DomainKey`), so a U-label recipient meets the configured A-label in served domains, recipient directories, aliases, access, canonical and copy maps; the stored address keeps the spelling the client sent. Cleanup and the queue accept UTF-8 paths only with the parameter, cleanup records whether the stored header section has non-ASCII octets, and the Received field uses the RFC 6531 §4.3 keywords (UTF8SMTP, UTF8SMTPS, UTF8SMTPA, UTF8SMTPSA, UTF8LMTP). Both stores keep the parameter and the header mark (PostgreSQL schema version 22). The client passes the parameter to a peer that offers SMTPUTF8. To a peer without it, a message with a UTF-8 header fails (554 5.6.9), a path with a non-ASCII local part fails its recipient or, for the sender, every recipient (553 5.6.7), and a path with an ASCII local part goes with its domain as an A-label, the same domain, so no address is distorted. Receive accepts a utf-8 ORCPT with UTF-8 characters in an SMTPUTF8 transaction (RFC 6533 §3) and stores every utf-8 ORCPT, whether raw, in RFC 3461 octets or with EmbeddedUnicodeChar, in one ASCII form, "utf-8;" with utf-8-addr-xtext, which every hop and report can carry; a value whose form would exceed the 500 octets of RFC 3461 is accepted and dropped; the client normalizes older stored values the same way. The recipient fails at the first exchanger without SMTPUTF8; RFC 6531 §3.2 would also allow trying another one. A message whose header section has non-ASCII octets although MAIL had no parameter (8-bit header fields from a legacy client or a hook) takes the parameter to a peer that offers it and goes unchanged to one that does not. This is deliberate, also for octets that are not UTF-8: a later hop without SMTPUTF8 may then refuse such a message, which RFC 6532 §3.7 accepts over sending unnegotiated UTF-8 headers. Since M4.3 WP-1 cleanup also examines the header fields of MIME body parts and of encapsulated message/rfc822 and message/global parts, digest parts without a type included (multipart boundaries per RFC 2046 §§5.1.1, 5.1.5, Content-Type parameters with comments and quoted pairs per RFC 2045 §5.1, field names in obsolete syntax with white space before the colon, up to 16 open levels; deeper structure, an RFC 2231, quoted or unreadable boundary, an oversized Content-Type, a second Content-Type in one header and a composite part with a transfer encoding other than 7bit, 8bit or binary count as internationalized, while RFC 2231 parameters such as `name*` do not matter; boundary lines match exactly, so a part a lenient parser would find by prefix is not examined; on the staged path the sealed content is examined, so a binding's Content-Type change counts): a non-ASCII octet there marks the message like one in its own header (RFC 6532 §3.7), so it never downgrades to a peer without SMTPUTF8 (`TestMIMEScanner`, `TestPartHeaderUTF8`). Leases, the per-domain limit and the report route group domains by the same key. Inbound DKIM2 verification passes UTF-8 paths to the daemon, which qualifies them (`make dkim2-qual`, row utf8); signing still treats a non-ASCII path as unsigned. LMTP records UTF8LMTP alone, since LMTP takes neither TLS nor AUTH in this build. In a rolling upgrade receive is updated last, since an older cleanup, queue or deliver refuses the new wire members.

**Implementation status of internationalized reports (M3.6 WP-3c, December 20, 2026).** A report to a sender with an ASCII local part at an internationalized domain goes to the A-label and stays ASCII. A report to a UTF-8 sender is an SMTPUTF8 message: its To field carries the address as UTF-8, cleanup's system path takes the parameter, and the report job keeps it and the header mark. A UTF-8 Final-Recipient uses the utf-8 address type in utf-8-addr-xtext, which a message/delivery-status must use (RFC 6533 §3), so the status part keeps the traditional type and stays 7-bit; the human-readable part goes as quoted-printable UTF-8. A returned header section with non-ASCII octets goes as message/global-headers, a whole message with such a header as message/global (§4.2, §4.3); for a whole message the queue's field and continuation rules find the header section, as for a headers-only return. In a report to an ASCII sender, which may travel a path without SMTPUTF8, such a part is base64 encoded (§4.5); in an SMTPUTF8 report it stays 8bit. A double-bounce alert names a UTF-8 recipient in utf-8-addr-xtext and stays ASCII.

**Implementation status of LIMITS (M3.6 WP-3a, December 20, 2026).** Receive advertises `LIMITS RCPTMAX=n MAILMAX=m` from `smtpd.limits.smtpd.max_accepted_recipients` and the DATA attempts per session; both bounds are conservative, since the server counts accepted recipients and DATA attempts while RFC 9422 §3.3 and §4.1 count every RCPT and MAIL. With DKIM2 verification of an unauthenticated session, RCPTMAX names the verification ceiling (2000) when the configured limit is higher. The client keeps a peer's RCPTMAX and RCPTDOMAINMAX per transaction and ignores invalid values (§3.7); it sends one transaction per session, so MAILMAX never binds. A recipient left out is not sent, costs no attempt and no failure, and is due again at once (`limits.recipients`), while the recipients sent with it make progress; when no sent recipient was accepted it waits the initial interval without a failure, and a permanent refusal of the sender decides it too. Like a split by egress budget or lease, a split by LIMITS signs or revises a DKIM2 copy again per transaction; a revised multi-recipient copy can then meet a downstream replay check on the second arrival.

Extensions are offered per listener only when the entire affected processing chain can support them. For each omitted extension, the behavior without negotiation is also tested. Historical management formats and compatibility modes without a current use case are not part of the target scope.

## 8. Iterations and acceptance criteria

**Build order.** Each increment includes unit tests, negative wire fixtures, the small Docker run with the Go client, configuration validation, diagnostics and operator documentation. Start with the isolated SMTP/LMTP core, admission controls and a complete local receive, cleanup, FileQueueStore and outbound path. Add PostgreSQL as the first server store and qualify recovery, quotas and horizontal workers before scaling. Then qualify submission, DNS and TLS policy, DSNs, filtering and the ShardPost interfaces against real peers. Complete the first-production protocol matrix before release. Qualify optional Redis, native submission, gRPC and isolated extensions independently. Keep any unqualified optional path disabled. A missing required path blocks the corresponding deployment. Record versions, fixtures, fault injection, observed results and residual risk for every release gate.

### Proposed development milestones

These are proposed engineering checkpoints, without dates or release commitments. The [milestone plan](docs/developers/milestones.md) maps each checkpoint to work packages, tests and evidence. See the [developer guide](docs/developers/README.md) for the corresponding UML views and test scenarios. The build order above and the release gates below remain authoritative. A checkpoint passes only with reproducible evidence for its scope.

| Checkpoint | Deliverable and dependencies | Evidence required to close |
|---|---|---|
| M1 · Local mail path | Establish the [required toolchain](#required-engineering-toolchain) and CI with the first build. Begin with the isolated SMTP and LMTP engines, bounded workers, shared configuration checks and separate role binaries. Connect receive, cleanup, FileQueueStore and delivery on an isolated test network. | Demonstrate local and CI guardrails and a release dry run. Independent byte fixtures reject ambiguous framing. A durable Q17 survives restart, only Ben retries, and uncertain publication never produces a false reply. Verify least privilege, correlation and resource release. |
| M2 · Shared queue | After M1, implement PostgreSQL before other shared stores. Add chunked content, atomic quotas, lease recovery, fair scheduling, Hold and safe reclamation. | Two workers cannot complete one reservation twice. Inject crashes around publication and transfer, isolate stale workers, preserve remaining lifetime and verify recovery under the chosen failover model. Measure large-message and retry pressure. |
| M3 · Policy and secure delivery | After M2, qualify submission with Nauthilus, directory and filter adapters, MTA Hooks, Lua, canonical and blind-copy rules, MX selection, TLS policy, reports and reload. | Exercise authorized and denied paths, both Socketmap providers, untrusted destinations, DNS and TLS failures, report suppression and rollback of invalid configuration. Demonstrate that required checks cannot be bypassed. |
| M4 · Integration and operational qualification | After M3, prove the required ShardPost interfaces, internal relay, archive and forwarding boundaries for the intended deployment. Qualify optional gRPC, native adapters and Redis independently when selected. | Verify partial LMTP results, Bcc isolation, a lost handoff reply, restart during forwarding, source ownership and tenant isolation. Record load, monitoring, recovery and rollback results. Keep unqualified optional paths disabled. |
| M5 · Production decision | Review M1–M4 evidence against the full [release gates](#9-implementation-decisions-and-release-gates) and [integration gates](#joining-an-existing-mail-system) for the selected scope. | Record the version matrix, protocol coverage, fault results, operating limits, unresolved risks and rollback owner. Block a deployment with a missing required path. Production rollout requires a separate decision. |

For every checkpoint, keep configuration, diagrams, accessible descriptions and tests in the same change. The small Docker run starts in M1. Expand negative tests, race checks and operational diagnostics at each increment. The milestones do not defer safety requirements for an already active path.

### Required configuration checks and error scenarios

1. **Keys and layers.** Track literal dots in module keys, SNI names and map data through loading, patching and CLI output. Load either supported input form, apply the same canonical patch and compare the resulting values and emitted dotted keys. Reject a mixed module in one block and identify both locations, including when both keys set the same value. Reject fixed fields without module reference, incorrect modules, unknown fields and duplicate YAML keys before merging. Verify inheritance and explicit overriding in isolation for each instance.
   - Set the same specification twice literally and once in both notations. Verify both positions and the canonical path. Also reject mixed notations of different fields of the same module in the same block. Accept different modules and permitted overrides in separate includes.
   - Track free names and lookup keys with mixed casing, DNS dots and IPv6 unchanged through reading, patch and output. In case of unknown field and faulty list reference, verify the position in the include file. Use a marked secret value in a faulty configuration and exclude its appearance in all diagnostics. Prove the same active state after an invalid reload.
2. **References.** Reject missing required specifications, empty, unknown, type-incorrect, ambiguous or duplicate definitions and references in the respective scope. A single invalid or duplicate element of a reference list and an incorrect set type must also be detected. The use of the same valid profile by different listeners remains permitted. Do not activate an invalid configuration during startup. During reload, retain the complete previous state and report the affected path including origin without secrets.
3. **Inbound partner.** Do not run an identity lookup for an invalid client certificate. Reject a miss on the mandatory listener. Defer on timeout or invalid data. For `kunde_nord`, test the relay rule both with and without a matching listener. Relaying requires explicit permission. Neither a map hit nor permission to relay authenticates a user.
4. **Outbound partner.** Validate static profile targets at load time. Resolve dynamic targets per lookup within the same configuration generation. Diagnose misses, lookup failures and unknown or ambiguous profile names separately and defer in each case. Reject invalid pins and empty pin lists at load time. Do not send mail if STARTTLS is unavailable or the key differs. Never weaken verification, fall back to plaintext or reuse an incompatible connection.

### Acceptance tests for inbound quotas

- With a simulated clock, allow the tenth message within a minute and defer the eleventh. Cross a minute boundary before the sliding window expires. After the minute quota becomes available again, continue checking the hourly quota and final recipient count. Reverse the order of profiles and windows.
- Submit an accepted alias with ten final destinations and a rejected RCPT. With active IP and account profiles, the message must count once per key, for the IP an accepted RCPT and for the account ten final recipients. Test RCPTMAX and Cleanup limit separately.
- Compete for the last free slot on two listeners and pods of the same instance. Only one reservation may win. Check secure rejection, lost commit response and restart before recording. After repeated reconciliation, isolation and retry, the balance must exactly correspond to the accepted messages.
- Test listener replacement, two profiles of the same key type, empty, duplicate and missing references as well as `1h` and `60m` with different metrics. Check conflict positions and unchanged active generation after failed reload. Allow same duration for account and client IP.
- Defer when the local quota is exhausted even if a hook approves. Conversely, enforce an exhausted external daily quota even when local capacity remains. In both cases, do not finalize any local charge or give the hook access to local counters.
- Trigger HTTP 429 with `Retry-After: 60` at registration A with simulated clock. After 59 seconds, do not send any call under A for other accounts either, continue calling B. Allow A again after 60 seconds. In the `data` phase, record exactly once with successful commit at `continue`, do not perform any recording with SMTP 451 at `tempfail`.

### Acceptance tests for programs and permissions

- Set a unique test version during the total build and check for each generated binary with `--version`. Without configuration, keys and running services, every output must contain the correct program name and exactly the same version. Repeat the test after individual build and check the local fallback separately.
- A single Make invocation must generate all separate programs. Afterwards, build each role independently, install alone and start with its required services. Neither the start nor the help may require the installation of all other programs or their access data.
- Check the transitive Go import graph for each program entry. The SMTP library remains free of Fx and SwitchPost internals. For example, the Lua worker must not include a QueueStore implementation and the reception must not include an outbound delivery service. Check the own Fx setup for each role with exclusively the intended dependencies.
- Test permitted calls and denied access per role and instance. The outbound delivery may read a reserved recipient job and report its result, but may neither change the spool directly nor retrieve another service’s jobs. The Lua worker may neither read queue files nor service keys. A another instance identifier in the job must not expand rights.

1. **End-to-end transport.** Receive a message, commit it durably and send it to two test destinations. Only the deferred recipient may reappear after a restart. Explicitly test crashes before and after acceptance and loss of the final reply.
2. **Rules and submission.** Check every phase with hit, miss and service outage. A foreign relay address remains blocked despite a positive policy response. In case of Nauthilus failure there is no successful login.
3. **Compatibility and outbound delivery control.** Check socketmap and local map with the same functional cases. Test policy service, milter and all nine hook phases against reference dialogues. A signature from the first attempt must not accumulate during the retry. A TLS-required destination remains pending in case of failed verification.
4. **Multi-instance operation and failover.** Operate two instances with identical local queue IDs and different rules. Accesses via foreign sockets must fail. In case of a full queue of one instance the other must continue delivery. Afterwards check real, cleaned submission and delivery cases against the functionally expected results.

### Acceptance tests for the MCP endpoint

- For every read operation of the management contract there is a tool that asks the right role with correctly escaped arguments, and there is none for any other operation (`TestToolsCoverContract`, `TestTools`).
- Refuse a token with a wrong issuer, client, audience or time, a client's own token, and one without scope or grant. Answer an outage of the issuer with 503 (`TestTokens`, `TestBearerField`, `TestIssuerOutage`, `TestIntrospection`).
- Hide an instance the person may not see as if it did not exist (`TestInstanceGrants`). Neither the client nor the log learns more than intended: no path, token, argument or result (`TestToolRefusals`, `TestMCPEndpoint`).
- Refuse plain HTTP, spoofed forwarding fields, foreign hosts and origins, ambiguous bodies and requests beyond the limits (`TestGuard`, `TestBodies`, `TestGate`, `TestFailedTokens`, `TestResponseLimit`).
- Report a role that hangs or does not run while the other roles still answer (`TestTimeout`, `TestOverview`).
- With a running mail system, follow a deferred message through the tools, rotate the client secret with SIGHUP and stop a role. Killing the endpoint does not affect the mail (`TestMCPEndpoint`).

### End-to-end Docker tests under `contrib/`

**Core run.** A short run checks the respective available input and output paths with few messages and fixed expectations. For outbound delivery a separate scriptable peer serves as a peer which checks SMTP and LMTP commands and specifies responses targeted by phase and recipient. The complete combination of listeners, extensions and stores as well as failure tests, load tests and the gRPC/SMTP comparison remain as separately executable extended profiles.

**Independent dialogues.** Some cases in the core run use manually defined byte sequences and fixed target responses in both directions without production parsers or encoders. For example the server must respond with the specified 503 line to `RCPT TO` before `MAIL FROM` in the defined test profile. During outbound delivery the peer checks the exact DATA bytes including dot doubling and completion sequence. This ensures a common error in client and server remains detectable.

**Own Go test client.** The test client is written in Go. Reuse the project’s SMTP library for regular flows. The independent byte dialogues remain separate from this. The separate administrative client also uses Go.

**Test sequence across profiles.** The local SMTP client delivers via the MX listener and in a second run via authenticated submission. SwitchPost connects via real network connections to controlled SMTP and LMTP peers. The same scenarios run with FileQueueStore, PostgreSQLQueueStore and RedisQueueStore. The tests compare envelope and content at the peers with the expected recipient states in the queue. A deferred recipient must arrive after the retry without repeating an already confirmed delivery.

- **Offer per listener.** Compare the actual EHLO response with the respective test profile. Check separately for STARTTLS before the handshake and after a repeated EHLO. For implicit TLS the SMTP dialogue begins only after the handshake. For LMTP capture the LHLO offer of the peer.
- **Missing extensions.** Deliberately vary the capabilities offered by the peers. Verify in the dialog that SwitchPost only uses negotiated extensions. If an equivalent base mode is permissible, delivery must succeed via it. Otherwise, the intended error or retry path must take effect without relaxing security specifications or reporting success.

The test profiles are derived from the required SMTP core in section 1. Verify reception and outbound delivery for each of the nine extensions. On the public MX listener on port 25, AUTH must not appear even after STARTTLS. On port 465, check the first EHLO only after TLS. On port 587, neither offer AUTH nor allow login or submission before STARTTLS. After the handshake, check AUTH with Nauthilus. With active TLS, no new STARTTLS may be offered.

Additionally, check VRFY for known and unknown addresses with identical 252 and without directory access, then demonstrate the different RCPT results. XCLIENT and XFORWARD may only be available on authorized internal connections. Test CHUNKING separately with deactivated BINARYMIME. The binary test is a separate release condition.

#### Required Docker tests for both Socketmap servers

**Implementation status (M4.4 WP-1, December 20, 2026).** The own lookup program is `switchpost-lookup` with PostgreSQL maps (`lookup.helper`). `make pfxhttp-qual` runs the pfxhttp cases; `make pgtest` runs `TestHelperPostgreSQL`, the helper against PostgreSQL through SwitchPost's own Socketmap client (hits, rows joined, an empty value, NULL, genuine misses, a key that would be SQL, a UTF-8 key, too many rows, an undefined table, a statement timeout, a refused write, an unavailable database), `TestHelperFraming`, `TestHelperWithClient` and `TestHelperLateReply` cover framing, the request and reply limits one byte below, at and above (with multi-byte keys), every status class and a late reply after a client timeout, and `TestRecipientChain` in receive runs the RCPT and access map cases with the helper as a fourth source beside static, scripted Socketmap and gRPC, and `TestRecipientHelperOutage` defers a recipient on a helper `TEMP`. Deviation: a request over the helper's limit closes the connection (a temporary failure at the client) instead of answering `PERM`; the client's own lower limit refuses such keys first. LDAP, MySQL, MariaDB and Redis maps follow since M10.5 with the same outcomes: `TestRealLDAP`, `TestRealMySQL` and `TestRealRedis` (`make lookup-qual`) run them against OpenLDAP, MySQL 8.4, MariaDB 11.8 and Redis 7 over verified TLS, with hits, joined values, empty values, misses, keys that would be filters, SQL or commands, limits, missing objects and rights, refused writes, timeouts, wrong passwords, a foreign CA and a connection the server closed.

Execute the identical SMTP and RCPT cases first against `pfxhttp` with a controlled HTTP test backend and subsequently against the own optional lookup program. Both runs belong to the acceptance tests regardless of the later operator choice. Check the supported data sources in extended profiles with the helper. For each run, compare the actually queried keys, adapter results, and SMTP responses.

- Test hits, genuine misses and multiple consecutive requests. For the HTTP test backend, an absent value field in the agreed success response means `NOTFOUND`. Neither a present but empty value nor an unexpected HTTP status may grant access. Failures must be clearly identified as errors.
- Check request and response with one byte below, exactly on, and one byte above the limit, including multi-byte characters. For pfxhttp, additionally provide 99997 and 99998 value bytes with a sufficiently high server limit. The second response must be rejected by the client. Check the smaller server limit separately with `PERM`.
- Check backend failure, delayed response, and interruption. Additionally feed incorrect lengths, overflow, missing comma, unknown status, and a delayed response after timeout via a controllable intermediate point. For the Access-Map connected via Socketmap, the decision must temporarily fail. No release via the list default, no negative cache entry, and no confusion with the next request.

#### Acceptance tests for domain and route selection

- **[Two-list routing](#recipient-and-sender-routing-sequence).** Replay all four worked decisions. Change only the sender, then only the recipient domain to test the AND condition. Add the domain and wildcard entries separately and check which later selections they shadow. Reverse the first two rules and verify the effect on `test@partner.example`. Test a concrete hook selection, an empty envelope sender, an exact sender miss with a domain hit, a complete miss and a sender map timeout. Confirm that only unresolved eligible recipients enter the second list.
- **[Compiler diagnostics](#shared-configuration-compiler).** Compare CLI validation, startup and reload on the same inputs. Trace an inherited default through an include, an override and an explicit reset. Check both rule locations and the map entry in the full coverage warning. Verify that the warning alone permits startup and reload. Reject a violation of a mandatory requirement even when all referenced routes exist. Remove the domain key and verify the two distinct preview paths without a full coverage warning. Replace the static input with an unprovided dynamic result and expect an unknown decision without live calls. An invalid static reference must still block activation and preserve the running generation on reload.
- **Partial delivery and preview.** Complete two recipients and defer the third. Change the maps, reload and verify that only the pending recipient retries with its binding intact. Test the preview with a supplied neutral result, a concrete result and no result for the registered hook. The last case must leave Lea’s selection unknown while preserving the other two routing decisions. Verify source locations, TLS requirements and zero network calls, secret disclosures or queue changes.
- Maintain a fixed domain additionally in the dynamic map. For an unknown recipient of the first rule, do not evaluate any subsequent domain rule. Defer if the required lookup fails.
- For an authorized relay destination, the map returns `hub` and the hook offers `direct`. With the order shown, `hub` must win. Reverse the order and `direct` must win. If the first source is neutral, the second decides. If both are neutral, retain the base route. Test a timeout of a required source, an independent hook deferral and mandatory TLS in both orders. Re-evaluate only pending recipients on retry.
- **Transport keys.** Verify that `Anna+Info` and `anna+info` at the same domain produce the same static match and external key. Reject the two spellings together as static keys with both line numbers. Verify unchanged original values in the envelope, RCPT TO, DSN and independent maps.
- **Routing defaults.** Verify external SMTP via MX with no configured routes. Check the inherited hub for `egress-ost`, gRPC for `submission` and MX after `null` plus the explicit match for `partner.example` on `egress-west`. The other two fields remain inherited. Clear only the mailbox reference with `null` and rule out external delivery when no local path exists. Reject unknown static targets at load time. No sending without relay authorization and no switch to MX on hub failure.
- **Confirmed lookup order.** Populate the keys for `Anna+Info@mx.eu.partner.example` separately and in competition. Without a delimiter, skip the shortened key. Check exact domain before longest suffix, exclusion of the parent domain and `*` last. On a complete miss, continue to the hook. Stop and defer on timeout or an unknown route name.
- **SMTP client.** Check the EHLO name and observed source address for both sample routes. Set only IPv4 to `auto` and verify that the IPv6 binding is inherited. Reject a configuration that disables both families after inheritance. If a local address is unavailable, no unbound connection attempt using the same address family is allowed.
- **Address sequence.** Address a preferred IPv4 MX before a subordinate IPv6 MX. For a dual-stack destination, let the IPv6 connection establishment fail and check the IPv4 of the same host. Connect directly for pure IPv6. Do not trigger IP fallback after SMTP rejection or lost final response.
- **Backup MX.** Given preferences 10, 20 and 30, with both the local MX and a partner MX at level 20, contact only level 10. Identify the local MX once by name and once by resolved address alone. If a conclusive check finds no level 10, fail permanently. Defer if the only better MX times out or DNS resolution is inconclusive. Re-evaluate the changed MX list on retry.
- **Internal hub.** Block a fixed route and a hook override to own listener or its load balancer before connection establishment. Reach a authorized hub of another instance on a separate port on the same IP. Even with few Received fields and with available pool connection, no handoff to own instance may occur.

#### Additional gRPC lookup tests

With an access map with address and domain keys, reach the next rule directly after `DUNNO`. Check the intended domain key on `miss`. Recognize missing and unknown actions as well as contradictory context fields as errors. Compare previous requests without context and new requests with matching fields.

Check the same functional hits and misses with a directly connected provider. Verify empty hits, missing result branch, unknown map, unauthorized instance, wrong service certificate, boundary sizes, and timeout separately. Switch the data state during the query for the optional RecipientService. Only a consistent response or an error is permitted. Even with `VALID` with route, unauthorized relay must remain blocked. For `ALIAS`, check nested destinations, loops, missing or empty lists, abort due to oversize, and invalid `route_id`. An alias field with different status must fail. After partial delivery and directory change, only attempt the remaining stored destination again.

#### Comparing internal handoff methods in Docker

- Connect two separate queues with the same mail sizes, recipient groups, filter rules, resource limits, and memory profiles via SMTP and gRPC respectively. Reuse existing connections for both transports and require equivalent mutual TLS authentication and the same persistent commit limit. Measure cold start separately. Test the common queue as a control case without transport.
- At equal offered load and varying concurrency, compare recipients durably accepted per second, payload throughput, p50, p95 and p99 latency until the source receives confirmation of durable acceptance, CPU, memory and backlog. Report FileQueueStore, PostgreSQLQueueStore and RedisQueueStore runs separately. Only measured results can demonstrate a speed advantage.
- Abort before and after the target commit for SMTP and gRPC. Do not send a definitive rejection if the store result is unclear. Repeat local recovery and check at most one publication per local acceptance ID. Terminate the target process before the response upon successful commit. Demonstrate the regular retry without parallel outbound delivery at the source. Make a second accepted copy including the local service quota and a risk of duplicate delivery visible without burdening the submission quota again. Reject foreign service identity and incompatible mandatory fields.

#### Acceptance tests for TLS maps

- Check the same mappings statically, via Socketmap, and via gRPC. Client certificates with the wrong CA must not trigger a map query. Check valid CA with unknown key and map failure separately. With a hit on `kunde_nord`, only the explicit relay rule on `partner-in` may pass. Refuse relay without the rule or with a different identifier. Do not derive any login from the hit.
- Accept both server pins individually. After rotation, exclude the removed pin even if a pool connection exists. Do not transmit any mail on the third key despite a valid CA, missing STARTTLS, unknown profile, miss, or timeout. Demonstrate the lookup before connection establishment and after a change of host or port. Cover inline policy, wrong names during `verify`, and independent internet MX check.

#### Docker test cases for transport security

The test environment includes a controlled DNSSEC zone with its own test trust anchor, two SMTP MX hosts, replaceable TLSA records, a test CA and an HTTPS policy host. Use a controllable clock to test cache deadlines. Compare the selected hop, actual transmission, reason for the verification result and recipient state across all three queue stores.

1. Test matching DANE-EE and DANE-TA as well as certificate changes. Then force a TLSA mismatch despite valid STS and PKIX checks. No message data may arrive at the first MX. Test a valid second MX and then the case without an alternative.
2. Test secure absence, insecure, exclusively unusable TLSA entries, bogus, and timeout separately. No plaintext transmission may occur for an unusable secure set without STARTTLS. A faulty MX resolution must not generate an arbitrary replacement host.
3. Test STS patterns, a certificate name mismatch, missing STARTTLS and the testing, enforce and none modes. Take the HTTPS host offline when changing the TXT ID. The old policy must remain in effect until it expires. Verify initial retrieval without a cache, expiration and a subsequent valid update separately.
4. Serve different MX names and TLS specifications with the same target IP. Exclude reuse without matching proof. Test REQUIRETLS with missing EHLO capability, deviating header, relay change as well as hook with and without relax. Do not allow a downgrade of a set REQUIRETLS parameter.
5. Use the separate TLS-RPT service to simulate two instances sharing a reporting identity, an independent operator, multiple recipients per session, repeated partial reports and an unavailable report recipient. Check counters and report ID. A reporting failure must neither trigger retransmission of the original message nor generate a DSN for it.
6. In the load test, increase the number of pods and the number of report partitions separately. Generate many small domains and one dominant domain. Lose a worker during the UTC change, deliver the same subset multiple times and delay the external acceptance. Check the retry period from the first outbound delivery with a controlled clock. Compare throughput, backlog, memory limit, missing subsets and SMTP latency against the run without reporting. No double counting and no blockage of the mail queue.

### Test cases for the three review findings

- **Acceptance.** Lose the response before and after durable publication for all three stores. Execute commit and cancellation in both sequences, then restart and deliver the old commit with a delay. No job may become visible after the sent 4xx. If the result remains unknown, the connection must end without a final response. Check for a loss of the cancellation lock during Redis failover separately.
- **Decision authority.** Place a terminal release before and after Nauthilus. In the first case, no Nauthilus call may occur, in the second case its DENY can prevent the release. Treat two RCPT independently. Check skipped Milter events and dialog completion. Test an initial action in the hook adapter with and without relax. After an earlier terminal reject, the adapter may not make a new decision. The CLI explains the sequence, skipped entries and final result.
- **Two recipients.** For Anna, the address delivers a Miss and the domain REJECT. Only Anna's RCPT fails. For Ben in the same domain, the address delivers DUNNO. The domain must not be queried for Ben. Ben reaches the Nauthilus rule. Repeat the process with local map, gRPC and Socketmap.
- **RCPT example.** After a complete miss of the access map and Nauthilus-PERMIT, an OK from the policy service must reach the milter. For its CONTINUE, the list default applies only to this recipient. Without the override, OK terminates the list with permit and the milter makes no RCPT decision. DUNNO, REJECT and DEFER remain the same in both variants. For a timeout of each individual adapter, defer must take effect instead of the release at the end of the list. The CLI indicates standard and override separately.
- **Redis failover.** In the new primary’s test data, omit one record after confirmed submission and one completion marker after successful delivery. Leave an old worker running. The affected partition must not resume until that worker has been demonstrably isolated. Then release only recipients proven to be pending. Without independent evidence, the result must remain “unknown”. No automatic bulk retries.

### Acceptance tests for local quarantine

- Check two messages of the same session with different external findings. Compare context and unchanged input data at the test service. Do not adopt a foreign Authentication-Results header, a general filter response, or the finding of the previous message as a DMARC result.
- Track DMARC-Fail with `p=quarantine` until the next rule. Accept a legitimate mailing list email even with `p=reject` based on local findings. In the case of an additional local reason for rejection, check the negative final reply before adoption.
- Check milter and MTA hooks with and without authorization as well as in inadmissible phases. Test permissible hook `relax`, conflicting overrides and the effect of a later `permit` separately.
- For all three stores, check the lock after commit and restart. Test full quota, unclear commit, warning, escalation and denied releases. After a justified release, only authorized, still open recipient jobs may be scheduled and check the audit log.

### Acceptance tests for aliases and SMTP provenance

The [test cases for alias resolution and SMTP origin](docs/addresses-and-provenance.md#acceptance-tests) also include common end goals, permission changes, confidential forwarding and the lifetime of attributes on reused connections.

- Check null reverse-path during submission with and without the optional rejection rule. Allow a legitimate report at the MX. For address and domain, compare direct lists with equivalent string sets.
- Track own and externally received DSN via an authorized hub, hold and retry. The local DSN must retain a new queue ID and the original reference. Only the own one triggers the proposed Lua rule. During the hub, the submission path changes, the origin remains preserved.
- Test a false system specification in the header, via PROXY and via an authenticated handoff without origin rights. None may convey system trust. Check DKIM2 errors and failed reports with null reverse-path independently.

### Acceptance tests for the JMAP outbound copy

- Submit a message with Anna in To, Ben in Cc and two blind recipients when the envelope is missing. The recipients must remain deduplicated in the envelope. With an explicit envelope, only the recipients authorized there must be served, even if an address is located exclusively in the header or exclusively in the envelope.
- Check all delivered variants for Bcc fields including mixed casings and continuation lines. The decoded DKIM2 values of `rt=` from the visible copies must not contain a blind address. Check signatures and compare the ShardPost original byte-for-byte.
- Play through a Bcc addition by a hook and a change of the recipient group before signing. No unauthorized copy may leave the outbound delivery. In case of a temporary error for a blind recipient, only retry this one after restart and check the new signature. Test unknown visibility and an unchanged MX control message separately.

### Acceptance tests for operations and diagnostics

The configuration check must result in the same state and the same sources for the same inputs in CLI and server. Check single file, identical delivery in the Kubernetes volume, nested includes, environment selection, listener replacement and competing patches. A missing optional file may occur, a defective optional file must fail. In case of cycle, mandatory file error or invalid patch, the active generation remains unchanged. Protected test values must not appear in any output. For each field, match the specified reload class with the observed change.

Run the [Lua API acceptance gates](#activation-evidence-and-tests) for every registered callback. The [Reload and Lua acceptance](docs/reload-lua.md#acceptance-tests-before-release) also covers running SMTP transactions, certificate changes, competing releases, mixed states in the cluster, memory changes and failed script workers.

The acceptance includes the test cases for [replies, DSN and DNS](docs/status.md#acceptance-tests) and for [measurements and telemetry failures](docs/telemetry.md#failure-scenarios-and-acceptance-tests). Each new phase receives these proofs together with its introduction.

- Trace two messages of the same session until the retry on a second node. In both log formats, origin, different queue IDs and new attempt IDs must be unique. Distinguish an abort after ID assignment before commit from a confirmed acceptance.
- For request and attempt logs in JSON and text, compare the decoded values with the inputs byte-by-byte. Test cases include null reverse-path, multiple recipients, rewrite, alias expansion, international addresses, separate proxy and peer data, relay, ports, times, IDs and a long multi-line diagnostic. Even after forwarding, all fields must be complete and event boundaries unchanged.
- Check all log levels and error paths with synthetic markings for password, token, AUTH dialog and message content. No marking may appear in the operation log or in the historical explanation.
- Change a map and compare the previous finding with the isolated simulation. With locked network access and read-only state, the simulation must function without external calls. Missing replies must not pretend a positive decision.
- Check direct and upstream listeners with implicit TLS and STARTTLS. Invalid, delayed, and headers sent by unauthorized components must not convey client rights.
- Reconcile CLI outputs, error codes, rights, and HTTP responses with the documented contracts. A another instance must not provide history even with a known queue ID.

### Acceptance tests for the Generic Policy API

- Test all four effects, an unknown effect, incorrect correlation, timeout, and unreachability using identical test cases via gRPC and HTTP. Transport success alone must never grant release.
- Simulate DENY and PERMIT with obligations in observation mode. Compared to disabled observation, SMTP response, queue, route, and deadlines must remain the same. No obligation handler may be called.
- Evaluate two RCPT targets independently in enforcement mode. Test known, unknown, and failing obligations, non-binding hints, and the mapping of NOT_APPLICABLE. PERMIT with continue must reach the next rule, a terminal permit must skip it.
- Test separately for failure before commit, after commit, after confirmed handoff, and for a DSN. When switching modes, the running transaction remains bound to its generation. Diagnosis and simulation must not generate a live call.

### Acceptance tests for MTA Hooks -03

1. **Completeness.** A versioned test table maps every normative rule and every option of the revision to the section, the protocol role, the affected phases, and a test with the target state. For all nine phases, valid changes, forbidden combinations, empty responses, invalid patches, and failures must be covered. Pure scanner obligations are tested via the behavior of a test component. A non-implemented option remains an open gap, even if it is disabled in the start profile.
2. **Interoperability.** Check discovery, registration and renewal, filter order, both serializations, all HTTP versions and authentication variants, as well as explicit loopback exceptions. Error cases include size limits, invalid endpoints, expired registrations, HTTP 429, timeouts, retries, and both error strategies.
3. **Rights.** Reject the same change without grant and apply it with a matching grant. Test read rights, wildcards, narrower subpaths, `values`, `max`, `relax`, and the separation of instances and subscriptions. For mixed allowed and forbidden changes, no part of the patch may remain. Check initial rejection within the adapter and TLS downgrade respectively with and without a matching `relax`. REQUIRETLS must also remain effective with this right.
4. **Routes and retry with Q17.** Evaluate A and B first, only B during retry. Prove the local choice without the hook. On unbound jobs with the pure name profile, accept allowed names and reject direct fields. Test each of the five direct fields individually and combined with matching grants, each with the profile and with `name: null`. Prove inheritance, resetting to null before binding, loop protection and separate transactions for different effective routes. After a reload and worker replacement, verify that a retry still invokes the route phase but cannot replace the bound next hop or source IP.

### Testing limits with a simulated clock

The same test suite runs with FileQueueStore, PostgreSQLQueueStore and RedisQueueStore. The test clock also controls the store time relevant for reservations. A controlled random source provides both boundary values of the jitter.

1. Check for missing values, explicit nulls, invalid ranges and contradictory profiles for all limits. An invalid start accepts no work. An invalid reload leaves the previous generation including running attempts unchanged.
2. Move the clock to just before, exactly at and just past each due time. With the example settings, verify that the first retry falls due at 5:00 and 5:30 minutes at the two jitter extremes. Restart before the retry is due and expect the same stored time without drawing new jitter. Even with maximum jitter, the next base interval must be 10 minutes. Test the sequence up to 240 minutes. The interval stays at that cap even with maximum jitter and a very high error count. Repeated hook failures and times in the past must not trigger an immediate retry loop.
3. Restart the process between two errors and change the interval profile. Acceptance time, age, expiration, attempt counter, error sequence and already fixed scheduled time must be preserved. The next recalculation and CLI explanation must match the generation used.
4. Lead mail and DSN separately until the attempt limit and until expiration. Even with simultaneous expiration and due time, no further attempt may begin. Do not generate any further report on an expired DSN. With the first attempt at acceptance, only temporary failures, negligible attempt duration, no jitter, holds or hook overrides and intervals doubling from 5 minutes up to 4 hours, attempt 35 starts at 117 h 15 min. Attempt 36 would fall at 121 h 15 min. At 120 h, expire the job before the example limit of 48 attempts.
5. Lead reservations with continuous heartbeats, restart and switch to longer terms until the absolute end. Afterwards, renewal and delayed status change must fail. Check the different recovery paths before and after possible SMTP handoff.
6. Exhaust the limits for total load, recipient domain and next hop individually and jointly with multiple workers. Lead multiple domains via the same hub. Start additional pods with PostgreSQLQueueStore and RedisQueueStore and check unchanged limits. Lower the limits during reload and reach the memory reserve. No additional assignments above the budget. Already accepted results must be able to be secured further.
7. Freeze four days of remaining budget for inbound and outbound mail with simulated clock, let ten days elapse including restart and reload and release. Four days must remain. Stop again after another active day and request the same release multiple times. Exactly three days remain. Compare queue ID, acceptance time, results and counters. Without further delivery, the expiration check applies only after these three days.
8. Hold one recipient at commit, deliver a second one. Exceed warning and memory limits. No automatic deletion, release or error DSN through hold. Only continue the open recipient. Check hold during a running handoff with a confirmed and with a lost result. Reservation end remains fixed, neither confirmed nor unresolved handoffs are sent again upon release.

Run the [independent framing and admission cases](#smtp-framing-and-admission-safeguards), [Postmaster delivery cases](#receiving-mail-for-postmaster) and [network and MX cases](#network-boundaries-and-mx-selection) in Docker before production. Exercise malformed input with the independent byte fixtures. Use only isolated DNS and synthetic endpoints for network policy tests.

### Acceptance tests for delivery slot allocation and overload control

- Saturate a lookup pool and verify independent cleanup and outbound delivery slots. Do not start a session goroutine upon receipt before admission, and do not retrieve a job without a slot during outbound delivery. Test cancellation while waiting and during work, simultaneous release and deadline expiration, downsizing and ordered stopping. Occupancy and wait depth must return to zero afterwards. Simulate a worker failure after possible handoff. Check errors, restart with backoff and metrics, without the pool executing the job again.
- **[Panic isolation](#panic-recovery-and-worker-supervision).** Inject a panic in one SMTP session, a worker and a child goroutine separately. Verify failure propagation, session closure, exactly-once local cleanup under concurrent cancellation and continued service for unrelated work. Check 451 only at a valid reply boundary after definitive non-acceptance. Test an incomplete DATA exchange, an unresolved commit and a committed message before the final reply. None may produce a false rejection.
- **Recovery and escalation.** Interrupt outbound delivery after possible handoff and before result persistence. Verify uncertainty handling, preservation of completed recipients, bounded worker restart backoff and no pool replay. Simulate suspect shared state and verify that admission stops, readiness drops and an external restart restores durable state. Repeat with abrupt process termination. Inject recognizable secrets and message fragments into panic values and verify their absence from diagnostics. Check sanitized frames, correlation IDs, build version, counters and the repeated-panic alert.
- Send a large distributor over multiple domains and pods as well as a message larger than the buffer budget together with small independent messages. Check bundle size, simultaneously occupied slots per queue ID and buffer consumption. Large and small jobs must progress. Evaluate weights based on successful assignments, independent of recipient count, transmitted bytes and runtime.
- Permanently fill both groups with a single slot. Over eight assignments, check the sequence first attempt, first attempt, first attempt, retry twice. Alternate workers, create competition for the same reservation and let deliveries fail. Only successful assignments count.
- Fill only one group at a time and use all slots. For exclusively future retries, wait until the due time. Subsequently, trigger a large retry wave under constant new input. Measure oldest executable due time, wait time and progress per group. A saturated hub with many older jobs must not block a free target.
- Simultaneously stress queue, domain and next-hop limits with multiple pods, switch routes and stop workers. No reservation without local capacity, no multiple assignment and no restart of the cycle per pod. Check local standalone operation and shared server stores separately.
- Specifically saturate connections, TLS handshakes, lookup, cleanup and database accesses under sustained input load. Measure goroutines, memory, wait times and open connections. Check cancellation and reload with smaller limits when the wait list is full. Outbound delivery must be able to continue receiving slots, renew reservations in time and store results.

### Load and failure tests for upcoming iterations

The provisional test target is at least 1.6 times the sustained throughput at the same latency limit for each doubling of worker nodes from one to two and then to four. Scale each role separately, then measure the entire path with the queue scaled accordingly. Keep the replication factor and security checks constant. Actual performance remains to be measured.

- Measure for 30 minutes after ten minutes of warming up per stage. Evaluate small messages with one recipient, large messages with many recipients and mixed SMTP and JMAP submission separately. Increase load until the queue age rises permanently.
- Capture acceptances and completed recipient jobs per second, data volume, p95 and p99 of the acceptance time, age of the oldest due job, retry share and time to clear the backlog.
- Test all three stores against the same lifecycle test. Deploy many workers simultaneously on Q17/B. Exactly one reservation must win in the valid store state. Provoke extension against expiry, delayed results, process pauses, clock drifts and recovery before and after the handoff marker. A must never appear again with an intact final state.
- Abort locally while persisting content, journal commit and index construction. Exclude the second writer and check recovery including full disk, damaged journal end and orphaned content.
- Stress PostgreSQL in the isolated Docker profile with small and large mails up to the configured limit. Vary block limits, slow SMTP peers, parallel recipients and holds. Measure memory requirement per transmission, pool wait time, open transactions, lock times, WAL volume, replication lag, disk requirement and cleanup rate. No worker may hold a transaction during a paused SMTP dialog. Demonstrate byte-exact reproduction without a total buffer that grows with the mail size.
- Using a simulated clock, keep one recipient on hold across midnight UTC, complete a second recipient and retain a version for a pending report. After release and completion of the last recipient, remove the active job only once the follow-up job is durable. Referenced blocks must remain readable until their last use. Restart before release and verify the completion marker for the second recipient. Reschedule only the pending recipient. After DELETE, check that the report reference still exists and that each recipient has a final log entry containing the queue ID, local identifier and result, with no address or message content.
- Under sustained load, interrupt block deletion before and after a batch commit, restart and process the same deletion request again. Check for double counting, orphaned blocks and accidental deletion of other generations. Pause cleanup so that the backlog and its age increase, then drain both to zero. Measure PostgreSQL space reuse and file size separately.
- Stop the PostgreSQL writer between blocks, before publication and after commit but before acknowledgment. Incomplete content must never become eligible for delivery. Test cleanup with active and stale writers. Under load, trigger a primary change before and after confirmed acceptance, abort and delivery. Account separately for synchronous replication and lagging asynchronous replicas. Where evidence is missing, verify that delivery is blocked rather than repeated. Rule out stale tokens and duplicate DSN jobs.
- Under load, test Sentinel failover, Redis Cluster slot changes, network partitions, replication lag, AOF restarts and write acknowledgment timeouts. Include repeated JMAP jobs and DSN handoffs. An independent test ledger must track lost acknowledgments, missing content, completed jobs that reappear and SMTP duplicates separately. Any violation of the stated failure model blocks release.
- Compare recovery time, reservation conflicts, expired reservations, blocked shards, work distribution and p99 of acceptance under different persistence profiles. Also test a single large distributor and many workers returning simultaneously.
- Check LMTP response sequences with partial errors, DSN suppression, manipulated DKIM2 reports and the reverse-path via two forwarders. No hidden forwarding destination may appear in the report to the previous hop.

### Joining an existing mail system

A complete site has a public MX, authenticated submission, an internal relay (including JMAP) and egress. The four names in the [master example](docs/switchpost.full.yaml) illustrate roles. The partner gateway alone does not reproduce the internal relay. Qualify the following paths before SwitchPost takes them over from another mail server. The integration settings in section 12 of the example are design proposals. They require changes on both sides where indicated.

#### Forwarding without shared queue access

**Decision (December 21, 2026).** ShardPost already executes Sieve and relays its redirects with the original envelope sender; it relays them to SwitchPost over a dedicated authenticated input instead of Postfix. SwitchPost keeps srsmail as the SRS and DKIM2 provider and calls its REST API for the forwarded copy and for bounce validation at the MX, so keys and outstanding SRS addresses stay with srsmail. srsmail needs a versioned SwitchPost source context in place of its Postfix snapshot. The overlay is optional: an administrator may configure the redirect input and the provider, and without them SwitchPost works fully; a redirect input without a provider fails the load check. The provider contract below remains the reference; [M6.1](docs/developers/milestones.md#m6-forwarding-overlay) implements the decision.

**Current dependency.** The srsmail core handles sender rewriting, issuance records, return validation and prepared external copies. The separate native adapter combines three capture Milter inputs with a read-only Postfix spool, a per-recipient pipe helper and an LMTP proxy. ShardPost executes Sieve during LMTP delivery and relays each redirect over SMTP to Postfix with the original envelope sender, where srsmail rewrites it (ShardPost `internal/delivery`; corrected on December 21, 2026: Dovecot is no longer in use). The adapter may read multiple active queue files to match one LMTP observation. An early Milter callback cannot identify every final alias target or a later Sieve action. A queue ID alone proves neither ownership nor content.

**Target boundary.** Support an adapted srsmail core as one candidate and replace the Postfix-specific producer with a restricted SwitchPost adapter. No spool mount, database credentials, queue enumeration or general-purpose read API for a filter or forwarding service. The queue manager authorizes one instance, committed job generation and its explicitly authorized branches. Use an authenticated private Unix socket, separate capabilities for producing plans, submitting prepared copies and validating returns, bounded deadlines and byte limits. Record identifiers and state changes without message data or bearer material. Preserve the authorized pre-mutation snapshot and the sealed variants until dependent work is complete.

**Provider-neutral contract (proposed v1).** SwitchPost owns its queues. Only its queue manager accesses the store on behalf of this integration. The adapter receives work pushed by the owner. It cannot fetch traffic by ID, list jobs, acknowledge arbitrary branches or issue queue commands. No shared filesystem layout, database account, writable spool or read-only spool is part of the interface. Use a protected local socket with peer authentication and method-specific authorization. A remote deployment requires mutually authenticated, encrypted transport and the same scope checks. No untrusted message field establishes authority.

| Exchange | Duty of the caller | Duty of the receiver |
|---|---|---|
| Negotiate | SwitchPost specifies version, required features, message and plan sizes, branch limits and deadlines. | The provider declares supported profiles and limits. Block incompatible required configurations. Never downgrade a particular job or drop a branch. |
| Record actions | The mailbox adapter reports an opaque attempt handle, scoped action IDs, actual actions, output digests and protected streams, followed by a durable completion marker. | SwitchPost joins those facts to the final LMTP receipt for that attempt. Acknowledge only persisted observations. Reject cross-instance, expired or conflicting evidence. Events may precede the receipt. |
| Register and seal | SwitchPost pushes the closed plan and only necessary, bounded content streams. Use a random context ID scoped to producer and instance, immutable generation, branch IDs, byte lengths and digests. | Validate the manifest and content before publishing. Return the same receipt for an identical repeat. Refuse changed data under an existing identity. Expire incomplete uploads safely. A receipt is not a delivery result. |
| Deliver and reconcile | SwitchPost requests a specific branch. Grant one scoped prepared submission for that context, generation, branch and allowed target. | The provider prepares the envelope and signs as required. Submit only through the private prepared input. Egress verifies the grant, checks target, TLS and limits, and records the branch receipt with its queue commit. Bind the first accepted bytes and envelope to that receipt. Replays return the same result or conflict. Never permit arbitrary relay. |
| Return and retire | Route reserved returns to a separate validator. Request completion only after all dependent work is durably resolved. | Validate issuance and propagate to the recorded previous hop only. Expose status only for owned contexts. Release work copies after both sides have durable completion evidence. Retain required issuance and replay protection independently. |

Persist the authorization record across process changes. Rotate short-lived credentials independently of job identity. A restart can reissue a grant only against the same authorized branch after reconciling prior use. Query the scoped durable receipt after a lost response. If neither side can establish the outcome, isolate the disputed transfer for operator reconciliation without resending automatically. This is a new private adapter contract. It does not imply exactly-once delivery to an Internet peer or change the ordinary SMTP and gRPC handoff contract. Enforce backpressure and bounded streaming, audit denials and expose pending age, unresolved branches and errors without address or ID labels. Test credential rotation, stale generations, cross-tenant access, incomplete uploads, replay with changed bytes and loss of either endpoint.

**Possible srsmail implementation.** Keep sender rewriting and return keys at the provider. Adapt its versioned API and replace the old queue scanner and pipe helper. An adapter for actual Sieve actions is still needed. It may reuse the existing helper after qualification. No provider is mandatory for installations without external forwarding. An enabled forwarding policy must never silently become direct SMTP when the provider fails.

1. **Commit the root.** Save the incoming envelope separately from the effective branches, their immutable content references and digests, original recipients, visibility, DSN parameters and verified origin. Persist pending work atomically with acceptance. Do not start a second delivery from an external alias branch owned by this adapter. Before commit, a required unavailable integration defers acceptance. After commit, the queue owns recovery.
2. **Observe actual delivery.** Give the protected LMTP adapter an opaque branch handle bound to the attempt, envelope and exact transmitted bytes. Bind the real backend session and per-recipient final reply to staged Sieve output and its authenticated completion events. Keep the existing ShardPost LMTP receipt path until a replacement is qualified. A local success is durable even if external preparation fails. A redirect is a forwarded copy. Vacation and Notify are separate originated messages. A discarded message creates no invented copy. Missing or ambiguous evidence keeps affected work pending with an alarm. Require a positive end-of-actions signal even for zero redirects. Never infer success from a header or a timeout.
3. **Close the plan.** Account for surviving local, archive and external copies, including completed branches. Retain cancellation evidence but exclude cancelled copies from delivery. Bound the total plan including encoded content, not only individual messages. Negotiate the peer's branch and size limits. Never truncate or split a complete plan to bypass a limit. The current srsmail v3 snapshot contract limits branches to 100 and names Postfix-specific sources. Require a versioned extension for SwitchPost provenance and conformance tests before use. Never claim a SwitchPost record came from Postfix. Reject unsupported mandatory profiles, including SMTPUTF8, DSN or eight-bit content when needed.
4. **Transfer a branch.** Journal the stable context, generation, digest and branch before registration. Register and commit the complete plan with srsmail, then request delivery by branch. Reconcile interrupted operations against the same context. A plan commit does not prove delivery. Only the authorized prepared input may submit the resulting copy to egress. Preserve its bytes, envelope constraints and required TLS. Do not sign, archive, expand or rewrite it again. Egress owns onward retries after durable acceptance. An uncertain srsmail transfer requires reconciliation and operator review if unresolved. Never create a fresh context to escape uncertainty. This coordination is specific to srsmail and does not add a status RPC to ordinary SMTP or gRPC relaying.
5. **Protect the return path.** Only external forwarding changes the envelope sender for SRS. Keep local delivery and visible authors intact. Require a null reverse-path on the reserved DSN path and have srsmail verify both the token and a live issuance record before authorizing the bound return. Keep DKIM2 propagation separate from signing locally generated DSNs. Classic forwarding requires proven absence of DKIM2 fields under an authorized policy. Invalid verification is never absence. Keep the original return authority and its issuance state available across cutover until outstanding tokens expire.

**Acceptance fixture.** One alias leads to local storage plus an external Sieve redirect. Interrupt after local success, after plan registration, after egress commit before acknowledgment and during retirement. Prove no repeated local delivery, no parallel external replay, no full-queue access and no loss of outstanding evidence. Repeat with two indistinguishable messages, forged handles, duplicate events, failed or partial LMTP, a changed body, an expired return, a valid signed return, a held branch and a plan one byte or one branch over budget. Test the ShardPost redirect relay and any future ShardPost action adapter separately. LMTP success alone does not establish Sieve compatibility.

**Implementation status (M4.3 WP-4, December 20, 2026).** Not implemented. The provider, a versioned srsmail extension for SwitchPost provenance and a Sieve action adapter do not exist yet, so this gate is open and blocks the forwarding migration: Postfix with srsmail keeps external forwarding and Sieve redirects. The work moved to [M6](docs/developers/milestones.md#m6-forwarding-overlay). SwitchPost's own alias forwarding to `lookup.alias_forward_domains` with DKIM2 revision is a separate, qualified path; it does not rewrite the envelope sender for SRS. The [M4.3 role comparison](docs/developers/m4.3-roles.md) lists the qualified roles.

**Implementation status (M6, December 21, 2026).** Two pieces exist. A route with `routing.transport: srsmail` hands a redirect that a mailbox server executed and relayed with the original sender, marked by its first field after the trace fields (ShardPost and Pigeonhole write `X-Sieve-Redirected-From`), to srsmail as one version-3 `relayed_redirect` context per target (a provider-side operation, not a Postfix source), with derived identity, the handoff risk before delivery, uncertainty kept on a lost answer and no route choice past it. On the MX an `srsmail` lookup connection validates SRS return addresses at RCPT for the null sender only, and a route in `forwarding.mode: return` returns each bounce through `/v1/returns/deliver`. A submission listener with `smtpd.redirect_accounts` is the mailbox server's input: the job records a message one of those accounts submitted after its own login, and only for such a message does the marker count; the instance's relay host must be an srsmail redirect route. A listener with `smtpd.prepared` is the egress input for the copies srsmail prepared: no verification, address mapping, automatic copy, PREPEND field, Lua body check or cleanup content rule applies to them. An external alias target that only alias expansion reached goes to srsmail as `producer_alias_expansion`, a root plan of one target with the hosted alias address as incoming recipient; srsmail applies the relayed-redirect rules to it. A prepared copy is recorded with the job and keeps every field it came with: no `smtp.remove` or `outbound.transmit` edit applies, while a final route still adds its delivery fields above it. The prepared input is authorized by the client prefixes of `smtpd.prepared_client_ip_in` and the ordinary relay rules, as the Postfix reinjection listener it replaces; without a grant key it records no receipt, so a lost acceptance reply can queue a copy twice, as in ordinary SMTP. A return takes the classic route only when the job records no DKIM2 fields in the message as received, before a Milter, hook or rule changed it. Since December 22, 2026 the prepared input can require a grant per branch (`smtpd.prepared_grant_key`, the "Deliver and reconcile" row above): srsmail signs the branch, the exact bytes, the envelope and the TLS requirement, the queue commits a receipt with the job, and a repetition gets the first queue ID. A Sieve action adapter is not needed for ShardPost: it executes the script itself, stores a local copy first and relays each redirect as its own authenticated submission, so there are no staged actions to correlate with an LMTP receipt. It would be needed for a mailbox server that leaves redirects to SwitchPost, which no deployment asks for. Configuration is in [configuration.md](docs/configuration.md).

#### Canonical rewriting and automatic blind copies

Two independent, optional cleanup modules follow the broad order in [Postfix address rewriting](https://www.postfix.org/ADDRESS_REWRITING_README.html). SwitchPost uses typed maps and explicit authorization. Omission disables each module. [Section 13](docs/switchpost.full.yaml) of the master example shows both.

**Canonical.** Apply one-to-one mailbox rewrites to the selected classes only. Use the sender or recipient map first, then the common map on a miss. For each map, try the full mailbox and then the exact @domain. Fold the DNS domain only. Preserve local-part case, quoting and extensions. An @domain result substitutes only the domain. Stop at the first valid match. Never recursively rewrite a result. Only a genuine miss leaves the mailbox unchanged after all candidates. Reject malformed static results at load time. Defer on invalid dynamic data, ambiguous destinations or backend failure. No lists, commands or implicit catchall forwarding.

- During MAIL and RCPT retain the submitted addresses and compute tentative effective addresses before directory and alias resolution. Enforce original admission and effective destination permissions. An explicitly authorized legacy address mapping may establish directory membership, never relay permission. Check authenticated send-as rights on both forms. Keep the null reverse-path empty, preserve ORCPT and the original DSN association, and keep the original envelope sender as the error-report target. Exclude protected SRS and report paths.
- Envelope changes do not change headers. Header sender and recipient classes require explicit opt-in on trusted submission and apply to parsed From, Sender and Reply-To or To and Cc mailboxes respectively. Preserve display names and unrelated fields. Never derive envelope recipients from headers. Recheck account rights, syntax, visibility and signature permissions before outbound signing. No automatic rewriting of incoming signed MX headers.
- Compute automatic copies from canonical envelope addresses before alias expansion. Keep tentative decisions attached to source addresses. If an authorized filter changes a source through before_queue, invalidate its derived decisions and recompute from the new input before final validation. Do not feed previous module output back into the module.

**Implementation status (M10.5, December 22, 2026).** The header classes are built as described ([lookup](docs/lookup.md)); a message that arrives with a DKIM or ARC signature is left alone, because the rewrite would break it. Tests: `TestRewriteFields`, `TestCanonicalHeaders`, `FuzzReplaceAddresses`.

**Automatic BCC.** Combine an unconditional target per eligible message with one optional sender-map lookup per nonempty effective sender and one recipient-map lookup per effective accepted recipient. All matching rules contribute. Rules may choose the original envelope instead of the canonical key. Each lookup uses a full mailbox then @domain and returns one authorized mailbox or a miss. A fixed rule needs no map. Bind each rule to a trusted route and an explicit destination allowlist. Reject ambiguous routing for the same copy. Suppress duplicate deliveries to the same target on the same route and version while retaining all obligations. Never merge across incompatible security contexts. A user-supplied recipient cannot cancel a required archival copy. Distinguish ordinary blind delivery from archive delivery, which additionally requires the dedicated archive path below.

Only run on eligible new business mail at the selected boundary. Exclude automatic copies, system reports, SRS returns, prepared traffic and retries. Carry protected lineage across authorized internal hops and bind each rule to a single owner. No public header disables copying. Keep generated branches out of visible headers, user status and external DSNs. Enforce storage, final fanout and recipient quotas before accepting. A failed required lookup defers the entire transaction. A later copy failure affects that branch only and alerts the operator. Persist the plan with the parent and keep the content until all references are released.

**Tests.** Combine always, sender and recipient rules on a two-recipient submission. Send both map hits to the same audit address and expect one audit branch plus the distinct fixed copy. Verify a domain-only rewrite retains the local part, a changed sender fails unauthorized send-as checks, an alias fanout cannot multiply the automatic copies, and an unavailable directory cannot silently skip one. Test empty sender, signed headers, hidden recipients, a filter changing a source, restart during copy delivery, duplicate reinjection, forged bypass headers and disabled modules. Explain original and effective keys and copy counts in privileged preview without contacting live providers.

#### Archive copies and role-specific controls

- **Archive profile of automatic BCC.** On the public MX look up each accepted original recipient. At first originating egress look up the effective envelope sender. Resolve aliases and catchalls through the account authority. A real miss produces no copy. A required lookup error defers before acceptance. Validate each returned archive address against the dedicated authorized route and destination set. Stage one hidden branch per root, direction, archive target and content variant, retaining all source associations. Capture the sealed authorized version before per-hop delivery headers, with JMAP Bcc already removed. Never expose archive targets in public headers or DSNs. Include the branch in capacity and forwarding plans. Commit it with its parent. After acceptance retry only outstanding work, escalate terminal archive failure internally and never archive the archive itself. Test duplicate aliases, different targets, a failed archive after mailbox success and restart.

  **Implementation status (M4.3 WP-2, December 20, 2026).** `bcc.archive: true` is accepted. Load refuses an archive rule on recipients unless `bcc.key: original` and one on the sender unless `bcc.key: canonical`, and refuses its route when a served domain, a relay host (instance or global), a static route selection entry or an ordinary copy rule of any instance also uses it, and refuses `smtp.delivery_headers` on it, so no visible recipient is admitted to the archive route and the stored copy names no archive target. Deliver ignores a map or hook choice of an archive route without binding it after a deferral, and the route preview shows the same; visible recipients queued on a route before it became an archive route wait as `route.archive_reserved`. An archive rule skips a message whose every accepted recipient lies in its `bcc.allowed_domains`, so an archive copy that arrives again, here or at another instance, is never archived itself. A `bcc.source: always` archive rule needs no key. Copies are planned as for ordinary rules (one hidden copy per target with every source, an archive copy that would lose a source past 64 deferring the message, the allowlist and the dedicated route; a lookup miss gives no copy, a lookup error defers before acceptance), carry no DSN, count against limits and quotas, and are retried alone after a restart. A terminal failure is escalated to the operator log as `automatic copy failed`: by delivery when a report ends the copy, and by both stores when the copy's lifetime runs out, also after an expired lease (`queue.EndedCopy`), and counted in `switchpost_queue_automatic_copies_failed_total` by route. Since M4.5f the escalation is durable: the transaction that fails a copy also writes its failure record (`queue.CopyFailure`: job, recipient index, route, last reply code, reason and time, never an address or content; file store journal and snapshot, PostgreSQL `sp_copy_failure`, schema version 26). The queue manager's maintenance tick logs and counts the pending records in batches of 256, up to 16 batches per tick, and then marks exactly the records it logged (PostgreSQL numbers a record before its transaction commits, so a lower number can appear after a higher one), so a record is escalated at least once, also after a crash or a lost store connection, and possibly twice after a crash between the log and the mark. A file store whose journal since the last checkpoint was written by an earlier version derives records for the copy failures in it again on the first start, so those may be escalated a second time. A copy ended as discarded counts as failed, as before. Records outlive their job; the newest 1000 escalated ones are kept beside every pending one. The delivery log line of the failed attempt carries `automatic_copy`. A held copy does not expire and so is not escalated until released. Tests: `archiveVariants`, `TestArchiveCopies`, `TestArchiveSourcesKept`, `TestArchiveNotArchived`, `TestRouteSelectionArchive`, `TestRouteSelectionArchiveDeferred`, `TestArchiveRouteVisibleLease`, `TestPreviewRoute`, the store cases "an expired automatic copy is reported", "an archive copy fails after mailbox success" and "a failed automatic copy leaves a durable record" (both stores), `TestEscalateCopies`. `switchpost-queue admin copy-failures` lists the records (permission `inspect`). Not built here: alias and catchall resolution belongs to the lookup service behind `bcc.map_ref`; content variants per root follow with the forwarding plans of M4.3 WP-4; the archive target is a mailbox address, so a message whose recipients are all in the destination set for another reason is not archived either.
- **Internal relay.** Keep internal applications, [JMAP submission](#migrating-shardpost-submission-from-postfix) and delayed traffic on distinct authorized inputs. Use the ShardPost migration contract in section 3. Prove all-or-none RCPT admission and exactly one signing path for each input. Compare both classic DKIM signers, the abuse filter, DKIM2 originator, prepared and DSN chains, including trusted origin macros. Preserve local report injection without granting system identity to arbitrary network clients.
- **Directory and content policy.** Give access decisions, header additions, authorized redirects, holds and per-recipient TLS requirements separate typed bindings. Never pass arbitrary Postfix action strings to the access enum. A TLS-required recipient on a plaintext connection must fail independently of other recipients. Where downstream address verification is required, use a qualified authoritative directory or a bounded verification service with cache, loop prevention, no DATA, and temporary failure on uncertainty. Replay quota, sender rights, role addresses, MIME attachment, body, header and per-transport filtering fixtures. Use a qualified filter for checks outside Go regexp. Test documented client command corrections separately. Keep strict parsing unless a narrowly scoped compatibility rule passes protocol tests.
- **Delivery controls.** A positive route recipient cap limits actual recipients per transaction independently of reuse, remote limits and concurrency. A positive minimum start interval spaces transaction starts across workers sharing that transport in one logical queue. Reserve the next slot atomically. Waiting consumes no attempt. Test one recipient and two seconds with parallel workers. For a delayed TLS path bind a dedicated verified relay up front if required. Test its queue ownership and required encryption on both hops. Never switch a bound job to another route on failure.
- **Cutover.** Compare the size limit and the mail and bounce lifetimes in use with the example's 50 MiB and five days. Set limits explicitly for the target, including headroom for generated fields and copy plans. Compare public MX suppression of DSN and PIPELINING and submission suppression of DSN per listener. Drain old jobs at their original owner. Run synthetic success, permanent failure, outage, restart and uncertain handoff cases for each role before switching new traffic. Compare observable outcomes, never send a second live copy as a test.

<a id="9-open-decisions" name="9-open-decisions"></a>

## 9. Implementation decisions and release gates

All 19 design questions have baseline answers. The last column specifies evidence required before use. Source inspection, examples and test targets do not establish interoperability, durability or measured capacity. Operators select deployment profiles and provision trust material. Unsupported required features prevent activation. Never substitute a weaker path on failure.

| ID | Implementation decision | Evidence required for release |
|---|---|---|
| 1 | Prefer PostgreSQL for server deployments. Use the local file store for a single owner and Redis only under the restricted profile below. | Crash during each publish step, isolate the previous owner, promote a qualified replica, recover counters and prove that completed recipients stay complete. |
| 2 | Deliver to ShardPost over LMTP on a protected Unix socket. Configure one owner per delivery header. | Run both header pairings, check actual stored messages and verify partial results across a restart. No LMTP deduplication assumption. |
| 3 | Resolve the authenticated principal within the configured tenant. For password authentication, Nauthilus `api/auth/v1/auth.proto` supplies a field name in `unique_user_id_field`. Require exactly one stable nonempty ID from that entry in `attributes`. Bind OAuth introspection to the trusted issuer, intended resource, active unexpired token, submission scope and a verified subject-to-account mapping. | Test identical accounts across login methods, alias changes, ambiguous IDs, wrong audience, expired token and outage. Reject invalid credentials. Defer on internal contract failure. Disable a mechanism without a qualified identity path. |
| 4 | Use immutable LMDB maps, or CDB where a file exists already. Support Policy Service OK, DUNNO, REJECT and DEFER plus validated reply codes in the proper phase. Use Milter v6 and the standard macro set above. Require explicit permission for additions. | Replay the deployment’s complete policy vocabulary and macros. Reject unsupported static requirements. Treat unexpected replies as adapter errors, never implicit permission. |
| 5 | Default each hook registration to no grants. Start evaluation in observation mode. Independently authorize phases, reads, changes, named routes and direct overrides including `nextHop`, `port`, `mxLookup`, `sourceIp` and `tls`. Restrict addresses, ports and trust profiles per registration. | Exercise the full draft matrix including optional functions, grant revocation, relax, cross-instance references, illegal destinations and existing bindings. |
| 6 | Isolate roles with independent identities, sockets and resource limits. Share a host only within a common operator trust domain. Require separate VM or machine boundaries between mutually untrusted operators. | Attempt cross-instance reads and writes, saturate CPU, memory, disk and file descriptors and verify independent delivery capacity. |
| 7 | One JMAP service owns scheduling and cancellation: `switchpost-jmap`, or the mail store's own. Follow the [single-path migration](#migrating-shardpost-submission-from-postfix) and the [JMAP submission server](#jmap-submission-server). The native contract adds durable submission identity. | Race sendAt against cancellation and change adapters with old jobs outstanding. Verify one owner after restart and no replay after an ambiguous SMTP transfer. |
| 8 | Use the separate DKIM2 daemon contract above. Bind return evidence and capabilities to their specific operation and instance. | Verify the selected build against signed fixtures, altered evidence, recipient isolation, key rotation and refusal of externally sourced signing requests. |
| 9 | Use the section 8 scaling target. Establish a sustainable single-node baseline before sizing a deployment. | Record acceptance and delivery rates, latency percentiles, backlog slope, resource use and cost per recipient under fixed traffic and fault profiles. |
| 10 | Ship the separate Go/Cobra CLI. Use the same compiler and versioned OpenAPI model as the service. Generate the command reference from the command tree. Use the same tree for optional manpages. | Compare CLI and server diagnostics, test permission denial, dry runs, version skew, JSON stability and generated help in CI. |
| 11 | Share a validating resolver only within one trust and network view. Give split DNS and separate tenants distinct profiles. Accept validation status only from a local validator or authenticated trusted validating resolver. | Exercise secure, insecure, bogus and indeterminate answers, forged AD, truncation, TCP fallback and timeouts. Never switch to an untrusted resolver. |
| 12 | Enable bounded Prometheus metrics from the first increment. Configure trace export explicitly per trust domain. Keep full operational logging independent of sampling. | Compare load with export on, off and stalled. Test series exhaustion, missing targets, lost exports, secret exclusion and retry correlation. |
| 13 | Apply the phase-specific soft-bounce policy in section 3 and the fixed lifetime rules below. Only approved reason pairs are configurable. | Verify exact replies before and after softening, original status retention, expiration, hold, NOTIFY suppression and absence of recursive bounces. |
| 14 | Prepare immutable generations locally and coordinate incompatible changes with an admission barrier. Keep the last valid generation on preparation failure. | Interrupt distribution, partition one worker, roll back and prove that no stale owner resumes after a change of trust or storage. |
| 15 | Use isolated Lua API v1 workers with the section 10 budgets. Default to the interpreter. Allow JIT only on explicitly qualified isolated platforms. | Measure peak memory and termination latency under allocator pressure and infinite loops. Require identical validated results and sandbox behavior in both execution modes. |
| 16 | Enable Generic Policy per stage with an explicit target mapping, initially in observation. No default obligation handler or implicit Nauthilus priority. | Verify every mapping against the actual authority. Exercise all four outcomes, unknown obligations, skipped rules, timeouts and post-acceptance handling. |
| 17 | The last relay performing public MX delivery owns DANE and MTA-STS evaluation. Pin each internal hop to a verified service and an explicitly authorized delivery policy. | Prove identity, routing and REQUIRETLS propagation across hops. Break the downstream policy and confirm a safe stop with no plaintext escape. |
| 18 | Persist STS state by policy domain and trust profile across generations. Use local durable state for one owner and a shared PostgreSQL cache for interchangeable workers. | Restart, move ownership, fail refresh and corrupt one record. Verify original expiry, isolation and enforcement during outages. |
| 19 | A separate TLS-RPT service sends reports. Combine instances only with explicit membership in the same reporting organization and verified reporting identity. | Replay duplicate batches from independent pods, split a UTC day, lose acknowledgments and test inaccessible destinations without blocking mail. |

### Queue operating profiles

Start PostgreSQL with 1 MiB chunks and eight connections per queue process, of which a quarter stays reserved for dispatch, renewal and result persistence (`postgresql.pool_size`, `postgresql.reserved_dispatch_connections`); more only once pool waits show the need. Bound the total across processes against the server capacity. Reserve a further management connection outside the application budget. Use a single 10 s handoff deadline. A local durable profile requires WAL flush and durable storage. For automatic HA require a synchronous standby and [synchronous_commit](https://www.postgresql.org/docs/current/runtime-config-wal.html#GUC-SYNCHRONOUS-COMMIT) set to `remote_apply` with a configured synchronous standby set. Verify participation, fence the former writer and promote only a node proven to include the acknowledged history. A setting alone does not establish that fact. Suspend writes on lost quorum or uncertain ownership. Resolve ambiguous commits by local queue ID, including during maintenance.

Keep one logical Redis queue and its atomic quota, scheduling and lease state in one hash slot for the initial profile. Scale independent queues across slots. Disable configurations requiring cross-slot atomicity. Use the shared durable content store above, no eviction, AOF on primary and replica, and require `WAITAOF 1 1` with the remaining finite deadline on the writing connection. Insufficient acknowledgments leave the result uncertain. Gate dispatch until durability is confirmed. On failover require the independent reconciliation evidence described above. No automatic release of a rolled-back partition. If the deployment cannot enforce that boundary, use PostgreSQL.

Use 60 s reservations, renew every 20 s and stop after 30 minutes from acquisition, including renewals. Bound each operation by the remaining attempt budget. Persist uncertainty before another worker can dispatch. Keep the five-minute retry start, four-hour interval ceiling and up to ten percent upward jitter. Start with a 64-attempt safety cap, independently configurable from the 48-attempt example. Ordinary mail has 120 hours of active lifetime. Locally generated DSNs inherit the instance’s ordinary mail lifetime by default. Only an explicit override changes their duration. Hold suspends the applicable clock. Soft bounce extends neither limit. Expiration invokes the normal final reporting decision exactly once. An expired report never starts another DSN.

### Operations, rollout and qualification

- **CLI and access.** Default to a local permission-restricted Unix socket with authenticated peer identity. Remote administration is opt-in with mutual TLS and per-instance authorization. Split inspection, simulation, queue mutation and configuration activation privileges. Require an audited reason and expected state version for mutations. Reject stale requests. Return stable machine-readable errors, nonzero on errors, zero for valid configurations with warnings. No live policy calls from previews. *Implementation status (M3.6 WP-4, December 20, 2026): each role program carries only offline commands. `config check` and `config show` inspect, `route preview` simulates; all three compile the configuration as a candidate, read files only, need no socket, state directory or role user, start nothing and leave every file unchanged (`TestCommandsNeedNoPrivileges`, with the configuration in a read-only directory); the exit codes are 0 for a valid configuration with warnings, 1 for an invalid one or a failure, 2 for a usage error (`TestConfigCheckValid`, `TestConfigCheckInvalid`, `TestUsageErrors`), and no credential is rendered (`TestSecretsNeverRendered`). Between roles, the IPC sockets admit only the configured peer users (`ipc.ListenConfig.AllowedUIDs`). Activation is a SIGHUP to the role process, which only its user or root may send; a candidate is checked like `config check` and a refused one keeps the running generation. Server queries, queue mutations with an audited reason and expected state version, and the authenticated management socket did not exist then: there is no command that could need these privileges, and they come with the management API, which stays open after M3.6 (progress, M3.6 plan). Implementation status (M4.5 WP-2, December 21, 2026): each instance's queue manager serves the management API ([contract](docs/api/admin-v1.yaml)) on a local Unix socket that admits only the user IDs `admin.roles` names, checked by peer credentials; inspection (`inspect`) and queue mutation (`queue_mutate`) are separate permissions, per instance. A hold or release carries an audited reason and the job version the operator saw; the store compares that version in the same step as the write, so a lease, a delivery result, an expiry, a hold or a release in between is refused as stale (the version covers state, due time, lifetime and hold; a risk marker or a delay notice record alone does not change it) (contract case "checked hold" for both stores, `TestStaleBetweenInspectAndHold`). Mutations are audited with the peer's user ID at a level no logging level filters (`TestAuditBelowLogLevel`), a malformed recipient selection is refused rather than read as every recipient (`TestRecipientsMalformed`), at most four requests run at a time (`TestBusy`), a stop waits for running requests before the store closes (`TestServeDrains`), and the client connects only to a socket the queue user serves (`TestPermissions`, `TestHoldRelease`, `TestSocket`, `TestContract`, `TestContractResponses` with every documented status checked against its schema, e2e `TestAdminHoldRelease`). Since M4.5 WP-2b the API also lists queued jobs (`inspect`, paged by queue ID, filtered by state and hold; storetest "job listing" for both stores), plans the configuration on disk against the running generation (`simulate`) and activates it (`activate`, audited reason) through the reloader SIGHUP uses, refusing a restart-class change with the restart paths in the refusal and an activation planned against another generation as stale (e2e `TestAdminActivate`). The generation counter starts at 1 with each process, so a plan made before a restart must be made again. Since M4.5 WP-2c both stores record each recipient outcome as an event (an attempt's result with its lease's attempt ID and time, an expired lease, a lifetime end), keep the newest 32 per recipient across restarts until the job ends, and the API answers them with stable evidence IDs, a page of recipients at a time (`inspect`, `GET /v1/jobs/{qid}/events`, `switchpost-queue admin history`; storetest "attempt history" and "attempt history bound", `TestHistory`, e2e `TestAdminHoldRelease`); outcomes recorded before carry no event, except journal records the file store replays after an upgrade, whose events carry no time; a route-selected deferral shows the newly bound route. Since M4.5 WP-2d an instance opts into remote administration with `admin.remote`: the queue manager serves the same API over HTTPS with mutual TLS, identifies the peer by the common name or a DNS name of its verified client certificate, grants the rights of the roles naming it in `admin.principals` for that instance, capped by the listener's permissions (inspect only by default), and audits it by that name; an unnamed certificate, one of another CA or none is refused (`TestRemote`, `TestRemoteAudit`, `TestPrincipals`, e2e `TestAdminRemote`); a request naming another instance is refused. Since M4.5 WP-3 the queue manager runs the `config.check` and `ops.explain` Lua rows with this API: every plan and activation reviews the candidate with the active generation's `config.check` bindings (verified findings are warnings, a failed enforced binding refuses the candidate), and `GET /v1/jobs/{qid}/explain` answers inferred explanations resting on recorded evidence IDs (`TestLuaConfigCheck`, `TestLuaExplain`, e2e `TestAdminLua`, [Lua coverage](docs/developers/lua-v1.md)).*
- **Reload.** Distribute a signed generation manifest with content digests and local secret references. Verify, compile and reserve resources before acknowledging readiness. Keep compatible changes rolling at the established handshake, transaction and attempt boundaries. For incompatible authorization, routing ownership or namespace transitions stop affected admissions, drain for up to five minutes, fence laggards and publish the new epoch only after all serving owners agree. A missed deadline leaves admission blocked until reconciliation. Roll back with a newly validated generation, never by rewinding queue state. Store migration remains a separate controlled operation.
- **Policy mapping.** For each authorized stage declare the service target, operation, subject source, resource and allowlisted context fields. For example, an authenticated submission RCPT check needs the stable account ID, effective sender, current recipient and instance. Require an agreed vocabulary before enforcement. Unsupported mandatory obligations make permit unusable. Apply the configured indeterminate path. Advice has no authority. Do not send credentials or message bodies.
- **DNS and STS.** Start with two resolver attempts within five seconds total per resolution, further limited by the stage deadline. Persist the validated STS policy, mode, MX patterns, policy ID, fetch time, provenance and absolute expiry atomically. Refresh halfway through its lifetime or on an ID change. Failed refresh never extends or clears an unexpired policy. Apply RFC 8461 discovery after genuine expiry. Distinguish an inaccessible cache from a known first contact. Defer when required protection cannot be established. Keep DANE precedence and enforce REQUIRETLS independently.
- **TLS reports.** Authenticate bounded batches over mutually authenticated gRPC. Deduplicate by organization, producer and durable batch ID. Store aggregates and send state together in a local durable journal or PostgreSQL for multiple service replicas. Retain deduplication keys for seven days, refuse older batches and alarm on loss. Use only validated published destinations over the supported HTTPS or mail transport. Keep the 24-hour send retry window independent of the UTC reporting day. Disable unsolicited inbound report ingestion by default.
- **Telemetry and sizing.** Start with 10,000 series per process, a bounded overflow series per metric family within that budget, 1% trace sampling when configured and a 2,048-span asynchronous buffer. Count drops without affecting delivery. Preserve identifiers in logs or authorized traces only. Measure after ten minutes of warm-up for at least 30 minutes at each load level. Start with a local test sink, p99 queue acceptance under two seconds for 64 KiB single-recipient messages and no sustained backlog growth. Repeat separately with large messages, high fan-out, outages and retry waves. Report measured limits and recovery times before setting operator SLOs. These are qualification targets, not performance guarantees.

## 10. SwitchPost Lua policy API v1

**Scope and precedence.** This section defines the Lua contract. The [reload guide](docs/reload-lua.md) explains how generations change. Separate workers are required. Q17/B retains its bound route even after two failures. See the [status catalog](docs/status.md) for protocol replies.

**Implementation status (M3.3 WP-6, December 19, 2026).** The registry holds all 41 rows, and the configuration checks every binding against its row: stage, script below `lua.root`, read and required fields, actions, error policy, reply and reason keys, operations and header names, map allowlist, parameters against their schema, and a budget that may only lower the instance's. receive runs bindings at `inbound.connect`, `inbound.helo`, `inbound.mail_from`, `inbound.relay`, `inbound.rcpt`, `inbound.before_data`, `inbound.end_of_headers` and `inbound.end_of_message` through `smtpd.lua_ref` in the matching lists, and at `inbound.starttls`, `inbound.tls_ready`, `inbound.auth_capabilities`, `inbound.auth`, `inbound.reset` and `inbound.disconnect` through `lua.calls`; cleanup runs `cleanup.before_queue` through `cleanup.lua_ref` and `cleanup.committed` through `lua.calls`; in separate `switchpost-lua` worker processes per instance and generation, with `lookup.get` over static maps and header changes at the end of the message. Envelope changes (`set_sender`, `add_recipient`) at `inbound.end_of_message` followed in M3.4 WP-9b, with the changed envelope resolved again before cleanup. Refused at load as gaps: bindings at the other 25 stages, `remove_recipient`, envelope changes at `cleanup.before_queue` and connection maps in `lua.map_allowlist_ref`. The [coverage table](docs/developers/lua-v1.md) lists every row and rule with its evidence and the deviations. The contract below stays the goal.

**Implementation status (M4.4 WP-3a, December 21, 2026).** `switchpost-deliver` runs bindings through `lua.calls` at `outbound.connect`, `outbound.greeting`, `outbound.capabilities` (with `require`), `outbound.mail_from`, `outbound.rcpt`, `outbound.before_data`, `outbound.reply` and `outbound.delivery`, in its own worker pool per generation, reloaded with the deliver generation. A plan's `defer` stops the stage's recipients before the client writes their command: before the dial, before MAIL, before a single RCPT or before DATA; they defer as `lua.deferred` without an attempt, with the local reply `451 4.7.0`. `outbound.capabilities` sees the hello the transaction uses, inside TLS after STARTTLS. Replies reach scripts as code, enhanced code and class, never as peer text. The delivery notice runs after the queue recorded the report. `outbound.resolve`, `outbound.tls` and `outbound.transmit` run since WP-3b (see below); `outbound.auth` runs since WP-3b with outbound SMTP AUTH for a fixed relay host, and `outbound.handoff` runs before a gRPC handoff since M8.1. See the [coverage table](docs/developers/lua-v1.md).

**Implementation status (M4.4 WP-3b, outbound.route, December 21, 2026).** An `smtp.lua_ref` entry of `smtp.route_selection` names an `outbound.route` binding; deliver runs it for each open recipient (unbound, visible, not on a final delivery route) when the walk reaches the entry, in configured order with the other entries, before the route stage's scanners see the decided route. A `select` names one route of `lua.route_allowlist_ref` and is the first concrete choice, so a later entry or scanner cannot displace it, and a bound recipient never reaches the callback (`binding.bound` is always false there). `continue` goes on to the next entry. A `defer` and a failed call under `lua.on_error: defer` hold the recipient unbound without an attempt (`lua.deferred`, not counted against `max_attempts`), so its selection runs again; an observed binding never decides. A route that serves archive copies is refused in `lua.route_allowlist_ref` at load, and allowlisted routes enter the loop check. A choice of an archive route or one that gains X-Original-To is ignored with a warning when it is made, for every kind of entry, a scanner's included, so a later scanner decision cannot bind it; the recipient keeps its route. A held recipient, or one whose walk ended, is closed to scanners: a route name for it makes the patch invalid, also from a registration whose hook entry the walk no longer waits for. A recipient a route-stage scanner already decided never reaches a Lua entry behind the hook entry and stays unbound, so the script runs at its next attempt. Fields are `sender`, `recipient`, `recipient_domain`, `route`, `binding`, `attempts` and `last_result` with the stored reply; `limits` is not provided. Every call counts against the attempt's Lua budget (`lua.max_message_calls`), one call per open recipient and Lua entry, shared with the transaction stages: a lease with many unbound recipients can spend it before the connection, and the recipients past it follow `lua.on_error`. The route preview walks past an observed binding and names an enforced one as `unknown_lua_binding` (`TestOutboundLuaRoute`, `TestOutboundLuaRouteObserved`, `TestOutboundLuaRouteRules`, `TestOutboundLuaRouteHeld`, `TestOutboundLuaRouteBudget`, `TestRouteSelectionLua`, `TestPreviewRouteLua`). Not covered by a test: a held recipient's later attempt, where the script runs again with `attempts` and `last_result`.

**Implementation status (M4.4 WP-3b, outbound.resolve and outbound.tls, December 21, 2026).** `outbound.resolve` runs through `lua.calls` on an mx route once per lease, after resolution and after the source binding and REQUIRETLS dropped their candidates, so a script only ever sees candidates the policy still allows. Candidates carry an ID (`c1`, `c2`, ...), host, address, port and preference in MX and address-family order; `dns_status` is the MX answer's finding, `none` for an address literal. `restrict` keeps the named IDs in the order delivery would use, never reorders or adds; an ID it was not offered fails the call, so `lua.on_error` decides; an empty result and a `defer` defer the recipients as `lua.deferred` without a connection. A fixed next hop has no candidate set and gets no call (deviation from the stage table's "after resolution", which presumes MX resolution). `outbound.tls` runs before each connection is used, at a fixed next hop and at each mail exchanger: `tls.requirements` names `encrypt` and `verify` as the effective policy demands them, `policy_sources` names `route` and, for an exchanger, `dane` when a secure TLSA set exists (usable or not, RFC 7672 §2.1.1) or `mta-sts` under an enforced MTA-STS policy. `require_tls` makes STARTTLS mandatory on a copy of the policy; it never changes verification, so DANE, MTA-STS, REQUIRETLS and PKIX keep their effect, and a route without TLS configuration defers its recipients. A peer without STARTTLS then fails the session as `tls.unavailable` before MAIL; that counts as an attempt and the search goes on to the next exchanger, unlike a plan's defer, which ends the search without an attempt. `require_tls` also applies to a message tagged `TLS-Required: No`: the script's demand wins over the sender's relaxation. A defer happens after the dial, so the peer sees a connection closed without dialogue; budget waits of an earlier exchanger's session are dropped then. A restrict names at most 64 IDs, so a script keeps at most 64 candidates of a larger set (`TestOutboundLuaResolve`, `TestCheckSelectResolve`, `TestOutboundLuaTLS`, `TestOutboundLuaTLSFacts`, `TestOutboundLuaTLSMX`, `TestOutboundLuaTLSBudgetWaits`, `TestPolicySources`). Not covered by a test: resolve at an address literal, `require_tls` under `TLS-Required: No`, and the drop of an earlier session's budget waits (judged by reading).

**Implementation status (M4.4 WP-3b, outbound.transmit, December 21, 2026).** `outbound.transmit` runs through `lua.calls` once per attempt on the copy that attempt builds, before DKIM2 signing and before the route's delivery header fields; the transactions a budget splits from one attempt share that copy (the stage table's "once per split transaction" maps to the attempt, since every lease is one split). `edit` carries header operations only, checked against `lua.header_names` and the protected fields as at cleanup; added fields go at the end of the section. The queued original never changes, so every attempt starts again from it. An edit is refused, and the binding's `lua.on_error` applies, when it would touch a signature field (`DKIM-Signature`, `ARC-Seal`, `ARC-Message-Signature`, `DKIM2-Signature`, `Message-Instance`), a field named in such a signature's `h=` tag, or `TLS-Required`, whose `No` the lease already applied to this attempt's transport policy (RFC 8689 §4.2.2), or when the copy carries a DKIM2 chain, whose next signer revises only what it can verify. A lease of automatic copies never reaches `outbound.transmit`, `outbound.rcpt` or `outbound.before_data`, and `outbound.reply` names no recipient for it, so scripts never see a blind or archive address or change that copy, as at cleanup. The stage runs before `outbound.connect`, when the copy is fetched; `message_bytes` is the stored size, while `outbound.before_data` reports the size as sent. The signer then signs the edited copy, so SwitchPost's own signature covers the change, and SIZE follows it. A `defer` or a failed call under `lua.on_error: defer` holds the recipients as `lua.deferred` without an attempt; an observed edit changes nothing (`TestOutboundLuaTransmit`, `TestOutboundLuaTransmitObserved`, `TestOutboundLuaTransmitSigned`, `TestApplyTransmit`). The signing memory reservation still counts the stored size; an edit adds at most the fields a result can carry (`lua.max_output_bytes`). An edit that pushes the header section past the 4 MiB bound fails the recipient as `delivery.header_too_long` on routes with delivery headers; the binding's grant decides how much a script may add. Not covered by a test: an edited forwarded copy without DKIM2, an edit with delivery headers and signing together, a budget-spent call under `on_error: continue`, and a second binding seeing the first one's edit (shared code paths, judged by reading).

**Implementation status (M4.4 WP-3c, dsn.transmit, December 21, 2026).** Deliver runs `dsn.transmit` through `lua.calls` before a generated report is handed off, on each attempt, after the MTA Hooks dsn stage and before signing and the connection; the ordinary outbound stages then run for the report as for any message, and an administrative alert, which is no DSN, never reaches the stage. `report_kind` is `final` (failures and successes), `delay` or `expanded`; `return_mode` is `full`, `headers` or `none`, recorded in the report link when the queue built the report (file store and PostgreSQL keep it in the stored link, no schema change) and carried in the lease; `return_mode` is absent for a report an older queue generated, and both are absent in a lease from an older queue manager, never guessed or empty. `recipient` is the report's one recipient, `tls` the route's TLS requirements. A `defer` or a failed call under `lua.on_error: defer` holds the report as `lua.deferred` without an attempt; the script cannot reopen the original job or change the report. The report link and the lease gained fields, so cleanup, the queue manager and deliver are upgraded together, as for earlier wire additions (`TestDSNTransmit`, `TestWireLeaseReportKind`, `TestReturnMode`, `TestValidReportOfReturn`).

**Implementation status (M4.4 WP-3c, inbound.body_chunk, December 21, 2026).** Receive runs `inbound.body_chunk` through `lua.calls` over DATA content, and since M11.1 over BDAT content alike. Every read still goes to the spool or cleanup at once, so a slow sender's content keeps moving; the inspection cuts the same octets into pieces apart from that and decides each before the end frame. A piece is at most 16 KiB and at most a sixth of the smallest effective `lua.max_input_bytes` of the enforced calls less 2 KiB, since JSON may encode an octet in six; an observed call cuts its own sub-pieces from each piece, overlapping and on UTF-8 boundaries in the same way, so enabling observation never changes how enforced calls see the content; the configuration refuses a body_chunk binding whose limit is below 8,192 octets. Each piece repeats the last quarter of the previous one, so a pattern up to that length across a boundary is seen whole, and no piece starts or ends inside a UTF-8 sequence. `chunk` is the piece as received after dot-unstuffing, from the first octet of the message, so it includes the header section as the client sent it (forged results and Bcc fields before their removal); invalid UTF-8 is replaced. `offset` is the piece's position in the message, and `limits` is not provided (a binding requiring it is refused). The first `reject` or `defer` latches: cleanup gives the content up at once, later octets are read and dropped without a call, so the DATA framing stays in step, and the client gets `550 5.7.1` (message.denied) or `451 4.7.1` (message.deferred) at the end of the content, the legal reply point, once per recipient under LMTP; nothing is published. Size, line and timeout limits still apply while draining. A client gone in the middle of a piece is a broken DATA, never a short last piece. Enforced chunk calls have their own message budget bucket (`lua.max_message_calls` and `lua.max_message_cpu`), so a long message cannot spend the end-of-message budget, and observed chunk calls one more, so observation never spends what a scanner needs; with the default 64 KiB input limit a piece carries about 7.9 KiB of new content, so 256 calls cover about 2 MiB, and a script scanning every octet may spend the CPU budget first. Pieces past the budget take the binding's `lua.on_error` (enforced) or are skipped (observed), so an operator sizes the budget to the message size limit or chooses `continue`. An observed binding runs on the session, since the observation queue never carries content, logs only a piece it would have refused, and changes nothing (`TestLuaBodyChunk`, `TestLuaBodyChunkObserved`, `TestLuaBodyChunkBudget`, `TestLuaBodyChunkOwnBucket`, `TestLuaBodyChunkDisconnect`, `TestLuaBodyChunkEdges`, `TestLuaBodyChunkMixed`, `TestChunkSize`, `TestLuaBindings`). Not covered by a test: the observed bucket and quiet log, a latch in spool mode under LMTP (a review probe passed), and a slow sender with a chunk binding (judged by reading).

This is the design contract for implementation and testing. It defines the SwitchPost interface above Gopher Lua JIT. The fork supplies the VM, not the callbacks described here. No callback is enabled by default. An instance without bindings needs no Lua process. All scripts are optional to configure. Once enabled in enforcement mode, an authorized protocol decision takes effect. Five explicitly advisory functions leave the final choice to Go.

### Calling convention

A source file returns one module table keyed by namespace, then function name. For example, `inbound.rcpt(ctx, params)` calls the exported function with two plain tables, without an implicit receiver. Each binding names exactly one function by its fully qualified stage. Only registered functions run. A module may export several functions. Validate only the configured exports for a binding. Loading the module cannot perform host operations. Reject missing functions, duplicate binding IDs, unsupported API majors and bindings to incompatible stages before activation.

Every call receives a new snapshot and a fresh copy of the validated parameters. Return exactly one plain table of the indicated type. Type names below describe the wire schema, not Lua classes. No mutation of an input table has external effect. No global variables survive between calls. A missing optional field is Lua `nil`, an empty list is present and empty, and a null envelope sender is the empty string. Absent information must never be treated as a successful check.

#### Common fields and types

- `ctx.meta` always contains `api_version` (1), `stage`, `instance`, `generation`, `binding_id`, `call_id`, `mode`, `time_utc` and `remaining_ms`. Time is the host event timestamp. Only the host measures deadlines. Include `session_id`, `queue_id` and `attempt_id` when assigned. Retain the origin session across queue boundaries. A retry gets a new attempt ID. A preview is marked by `preview=true`.
- The table below lists additional fields directly under `ctx`. Each requires a matching read grant. Fields appear only when known, applicable and permitted. Declare required fields separately so unavailable data takes the error path. IDs, hostnames, addresses, catalog keys, enum values, UTC timestamps in RFC 3339 format and opaque versions are strings. Booleans are strict. Counts, byte sizes, indexes and durations are nonnegative integers within the exact supported numeric range, at most 2^53−1. Use strings for larger opaque identifiers. Arrays are dense and one-based.
- `peer` is the actual socket endpoint. `client` is the verified effective endpoint, with `source` saying who vouches for it: `socket`, `proxy` or `xclient`. Endpoints carry `ip` and, when it is known, `port`. `tls` contains negotiated version, verification state, verified partner ID when available and applicable requirements. `auth` contains mechanism, authenticated flag and authorized account ID only. No raw proofs. `origin`, `ingress` and `message_kind` are core assertions. Scripts cannot assign them.
- `sender` and `recipient` are effective envelope mailbox strings. `recipient_domain` is the effective domain. `recipients` contains only in-scope records with `id`, `address` and, if authorized, `original`. `headers` is an ordered array of field names and values, narrowed to `lua.read_header_names` when that is set. A field's ID is its position and holds for the call it was given to. Body access is absent by default. A granted `chunk` is a bounded byte string with a byte offset. Never expose a mutable spool or an entire unbounded message.
- `route` and `binding` carry the permitted route name, logical destination, configured source identity and binding state. `reply` contains SMTP code, applicable enhanced code and normalized result class, never unfiltered peer text. `results` contains recipient IDs, finality, result class and optional reply. `limits` exposes applicable bounds, not mutable quota counters. Operational records below are bounded projections, never handles to the original objects.
- `params` must match the binding’s declared schema. V1 accepts named strings, booleans, bounded integers and dense lists of one scalar type. Reject unknown names, missing required values, implicit coercion and out-of-range values. Parameter names are user data. Parameters cannot introduce source code, secret references, permissions or additional destinations.

#### Return types

Every result includes `action` and `reason`, a short registered reason identifier for the binding. All unlisted fields and actions are errors. No script returns SMTP text, a numeric reply, an arbitrary error string or a queue command.

| Type | Additional fields and permitted effects |
|---|---|
| `Gate` | `continue` advances the list. `permit` ends this local list only. `reject` or `defer` requires `reply_key` for an eligible permanent or temporary reason in this phase. Go applies catalog disposition, mandatory soft bounce, disclosure and footer rules. A script cannot choose a technical failure to force permanent rejection. |
| `Narrow` | `continue` or `restrict` with `mechanisms`, a subset of the currently permitted mechanism names. An empty subset disables AUTH. |
| `Edit` | Any Gate result or `edit` with `changes`, an ordered array applied atomically before continuing. Only the operations explicitly allowed by the stage and binding are valid. A no-dialog producer maps negative decisions to its native failure contract. |
| `Plan` | `continue` or `defer` for pending work, plus only the extra actions identified in the row. A deferral requires a registered local reason, never an invented remote reply. |
| `Notice` | `continue` only. No changes to protocol, job, report, outcome or routing. |
| `Advice` | `continue` or `suggest` with exactly the payload in the relevant row. Go validates the suggestion against the selected profile and records whether it took effect. |

For `changes`, each item has an `op`. The complete v1 set is `add_header(name,value)`, `replace_header(id,value)`, `remove_header(id)`, `set_sender(address)`, `add_recipient(address)` and `remove_recipient(id)`. The names in parentheses are required item fields. Unknown IDs, unsafe values, forged trace or authentication fields and unauthorized operations invalidate the whole result. Resolve newly introduced addresses and check final limits, relay rights, sender authorization, origin, Bcc isolation, DSN associations and signature safety again. Never mutate the stored original. No arbitrary body replacement in v1. A removed recipient cannot silently erase a reporting obligation. Never accept a transaction with no remaining authorized recipients.

For `Gate` and `Edit`, an adapter can use `permit` only where its native stage permits a terminal allow. In particular a relay decision is not a general RCPT approval. For SMTP negative results the catalog key and action must be compatible before applying any operator disposition. A fixed temporary reason cannot request `reject`. Unavailable catalog combinations are configuration errors. Existing hold, alias and privacy rules remain authoritative.

### Callback registry

All rows give the exact export name, the complete argument list and return type. The middle column lists stage-specific snapshot fields in addition to `meta`. Context is scoped to the current session, transaction, recipient, attempt or report. The host owns the event order. A table row does not imply a new network round trip, an IETF phase or a duplicate filter event.

#### Reception and submission

| Signature | Additional input | Invocation and limits |
|---|---|---|
| `inbound.connect(ctx, params) -> Gate` | listener, peer, client, tls | Once after trusted connection setup, including any required PROXY processing and implicit TLS. Only legal greeting replies, otherwise close. |
| `inbound.helo(ctx, params) -> Gate` | listener, client, helo_name, helo_kind, tls | Each syntactically valid HELO or EHLO, including the new greeting after STARTTLS. No rejection solely for a name/IP mismatch. |
| `inbound.starttls(ctx, params) -> Gate` | listener, client, tls | Before a permitted STARTTLS transition. No command injection, cleartext fallback or change to mandatory TLS. |
| `inbound.tls_ready(ctx, params) -> Notice` | listener, client, tls | After a successful handshake, including implicit TLS. Never write an unsolicited SMTP reply. |
| `inbound.auth_capabilities(ctx, params) -> Narrow` | listener, client, tls, mechanisms | After TLS and before advertising or accepting AUTH. Restrict the same effective set on both paths. No AUTH on public MX. |
| `inbound.auth(ctx, params) -> Gate` | listener, client, tls, auth | Once after Nauthilus success before establishing the session identity. May veto, never authenticate, override a failure or read an AUTH exchange. |
| `inbound.mail_from(ctx, params) -> Gate` | listener, client, auth, tls, sender, ingress, origin, mail_options | Per valid MAIL command. No bypass of submission checks, limits or empty reverse-path rules. |
| `inbound.relay(ctx, params) -> Gate` | listener, client, auth, sender, recipient, recipient_domain, destination | Before regular RCPT rules for each recipient. A permitted relay decision is limited to the configured authorization boundary. Default deny still applies at list exhaustion. |
| `inbound.rcpt(ctx, params) -> Gate` | sender, recipient, recipient_domain, destination, auth, rcpt_options, accepted_count | Per RCPT after relay authorization. A terminal result concerns only this recipient. |
| `inbound.before_data(ctx, params) -> Gate` | sender, recipients, accepted_count, limits | Once before DATA permission or first BDAT processing. Count accepted RCPT commands before expansion. |
| `inbound.end_of_headers(ctx, params) -> Gate` | sender, auth, headers, header_bytes, header_count | Once at the outer header boundary. Record a denial for the legal DATA or BDAT reply point. No early reply inside DATA. |
| `inbound.body_chunk(ctx, params) -> Gate` | chunk, offset, limits | Optional streaming inspection. Only continue, reject or defer. Latch rejection and drain or close according to framing. Enforce cumulative budgets across chunks. |
| `inbound.end_of_message(ctx, params) -> Edit` | sender, recipients, headers, message_bytes, findings | After complete content, before Cleanup. Stage authorized edits for ordered Cleanup. A permit is never the final 250. |
| `inbound.reset(ctx, params) -> Notice` | listener, reset_reason, accepted_count | Before discarding transaction state on RSET or protocol reset. Never carry a queue ID into the next transaction. |
| `inbound.disconnect(ctx, params) -> Notice` | listener, close_reason | Best effort on session end, without delaying resource release. |
| `submission.jmap(ctx, params) -> Gate` | auth, sender, recipients, ingress, message_bytes | After authorized JMAP envelope construction and before shared Cleanup. Return a native submission failure, never an SMTP dialogue. No reconstruction from visible headers. |
| `submission.handoff(ctx, params) -> Gate` | service_id, sender, recipients, origin, ingress, message_kind | Once per authenticated internal gRPC submission before admission. No elevation of service permissions or duplicate submission charge. Internal SMTP uses the ordinary inbound stages. |

The local SMTP engine performs syntax, state and hard size checks independently. Authorization cannot be inferred from a header, an internal IP or a null sender. The return policy for this connection cannot expand AUTH beyond the listener and current TLS boundary. No callback can restore old HELO or AUTH state after STARTTLS. Inbound observations cannot create a response after loss of the connection.

#### Cleanup and queue boundary

| Signature | Additional input | Invocation and limits |
|---|---|---|
| `cleanup.before_queue(ctx, params) -> Edit` | sender, recipients, headers, message_bytes, ingress, origin, message_kind, findings, limits | Once after ordered changes and before final validation and sealing. Validate changes again. A generated DSN cannot acquire a nonempty sender or change its authorized destination. |
| `cleanup.committed(ctx, params) -> Notice` | origin, message_kind, recipient_count, commit_time | Only after durable publication. Cannot change the acceptance result. Never use as a commit mechanism. |

Do not re-enter Cleanup for delivery retries or a commit status check. Keep the stable acceptance ID under local storage uncertainty. Never generate a false negative reply after a successful or unresolved commit. A known pre-commit failure must follow the [queue commit contract](#proposed-handling-of-an-uncertain-inbound-commit).

#### Outbound delivery

| Signature | Additional input | Invocation and limits |
|---|---|---|
| `outbound.route(ctx, params) -> Plan` | sender, recipient, recipient_domain, route, binding, attempts, last_result, limits | At the configured position for one due recipient before resolution. Also allow `select` with `route_ref` from the authorized global routes only while unbound. The first concrete selection wins. A fixed route cannot be displaced. |
| `outbound.resolve(ctx, params) -> Plan` | route, binding, recipient_domain, candidates, dns_status | After resolution. Also allow `restrict` with a nonempty subset of eligible `candidate_ids`. Preserve MX preference and family order. No substitution of DNS or security data. |
| `outbound.connect(ctx, params) -> Plan` | route, binding, endpoint, reused | Before opening or reusing an approved connection. Can defer. Cannot change the endpoint, source IP or EHLO identity. |
| `outbound.greeting(ctx, params) -> Plan` | endpoint, reply, protocol | On a successful new greeting before EHLO or LHLO. Refusal or protocol failure follows the engine path. |
| `outbound.capabilities(ctx, params) -> Plan` | endpoint, protocol, capabilities, tls | After successful EHLO or LHLO, including the post-TLS exchange. Also allow `require` with a list of `extensions`. Missing required extensions block use. Never invent peer support. |
| `outbound.tls(ctx, params) -> Plan` | endpoint, tls, policy_sources, reused | Before use of a connection under the effective transport policy. Also allow `require_tls` to require encryption. Revalidate reuse or negotiate before proceeding. No downgrade or bypass of DANE, STS, REQUIRETLS, pins or PKIX. |
| `outbound.auth(ctx, params) -> Plan` | endpoint, tls, mechanism, reused | Before required service login or use of an authenticated session after identity verification. No change of credentials, mechanism, endpoint or authentication requirement. |
| `outbound.transmit(ctx, params) -> Plan` | route, sender, recipients, headers, message_bytes, protocol | Once per split transaction before final signing. Also allow `edit` with header-only `changes` on this attempt’s isolated copy. No envelope edits or invalidation of protected signatures. |
| `outbound.mail_from(ctx, params) -> Plan` | sender, mail_options, route, protocol, tls | Before MAIL, with the envelope fixed. May defer the transaction. |
| `outbound.rcpt(ctx, params) -> Plan` | recipient, recipient_domain, rcpt_options, route, protocol | Before each RCPT, before writing or pipelining its bytes. May defer this recipient only. Do not charge a command proven unsent. |
| `outbound.before_data(ctx, params) -> Plan` | recipients, protocol, message_bytes, capabilities | Before DATA or first BDAT for the accepted subset. May defer before transfer. Abort or reset the transaction safely. |
| `outbound.reply(ctx, params) -> Notice` | protocol, command, recipient, reply, final | Once per parsed reply, correlated in command order, including negative greetings, STARTTLS, sanitized AUTH status, intermediate replies, BDAT and final replies. Never expose challenge data. |
| `outbound.delivery(ctx, params) -> Notice` | route, results, elapsed_ms | After recording all partial outcomes for the job. SMTP has a shared final result for admitted recipients. LMTP has one result per recipient. Preserve unresolved outcomes. |
| `outbound.handoff(ctx, params) -> Plan` | service_id, route, binding, recipients, message_bytes | Before a separate-queue gRPC handoff. No SMTP callbacks for this RPC. A shared queue needs no handoff. Completion feeds `outbound.delivery`. |

For a bound recipient, check the stored route every attempt. Do not offer a competing selection. Reject any attempt to replace the route or explicit egress identity. Defer a conflicting mandatory check without automatic reassignment. The binding does not pin a remote MX. Recheck DNS, loop protection and security. A socket reused across transactions must satisfy all applicable controls. Never replay a greeting, STARTTLS or AUTH on the wire to manufacture an event.

Group only compatible recipients. Evaluate recipient exclusions before exposing recipient-specific content or signing. If a later RCPT decision changes the subset in a way that invalidates the signed copy, abort before content and let Go rebuild a safe transaction for the remaining recipients. Never send an empty transaction. No script may upgrade a 4xx or 5xx to success, convert a lost reply into a known rejection, or replay a delivery. A rejected or unknown handoff is handled by the queue owner under [the SMTP and gRPC handoff rules](#optional-internal-handoff-over-grpc-and-protobuf).

#### Reports and additional advisory functions

| Signature | Additional input | Invocation and limits |
|---|---|---|
| `dsn.prepare(ctx, params) -> Plan` | report_kind, results, original_queue_id, return_mode, message_bytes | Once per authorized report production attempt after Go determines eligibility and before rendering. May defer that report only. No new report type, added recipient, suppression of a mandatory report or relaxation of RET, size or privacy rules. |
| `dsn.transmit(ctx, params) -> Plan` | report_kind, original_queue_id, route, recipient, return_mode, tls | Before handing off a generated report on each attempt. May defer the report. Does not replace the ordinary outbound path or reopen the original job. |
| `dsn.result(ctx, params) -> Notice` | report_kind, original_queue_id, results | After recording the report outcome. Never start a recursive DSN or an administrative alert from Lua. |
| `queue.classify(ctx, params) -> Advice` | origin, auth, message_kind, message_bytes, recipient_count | Before initial commit after validation. Suggest `class_ref` from an authorized set. Persist an accepted class with the job. |
| `queue.pace(ctx, params) -> Advice` | binding, recipient_domain, reply, recent_failures, limits | After a recorded destination failure. Suggest `rate_percent` (1–100 of the existing local rate) and positive `duration_ms`. Only tighten the current egress IP and domain budget for a bounded time. |
| `queue.retry(ctx, params) -> Advice` | binding, last_result, attempts, consecutive_failures, remaining_ms, limits | Before computing a new due time for a known temporary failure. Suggest `category` and `retry_profile_ref` from approved lists. No absolute retry time, class change or new attempt. |
| `config.check(ctx, params) -> Advice` | candidate, previous_generation, changed_paths | Explicit candidate preparation before activation. Suggest `finding` and `path` from the visible candidate. The host checks evidence and determines warning or error under the [compiler rules](#shared-configuration-compiler). |
| `ops.explain(ctx, params) -> Advice` | events, question, evidence_ids | Authorized read-only diagnostic request. Suggest `explanation` as a registered explanation key with a subset of `evidence_ids`. Never alter recorded history. |

Only the final five rows are advisory. A no-op or rejected suggestion retains the normal Go decision. A delivery class may inform resource allocation within allowed limits. It cannot change the 3:1 cycle, oldest eligible ordering, quotas, holds or due times. A temporary brake stores its original limit, absolute expiry and reason in durable local state. Overlapping brakes use the most restrictive active limit. Restarts never renew them. A retry profile cannot shorten the required delay, reset age, skip jitter bounds, spend extra attempts, extend a lease or bypass a hold. Unknown handoffs follow recovery, never a Lua retry suggestion.

**Implementation status (M7.1, December 22, 2026).** The five queue rows run in the queue manager. An accepted class is stored with the job and bounds parallel deliveries of its jobs only. A retry profile yields the later of the normal delay and its own. A brake is applied and kept by the delivery worker that owns the local rate counters, since the queue manager holds none, and reaches it with the answer to the recorded failure; one lost on the way is suggested again at the next failure. `dsn.prepare` may hold a report for at most one hour, so no script suppresses a mandatory one.

The DSN producer owns the stable report event key, one-time delay notice, empty reverse-path, original envelope destination, NOTIFY including NEVER, enhanced status mapping, template safety, DKIM2 handling and double-bounce termination. A generated DSN goes through the normal guarded Cleanup path. An externally received report does not acquire system origin. No report event authorizes a fresh delivery of the original.

#### Advisory result examples

These are independent return values for authorized bindings. Names and numbers are examples. The queue manager must recognize each referenced class or profile. A missing grant invalidates the result even if the script was permitted to inspect the input.

| Callback | Example return table | Guard |
|---|---|---|
| `queue.classify` | `{action="suggest", reason="trusted_submission", class_ref="transactional"}` | The trusted service identity must already be established. |
| `queue.pace` | `{action="suggest", reason="relay_busy", rate_percent=50, duration_ms=600000}` | Cap duration using the selected local policy and preserve the original expiry on restart. |
| `queue.retry` | `{action="suggest", reason="repeated_451", category="overload", retry_profile_ref="slow"}` | Preserve the actual 451, original attempt count and delivery deadline. |
| `config.check` | `{action="suggest", reason="routing_review", finding="shadowed_choice", path="smtp.route_selection"}` | The compiler verifies the claim before reporting a warning. A missing dynamic result remains unknown. |
| `ops.explain` | `{action="suggest", reason="recorded_wait", explanation="recorded_deferral", evidence_ids={"E42"}}` | E42 must be among the caller’s authorized records and support the claim. |

#### Binding and grants

Define named entries under `core.instances → <instance> → lua.bindings`. Names are free YAML keys. Each entry has one `lua.stage`, `lua.file` relative to the instance’s administrator-controlled script root, `lua.api_version`, `lua.language` (`lua51` in v1), `lua.mode` and `lua.on_error`. The loader computes the content digest. An optional `lua.sha256` must match. Never accept source from a message, a script argument or an untrusted path. Reject path escapes, aliases outside the root, duplicate definitions and insecure file access. JIT is off by default.

- In an existing ordered rule list use the owning module’s `*_ref` field, for example `smtpd.lua_ref` in `smtpd.rcpt_rules`, `cleanup.lua_ref` in `cleanup.before_queue_rules` or `smtp.lua_ref` in `smtp.route_selection`. The surrounding list fixes the stage. Preserve static guards, ordered adapters and first terminal result. A Lua selection in the destination list never reorders the sender list. Do not run a Lua rule as an extra post-pass.
- For callbacks without an existing list use `lua.calls`, an ordered array of `lua.stage` and `lua.binding_ref` pairs. A binding must match its call site exactly. No duplicate call sites through both mechanisms. An unreferenced binding is inert. Native stages retain their own defaults. Multiple narrowing operations intersect, edits apply in order, and a terminal decision ends only its own list. Use the first valid suggestion for each advisory decision. Collect all config findings and diagnostic explanations independently.
- `lua.read` allowlists snapshot fields. `lua.required` is a subset. `lua.actions` allowlists explicit effects beyond `continue`. Restrict `lua.reply_keys`, `lua.route_allowlist_ref`, `lua.map_allowlist_ref`, `lua.operations`, `lua.header_names`, `lua.class_allowlist_ref`, `lua.retry_profile_allowlist_ref`, `lua.categories`, `lua.findings` and `lua.explanations` to finite authorized sets. Use `lua.reason_keys` for all script reasons. An omitted grant is empty. Stage restrictions, component permissions and operator grants intersect. A binding cannot grant itself access via its parameters. For `lua.operations`, name only the operation, such as `add_header`. Header name restrictions apply to existing field IDs as well as additions. No read grant implies a write grant.
- `lua.param_schema` maps each free parameter name to `lua.type`, optional `lua.required`, `lua.min`, `lua.max` and `lua.allowed`. Use `string`, `integer`, `boolean` or their list forms `strings`, `integers`, `booleans`. Bounds apply to byte length, integer value or list length as appropriate. Validate `lua.params` against this schema before activation. A changed schema and its values enter the same generation. Parameter values are public to the binding and must contain no secrets.
- List-valued allowlist references resolve every member individually at compile time. Route names resolve globally and maps within the instance. Delivery classes and retry profiles must be registered with the owning queue manager. The script cannot create a new class or profile.
- The only optional host helper is `lookup.get(map_name, key) -> Lookup`. Require an authorized immutable local map and byte-string key. A hit returns `{status="hit", value=bytes}`, including an empty value. A miss returns `{status="miss"}`. An error returns `{status="error", code=key}` and invalidates the invocation even if the script ignores it; only a result that refuses or defers stands, since it grants nothing the lookup could have denied. No network lookup, queue access, general logging helper or reentrant invocation from a host helper. Charge each lookup and its output to the same call. The control process mediates lookups without giving the worker a file descriptor for the map.

#### Complete binding example

This excerpt defines every referenced Lua binding and route. The enclosing instance supplies its normal SMTP, submission and relay controls separately. The source file is `policy.lua`. Independent architecture excerpts using `check_from`, `check_generated_dsn` and `check_final_envelope` bind to `inbound.end_of_headers`, `cleanup.before_queue` and `cleanup.before_queue`, respectively. They follow the same declaration rules.

```yaml
routing.routes:
  partner:
    routing.transport: smtp
    smtp.next_hop: "relay.partner.example:25"
    smtp.tls_policy: verify
core.instances:
  ingress:
    lua.root: /etc/switchpost/ingress/lua
    lua.worker:
      lua.processes: 2
      lua.max_waiting: 16
      lua.memory_bytes: 134217728
      lua.max_source_bytes: 262144
      lua.compile_timeout: 1s
      lua.max_restarts: 3
      lua.restart_window: 1m
    lua.budget:
      lua.timeout: 25ms
      lua.max_input_bytes: 65536
      lua.max_output_bytes: 8192
      lua.max_depth: 8
      lua.max_lookups: 8
    lua.bindings:
      review_recipient:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: inbound.rcpt
        lua.mode: observe
        lua.on_error: continue
        lua.read: [recipient_domain]
        lua.required: [recipient_domain]
        lua.actions: [defer]
        lua.reply_keys: [rcpt.lookup_unavailable]
        lua.reason_keys: [directory_unavailable, no_match]
        lua.map_allowlist_ref: [directory_health]
        lua.param_schema:
          domain:
            lua.type: string
            lua.required: true
            lua.max: 253
        lua.params:
          domain: partner.example
      partner_route:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: outbound.route
        lua.mode: enforce
        lua.on_error: defer
        lua.read: [recipient_domain, binding]
        lua.required: [recipient_domain, binding]
        lua.actions: [select]
        lua.route_allowlist_ref: [partner]
        lua.reason_keys: [partner_selected, no_match]
        lua.budget:
          lua.timeout: 10ms
      explain_wait:
        lua.api_version: 1
        lua.language: lua51
        lua.file: policy.lua
        lua.stage: ops.explain
        lua.mode: enforce
        lua.on_error: unavailable
        lua.read: [events, evidence_ids]
        lua.required: [events, evidence_ids]
        lua.actions: [suggest]
        lua.explanations: [recorded_deferral]
        lua.reason_keys: [recorded_wait, no_match]
    lookup.maps:
      directory_health:
        lookup.type: static
        lookup.entries:
          partner.example: unavailable
    smtpd.rcpt_default: permit
    smtpd.rcpt_rules:
      - smtpd.lua_ref: review_recipient
    smtp.route_selection:
      - smtp.lua_ref: partner_route
    lua.calls:
      - lua.stage: ops.explain
        lua.binding_ref: explain_wait
```

```lua
local policy = { inbound = {}, outbound = {}, ops = {} }

function policy.inbound.rcpt(ctx, params)
  if ctx.recipient_domain == params.domain then
    local entry = lookup.get("directory_health", params.domain)
    if entry.status == "hit" and entry.value == "unavailable" then
      return { action = "defer", reply_key = "rcpt.lookup_unavailable",
               reason = "directory_unavailable" }
    end
  end
  return { action = "continue", reason = "no_match" }
end

function policy.outbound.route(ctx, params)
  if not ctx.binding.bound and ctx.recipient_domain == "partner.example" then
    return { action = "select", route_ref = "partner", reason = "partner_selected" }
  end
  return { action = "continue", reason = "no_match" }
end

function policy.ops.explain(ctx, params)
  for _, event in ipairs(ctx.events) do
    if event.kind == "attempt_deferred" then
      return { action = "suggest", explanation = "recorded_deferral",
               evidence_ids = { event.id }, reason = "recorded_wait" }
    end
  end
  return { action = "continue", reason = "no_match" }
end

return policy
```

An operator-maintained local health entry supplies the finding for this example. The observation records a proposed deferral without changing RCPT. To enforce it, switch both mode and error policy to `enforce` and `defer` in one valid generation. The route callback runs only when selection reaches it. For Q17/B with `binding.bound=true`, even two prior temporary failures cannot authorize a different route. The diagnostic only cites a visible event. The host checks its ID against the allowed evidence.

#### Field dictionary and limits

The v1 schema is closed. In addition to the common fields, use the following shapes. Optional leaves are omitted when not applicable. A grant on a record is limited to the leaves described here. No generic access to host configuration, logs or protocol objects is implied.

| Field group | Shape |
|---|---|
| Connection | `listener`, `helo_name`, `helo_kind`, `protocol`, `mechanism`, `command`, `destination`, `reset_reason`, `close_reason`, `service_id`, `dns_status` are strings. `reused` and `final` are booleans. `endpoint` adds host and opaque ID to an endpoint. `candidates` lists endpoints with preference. |
| Identity and policy | `client.source`, `tls.version`, `tls.partner_id`, `auth.mechanism`, `auth.account_id` are strings. `tls.verified`, `tls.client_cert_verified`, `tls.encrypted`, `auth.authenticated` are booleans. `tls.requirements`, `mechanisms`, `capabilities` and `policy_sources` are string lists. |
| Message | `mail_options` and `rcpt_options` list granted extension names only. `headers[]` has string `id`, `name`, `value`. `findings[]` has string `source`, `check`, `result` for explicitly trusted findings. `limits` maps granted limit names to integers in their documented units. |
| Delivery | `route` has string `name` and `next_hop`. `binding` always contains boolean `bound` when requested at route selection, plus string `route_name`, `source_ip` and `ehlo_name` when bound and known. `reply` has integer `code`, string `enhanced` and `class`. `last_result` and each member of `results` have string `recipient_id`, string `class`, boolean `final` and optional `reply`. |
| Counts and timing | `attempts`, `accepted_count`, `recipient_count`, `header_count`, `header_bytes`, `message_bytes`, `offset`, `elapsed_ms`, `recent_failures`, `consecutive_failures` and `remaining_ms` are integers. The retry field is the remaining delivery budget, distinct from `ctx.meta.remaining_ms`. `commit_time` is UTC. |
| Reports and operations | `report_kind`, `original_queue_id`, `return_mode`, `previous_generation` and `question` are strings. `changed_paths` and `evidence_ids` are string lists. `candidate` maps approved paths to non-secret scalar values. `events[]` has string `id`, `kind`, `time_utc` and optional integer `duration_ms`. |

For native non-SMTP gates use only `continue`, `permit` and `defer` with the registered local reason and no SMTP key. The host maps a deferral to the native temporary result. For a required check of an internally generated report, defer its production without failing the original recipient again. For SMTP, reject unsupported reply keys instead of silently substituting a code. The local refusal remains subject to [catalog and disclosure rules](#rejection-policy-by-reason). A script cannot emit an SMTP success response or unlock a queue hold.

### Isolation and failure contract

- Run separate restricted worker processes per instance and trust domain. Only the owning component has sockets, queue permissions, service credentials, certificate keys and unrestricted message access. Use a bounded local IPC channel to each worker, the pipes it was started with, carrying the instance, generation, script digest, call ID and deadline. A worker serves one instance and generation for its whole life, so the call ID alone names the reply expected on its pipe. Accept a single matching reply. Discard duplicates, cross-instance replies and stale generations. Treat every byte received from the worker as untrusted.
- Prepare source and execute tests inside the same isolation boundary. Start with a fresh `LState` per invocation, `SkipOpenLibs`, the Lua 5.1 profile and interpreter execution. Expose only `type`, `ipairs`, `tonumber`, bounded string length and substring operations, and granted helpers. No dynamic loading, environment, filesystem, network, debug, package, process, FFI, metatable, clock or randomness APIs. No shared writable globals. Close each state after use. Optional JIT requires explicit profile approval, runtime parity, cancellation and memory tests. Never load supplied bytecode. See the [fork API review](docs/reload-lua.md#lua-library-assessment).
- **Implementation status (M17.3).** `lua.jit: true` lets the workers compile hot loops to native code on qualified platforms ([rules and evidence](docs/reload-lua.md#lua-library-assessment)). The interpreter stays the default. An unqualified platform refuses the generation.
- The example gives finite initial measurement values. A binding can only lower its inherited `lua.budget` fields. The sample worker and invocation limits serve as initial defaults for the fields shown. Other engine-specific ceilings require a finite approved platform profile before activation. Enforce finite caps for source, preparation time, input including parameters and helper replies, output, nesting, helper calls, stack, registers, CPU, native code and aggregate per-message work. Do not silently truncate required data. Reject oversized input or output, additional return values, invalid UTF-8 in text fields, cyclic or sparse tables, metatables, unsupported types, non-finite numbers, unknown fields and unsafe header content. Validate all changes as a unit before any effect.
- One active call per worker. Bound the backlog, process count and restart rate. The shorter of the stage deadline and invocation budget includes waiting, local IPC, helpers and validation. A [Go cancellation request](https://pkg.go.dev/context#CancelFunc) cannot force arbitrary host code to finish. Use a supervisor deadline, terminate a stuck worker after bounded grace, discard its reply and replace it with bounded backoff. Apply process-level resource limits in addition to the [Go memory limit](https://go.dev/doc/gc-guide#Memory_limit). Refuse activation if isolation cannot be provided. Never fall back to running an untrusted script inside a mail process.
- Treat a panic, timeout, invalid result, missing required data, overload or lost worker as one failed invocation. Release local resources once. The pool cannot replay business work. Follow [worker recovery](#panic-recovery-and-worker-supervision) and quarantine suspect shared process state. Preserve confirmed outcomes and unknown handoffs. No admission while state is unsafe.

#### Mode and failure matrix

| Binding | Valid return | Error policy |
|---|---|---|
| `observe` | Validate and record the proposed effect only. No terminal decision, edit, budget change or advice execution. | `continue` with a diagnostic. No production effect. |
| Enforced pre-acceptance gate or edit | Apply the authorized result at the legal protocol boundary. | `defer` or close if no legal safe response exists. Never fabricate a negative reply after commitment. |
| Enforced capability narrowing | Intersect with the permitted set. | `disable_auth` for this evaluation. Never advertise or accept an unverified mechanism. |
| Enforced delivery or report plan | Apply only to eligible pending work. | `defer` the affected scope. If bytes may have transferred responsibility, preserve uncertainty instead. |
| Notice or optional queue advice | Record the notice or evaluate the suggestion. | `continue` with a diagnostic. Preserve the existing Go decision. |
| Required configuration check | Go validates the finding against known paths and rules. | `block_activation` on check failure. Keep the last valid generation. A finding alone cannot authorize invalid configuration or turn an operational warning into a hard error. |
| Diagnostic explanation | Display as derived analysis. | `unavailable`. Return the evidence independently. |

Use `lua.mode: enforce` for active bindings. Reject mismatched mode, stage, error policy and grants at compile time. The `lua.on_error` field controls failures only. It never rewrites an explicit valid rejection. Independent authorization, security, cleanup, rate and persistence checks are mandatory in both modes.

### Activation, evidence and tests

**Generations.** Compile and validate the script bundle, parameters, capabilities and fixtures before publishing the candidate. A candidate script cannot approve its own installation. The compiler checks it independently, and existing mandatory validation runs from a trusted generation over the candidate projection. On initial startup use an independently trusted validator if configured. Failure of a required validator blocks activation. Warnings have the [normal compiler meaning](#shared-configuration-compiler). A rejected reload preserves the entire previous generation.

Pin session setup to its negotiated context and pin rules per new mail transaction, cleanup included. A new outbound attempt pins its generation before route selection. Keep the generation through all partial results. A new report production attempt takes its own consistent snapshot. Never change a running invocation, replace an established binding or silently downgrade to an older script. Drain old workers under a deadline. Abort on expiry using the failure matrix. A rollback rebuilds a validated generation. A new embedded runtime requires worker replacement.

**Evidence.** Record instance, stage, rule and binding, generation, digest, runtime profile, relevant session, queue and attempt IDs, duration, grant checks, registered reason, proposed and effective action and failure class. For accepted advice record the previous value, new value and any absolute expiry. Use the normal operational log for required original metadata. Never log script source, arbitrary Lua strings, mail data, secrets, stack arguments or raw panic values. Count calls, errors, timeouts, restarts and saturation and measure queue wait and execution separately. Use bounded labels such as stage and outcome. Keep identifiers out of metric labels. Trace context stays with Go.

**Preview and history.** Show source file and line, effective grants, parameters safe for display, input availability and resulting action. A route preview does not invoke live scripts. Only an explicit isolated fixture test may execute the prepared script against bounded synthetic data, frozen maps and supplied dependencies. No live calls, deliveries, quota changes, report creation or queue writes. Missing evidence produces an unknown preview. History reads recorded decisions without executing code again.

**Acceptance gates for implementation.**

1. Exercise every registry row in its owning role for permitted, unauthorized and malformed results, absent fields and both modes. Validate the example, missing exports, version mismatches, an empty grant set and invalid stage references. Test exact key hits, empty hits, misses and helper failures.
2. Run two RCPTs in one transaction, a multi-author From, pipelined commands, fragmented DATA and BDAT, reset, STARTTLS and AUTH failure. Confirm no duplicate filter events, no leaked identity and no bypass through a Lua permit. Test JMAP blind recipients and an unauthorized internal origin.
3. Exercise an unbound route choice, Q17/B after repeated 451 replies, a profile change, pool reuse, a missing TLS requirement and a hook returning a conflicting route. Keep the bound route and preserve completed recipients. Verify mixed LMTP results, lost final replies and a worker failure between acceptance and acknowledgment.
4. Verify all five advisory cases, including expiry across restart, hold, retry ceilings, config warnings and historical evidence gaps. Test an expired DSN, NEVER and a failed administrative alert without recursion.
5. Exercise recursion, excessive allocation, infinite loops, blocked helpers, worker panic, forged IPC replies and reload during each phase. Verify process isolation, limited restart, stale reply rejection and absence of state leaks across generations. Compare interpreter and approved JIT behavior under load before enabling native execution.

**Scope.** This registry does not replace the [MTA Hooks adapter](#outbound-mta-hooks-and-the-scope-of-revision--03). Lua uses local typed decisions and independent grants. Hook subscriptions, payloads, patch semantics, `relax`, failure actions and observational events follow their own contract. A Lua permission never conveys a hook permission or vice versa. Run each adapter only at its configured position. Neither adapter can alter already committed results or bypass non-delegable checks.
