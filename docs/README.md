# SwitchPost documentation

[Architecture 0.2](../ARCHITECTURE.md) is the authoritative implementation baseline for SwitchPost. These guides explain selected workflows as designed. Implementation, interoperability with external services and performance under production load still require verification.

## Developer documentation

[UML views and developer guide](developers/README.md) · [Configuration compiler: implemented subset](configuration.md) · [Queue management API contract](api/admin-v1.yaml) · [Detailed milestone plan](developers/milestones.md) · [Container deployment](deployment.md)

## Full configuration reference

[Open the master YAML example](switchpost.full.yaml). It shows every part of the configuration together, is valid as it stands (`config check --offline`) and marks in its comments the few settings that are deferred. The [configuration reference](configuration-reference.md) lists every field with its type, bounds, default and reload class, and [configuration](configuration.md) explains them.

| Search in the file | What to follow |
|---|---|
| 01–06 | Source precedence, TLS, Nauthilus, storage, DNS, rates, routes, reports, administration and telemetry |
| 07 · ingress | Public MX, local and relay domains, aliases, independent RCPT decisions, external checks and final LMTP delivery |
| 08 · submission | TLS, PROXY v2, AUTH, sender rights, cleanup, local spool and authenticated gRPC handoff |
| 09 · gateway | Client certificate identity, trusted internal hop, partner pin rotation and an explicit DSN lifetime override |
| 10 · egress | Shared PostgreSQL queue, lease and hold limits, stable routes, local IP budgets, TLS policy and reporting |
| 11 · alternatives | Commented substitutions A–Z and the Lua v1 callback index. Replace the indicated subtree rather than pasting a second definition |
| 12 · [Joining an existing mail system](../ARCHITECTURE.md#joining-an-existing-mail-system) | Optional overlay for observed mailbox delivery, archives and paced transport. Merge by named block in a separate test configuration. |
| 13 · [Canonical and automatic BCC](../ARCHITECTURE.md#canonical-rewriting-and-automatic-blind-copies) | Independent submission overlay with separate envelope and header scopes, unconditional and map-selected copies. |

**Production safeguards.** See [SMTP framing and admission](../ARCHITECTURE.md#smtp-framing-and-admission-safeguards), [Postmaster delivery](../ARCHITECTURE.md#receiving-mail-for-postmaster) and [network boundaries and MX selection](../ARCHITECTURE.md#network-boundaries-and-mx-selection). Sections 07–09 show pre-acceptance budgets separately from quotas. Section 07 shows a role mailbox. Sections 07–10 show MX and outage budgets. Section 05 restricts fixed internal relays to example networks. Replace the subnets and provision the actual role mailbox before qualification.

**How to read it.** The active example uses one file with optional includes. The final patch selects JSON logging. Every active field is implemented; a comment that starts with "Deferred" shows syntax the loader refuses. The master uses [canonical dotted keys](../ARCHITECTURE.md#required-notation-and-resolution-rules) throughout. A route overrides `smtp.bind_ipv4` and `smtp.bind_ipv6` independently. Each omitted field inherits the instance setting. The sample values do not set project-wide defaults.

**External prerequisites.** Replace every example address, certificate, placeholder pin and secret reference. Provide the referenced directories, local maps, scripts, trusted services and policy mappings. Only one owner may use a file spool. Distinct instances must not share a writable queue namespace or an exclusive egress IP. Select a store through a planned migration. Disabled integrations are illustrations until their interoperability gates pass.

### Reference scenarios

Assume successful authorization and neutral dynamic results unless stated otherwise. The following cases provide expected outcomes for a future side-effect-free compiler preview. Missing dynamic evidence must remain unknown in a real preview.

| Input | Expected result |
|---|---|
| Public MX receives mail for team@example.org | Directory confirms the alias and both leaves. Deliver separate LMTP copies to Anna and Ben. Retry only an open recipient. |
| Submission sends external mail | The local file queue hands off to egress-west over authenticated gRPC. A lost acknowledgment is uncertain. No parallel SMTP fallback. |
| billing@company.example to Test@partner.example | Lowercase the transport lookup key only. The exact recipient selects test-system. |
| Same sender to ben@partner.example | The combined sender and domain condition selects partner-billing. |
| Same sender to lea@external.example | With neutral hook and Lua replies, the exact sender selects accounting. Other senders at company.example use company-hub. |
| A null envelope sender at egress with no destination match | Use established. This alone proves no system provenance. |
| Unmatched ordinary sender and destination | Select an eligible member of standard once. Preserve that binding and its IP on retry. |
| Gateway forwards to outbound.partner.example | partner-out resolves the outbound TLS profile by next hop. A missing policy or failed pin defers delivery. |
| New locally generated report | Egress inherits 120 hours at its own commit. Gateway explicitly sets 72 hours. Hold pauses both clocks. |

**Maintenance rule.** Update this fixture, the affected architecture excerpt, field documentation and positive and negative cases together. Keep each alternative independently parseable. Compare typed paths, reference scopes, defaults, reload classes and all allowed variants with the generated schema once it exists. YAML parsing and offline decision checks do not prove working credentials, external service behavior, queue durability or runtime compatibility.

## Where to start

- [Requirements](../ARCHITECTURE.md#1-requirements), [implementation order and tests](../ARCHITECTURE.md#8-iterations-and-acceptance-criteria) and [19 decisions with acceptance criteria](../ARCHITECTURE.md#9-implementation-decisions-and-release-gates) distinguish settled decisions from the evidence still needed for release.
- [Inbound mail and submission](../ARCHITECTURE.md#3-inbound-mail-and-submission) pass through cleanup into the [queue](../ARCHITECTURE.md#5-queue-retries-and-delivery-status). Example Q17 shows why only one recipient needs a second attempt.
- [Alias targets and SMTP provenance](addresses-and-provenance.md) covers local and external forwarding, shared destinations and optional XCLIENT and XFORWARD exchanges.
- [Outbound delivery](../ARCHITECTURE.md#4-outbound-delivery-from-job-to-result) and [external interfaces](../ARCHITECTURE.md#6-external-interface-boundaries) explain routing and filter permissions.
- [Operations and diagnostics](../ARCHITECTURE.md#7-isolation-and-operations) covers the CLI, OpenAPI, logging and how to correlate sessions with attempts.
- [YAML, includes and effective values](../ARCHITECTURE.md#yaml-includes-and-effective-values) explains how to start with one file, how sources take precedence and how the CLI will show each value’s reload class.
- [Configuration changes and Lua API v1](reload-lua.md) explains when a reload suffices, how work drains and which permissions and limits apply to optional scripts.
- [Lookup results per consumer](lookup.md) fixes, for each map consumer, the keys, the value syntax and the reply for hit, miss, empty value, malformed reply and outage.
- [SMTP replies, delivery reports and DNS](status.md) covers intermediate replies, rejection reasons, optional footers and how relay failures translate into retries and DSNs.
- [JMAP submission server](../ARCHITECTURE.md#jmap-submission-server) explains how JMAP clients send through SwitchPost, and how the work is divided between a front end, the mail store and `switchpost-jmap`.
- [Read-only MCP endpoint](../ARCHITECTURE.md#read-only-mcp-endpoint) explains how AI assistants of authorized people read the state of the instances, and what keeps them from doing more.
- [Timing, Prometheus and OpenTelemetry](telemetry.md) uses Q17 to distinguish waiting from active delivery and describes metrics, export profiles and failure tests.

## Operational decisions

- **Rules and routing.** The [stage overview](../ARCHITECTURE.md#static-rule-coverage-and-precedence) distinguishes configurable rules from mandatory checks. [Route selection](../ARCHITECTURE.md#recipient-and-sender-routing-sequence) binds each delivery job to its route. Retries must preserve that route and the designated source IP.
- **Storage.** The [queue profiles](../ARCHITECTURE.md#queue-operating-profiles) specify a single-owner FileQueueStore for local operation. Prefer PostgreSQL for servers. Redis requires shared durable content storage, one hash slot per logical queue and independent safeguards for recovery.
- **ShardPost.** [Migration from Postfix](../ARCHITECTURE.md#migrating-shardpost-submission-from-postfix) concerns outbound submission from JMAP. [LMTP delivery](addresses-and-provenance.md#delivery-to-shardpost) into a mailbox runs in the opposite direction. Each path requires separate acceptance tests.
- **Lua.** The [registry of 41 callbacks](../ARCHITECTURE.md#callback-registry) defines inputs, results and permissions. [Reload and isolation](reload-lua.md) explains limits per generation and worker.

## Tracing a delivery

[Operational logs](../ARCHITECTURE.md#operational-logging-and-identities) must preserve full original values for requests and delivery attempts in JSON and text. The separate [completion record](../ARCHITECTURE.md#releasing-message-content-and-removing-queue-jobs) contains only the queue ID, job-scoped recipient identifier and result code. Request and attempt records include the envelope sender and every recipient before and after rewriting, hostnames, IP addresses and ports for the client, proxy, peer and relay, plus status, diagnostics, timings and IDs. Lossless escaping protects the record structure. Exclude secrets, AUTH data and message content.

The session ID identifies the submission, the stable queue ID identifies the message and the attempt ID identifies each delivery attempt. A queue ID alone does not prove durable acceptance. The [standalone CLI client](../ARCHITECTURE.md#cli-http-contracts-and-documentation) uses Go and Cobra. It explains past decisions from available events. Simulation uses only supplied data and marks missing results from dynamic sources as unknown.

The CLI, startup and reload use the same configuration compiler. Errors block activation. Warnings allow it. The CLI explains inheritance and provenance down to the file and line. [Administration](../ARCHITECTURE.md#operations-rollout-and-qualification) uses a local Unix socket with peer verification. Remote access requires explicit authorization and mTLS. Diagnostics, simulation, queue changes and activation have separate permissions.

## Maintaining documentation from the first change

Document each new feature in the same change, including an example and a failure case. Update the OpenAPI contract whenever HTTP operations change. Keep CLI help and examples in sync. Link each guide here as it becomes available. Generate the command reference and any optional manpages from the same Cobra command tree. CI checks generated documents against the help output: the [command reference](cli/README.md) comes from `make generate-cli` and `make check-cli` compares it. Generate the planned field reference from the typed model, defaults and metadata. Even optional fields need a description and a reload class.
