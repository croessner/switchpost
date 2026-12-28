# SwitchPost developer guide

[Architecture](../../ARCHITECTURE.md) · [Proposed milestones](../../ARCHITECTURE.md#proposed-development-milestones) · [Work packages and exit evidence](milestones.md) · [Configuration fixture](../switchpost.full.yaml) · [Operations and contracts](../README.md) · [Toolchain](toolchain.md) · [MTA Hooks completeness](mta-hooks-03.md) · [Lua coverage](lua-v1.md)

These views describe the target design. No diagram implies that a program, method or external integration is already available. The architecture defines behavior. The master YAML illustrates configuration. Each view is deliberately selective. Carry all mandatory checks into the implementation even where the view omits them.

## Reading paths

- **First vertical slice.** Start with 01–04, then use 06 as the acceptance scenario. Repeat it with the state transitions in 05.
- **Storage and concurrency.** Read 15 for identity and reference ownership, 16 for scheduling, 05 for recovery and 09 for reporting. Reuse the same fixtures for each enabled store.
- **Policy and transport.** Follow 07 and 08 with the [status catalog](../status.md), [address provenance](../addresses-and-provenance.md) and [Lua registry](../../ARCHITECTURE.md#10-switchpost-lua-policy-api-v1).
- **Operations and integration.** Read 10 and 14 alongside [reload](../reload-lua.md) and [telemetry](../telemetry.md). Compare 11–13 before choosing an integration. A generic relay, JMAP submission and protected forwarding have different evidence requirements.

## Diagram index

Each entry includes a text description, a test scenario, a scalable image and its editable source. Milestones indicate the first relevant design review. They do not imply that every dependency ships in that increment.

| View | UML perspective | Review |
|---|---|---|
| [01 · System and responsibility](#view-01) | Component | M1 |
| [02 · Go interfaces and ownership](#view-02) | Class | M1 |
| [03 · SMTP session and message boundaries](#view-03) | State | M1 |
| [04 · The acceptance boundary](#view-04) | Sequence | M1 |
| [05 · One durable recipient job](#view-05) | State | M2 |
| [06 · Q17 with two independent destinations](#view-06) | Sequence | M2 |
| [07 · From identity to a sealed envelope](#view-07) | Activity | M3 |
| [08 · Selecting and protecting a delivery path](#view-08) | Activity | M3 |
| [09 · Recipient outcomes and notification ownership](#view-09) | State | M3 |
| [10 · Roles and separate trust boundaries](#view-10) | Deployment | M2 |
| [11 · Two queues and one final answer](#view-11) | Sequence | M4 |
| [12 · ShardPost submission and mailbox delivery](#view-12) | Sequence | M4 |
| [13 · Forwarding without queue access](#view-13) | Sequence | M4 |
| [14 · Configuration generation and recovery](#view-14) | Activity | M3 |
| [15 · Durable identities and content ownership](#view-15) | Class | M2 |
| [16 · Delivery slots and overload](#view-16) | Activity | M2 |

## Maintaining the views

Edit the PlantUML source, then run `make generate-uml` from the repository root. It renders every source with the PlantUML image pinned in [`tools/versions.mk`](../../tools/versions.mk), without network access. `make check-uml`, part of `make guardrails`, renders into a temporary directory and rejects any SVG that differs from its source. See the [toolchain guide](toolchain.md).

Check the SVGs for legibility and the links for valid targets. Review each changed transition against its failure case. The SVGs are generated illustrations. The source files describe the design and do not generate Go code.

## View 01

### System and responsibility

[Open SVG](uml/01-system.svg) · [PlantUML source](uml/01-system.puml) · [Architecture contract](../../ARCHITECTURE.md#2-division-of-responsibilities)

Follow the solid arrows from a listener to the next owner. Only the queue manager publishes jobs. The delivery service pulls scoped work when it has capacity. Dashed arrows show optional or asynchronous dependencies. A shared queue does not need another mail transfer.

**Acceptance scenario.** A failed metrics export must leave the delivery result unchanged. A filter cannot write to the queue.

![System and responsibility. Text description and acceptance scenario immediately above.](uml/01-system.svg)

## View 02

### Go interfaces and ownership

[Open SVG](uml/02-interfaces.svg) · [PlantUML source](uml/02-interfaces.puml) · [Architecture contract](../../ARCHITECTURE.md#how-engines-stages-and-policies-interact)

Read dashed arrows as dependencies. Hollow triangles indicate implementation by composition or Go method sets. Names and operations are illustrative design contracts. Keep the reusable wire library independent of configuration, Fx, queue and policy code. Each application entry point assembles its own graph.

**Acceptance scenario.** Verify import direction and run one store contract suite for every enabled backend. Inject a failed policy without needing a socket.

![Go interfaces and ownership. Text description and acceptance scenario immediately above.](uml/02-interfaces.svg)

## View 03

### SMTP session and message boundaries

[Open SVG](uml/03-session.svg) · [PlantUML source](uml/03-session.puml) · [Architecture contract](../../ARCHITECTURE.md#smtp-framing-and-admission-safeguards)

This is the successful DATA path with selected exits. Implicit TLS precedes the greeting. STARTTLS clears the prior SMTP view. Only submission advertises enabled AUTH mechanisms over TLS. After a successful login the identity survives message reset. A new MAIL captures a fresh configuration generation.

**Acceptance scenario.** Reject premature DATA and invalid framing. Never parse trailing plaintext as a command after STARTTLS. RSET clears recipients and the message ID. Test BDAT independently using octet counts and LAST.

![SMTP session and message boundaries. Text description and acceptance scenario immediately above.](uml/03-session.svg)

## View 04

### The acceptance boundary

[Open SVG](uml/04-acceptance.svg) · [PlantUML source](uml/04-acceptance.puml) · [Architecture contract](../../ARCHITECTURE.md#handling-of-an-uncertain-inbound-commit)

A successful RCPT admits one address. Only durable publication covers the entire accepted set. Reserve the queue ID when disk staging begins and persist a separate stable acceptance identity before publication. Conditional cancellation and publication are mutually exclusive. Recovery continues after a broken connection.

**Acceptance scenario.** Lose the store reply before and after commit. A negative final answer must exclude late publication. Losing the final 250 may cause a duplicate through a new submission.

![The acceptance boundary. Text description and acceptance scenario immediately above.](uml/04-acceptance.svg)

## View 05

### One durable recipient job

[Open SVG](uml/05-recipient.svg) · [PlantUML source](uml/05-recipient.puml) · [Architecture contract](../../ARCHITECTURE.md#distributed-recovery)

The unit of recovery is a recipient, not the entire message. The store checks the current lease token and deadline on every update. Mark handoff risk before the final DATA dot or BDAT LAST. Hold pauses the remaining lifetime, preserves prior results and requires explicit release. Settle active or uncertain transfers before permitting another send.

**Acceptance scenario.** Expire a lease on either side of the risk marker. Reject a stale worker result. A controlled retry after uncertain SMTP acceptance carries duplicate risk. Verify that repeated holds never add time twice. *M2.3: storetest `hold.go` on both stores.*

![One durable recipient job. Text description and acceptance scenario immediately above.](uml/05-recipient.svg)

## View 06

### Q17 with two independent destinations

[Open SVG](uml/06-partial.svg) · [PlantUML source](uml/06-partial.puml) · [Architecture contract](../../ARCHITECTURE.md#example-with-two-recipients)

Anna uses direct MX delivery. Ben uses a fixed relay. Both addresses belong to Q17. The two deliveries shown sequentially may run concurrently. A successful relay handoff completes local transport responsibility without proving mailbox delivery.

**Acceptance scenario.** Restart after the temporary RCPT failure. Observe a new attempt ID only for Ben. Preserve the source session, queue ID, route and bound source IP. Do not send DATA for a transaction with no accepted recipient.

![Q17 with two independent destinations. Text description and acceptance scenario immediately above.](uml/06-partial.svg)

## View 07

### From identity to a sealed envelope

[Open SVG](uml/07-policy.svg) · [PlantUML source](uml/07-policy.puml) · [Architecture contract](../../ARCHITECTURE.md#rules-and-maps)

The submission path starts after an authenticated TLS session. A public MX uses domain ownership and relay checks without account login. A terminal result stops only the applicable ordered list. Required checks remain in force. Observe mode records findings without applying changes or obligations.

**Acceptance scenario.** Check two RCPTs independently. A positive discretionary rule cannot override sender rights. An end-of-message Milter ACCEPT ends that filter only. A later hook can still reject the whole transaction.

![From identity to a sealed envelope. Text description and acceptance scenario immediately above.](uml/07-policy.svg)

## View 08

### Selecting and protecting a delivery path

[Open SVG](uml/08-dispatch.svg) · [PlantUML source](uml/08-dispatch.puml) · [Architecture contract](../../ARCHITECTURE.md#recipient-and-sender-routing-sequence)

Follow a single effective recipient. The queue manager arbitrates first binding and eligibility with the delivery service. Ordered destination selection precedes sender selection. A stored binding survives reload and pod changes. Retry revalidates the path and applicable hook constraints without choosing a competing route. MX hosts may change.

**Acceptance scenario.** Use a failing mandatory map, a hook trying to change a bound source, a private DNS answer and an expired TLS policy. Nothing may fall back to a weaker route. Local rate waiting does not count as a failed SMTP attempt.

![Selecting and protecting a delivery path. Text description and acceptance scenario immediately above.](uml/08-dispatch.svg)

## View 09

### Recipient outcomes and notification ownership

[Open SVG](uml/09-reports.svg) · [PlantUML source](uml/09-reports.puml) · [Architecture contract](../../ARCHITECTURE.md#bounces-and-requested-reports)

Apply the reporting contract per recipient. Check NOTIFY, NEVER, return path, disclosure limits and report ownership. A delivery report has its own queue ID, a link to the original and an empty reverse-path. Keep required content until the report owns what it needs. A new report inherits the normal lifetime unless explicitly overridden.

**Acceptance scenario.** Send no unsolicited success report. Confirm at most one eligible delay notice across restarts. On permanent failure of a local DSN, issue at most one separate administrative alert. If that fails or lacks a target, log the terminal discard and stop.

![Recipient outcomes and notification ownership. Text description and acceptance scenario immediately above.](uml/09-reports.svg)

## View 10

### Roles and separate trust boundaries

[Open SVG](uml/10-deployment.svg) · [PlantUML source](uml/10-deployment.puml) · [Architecture contract](../../ARCHITECTURE.md#separate-programs-and-access-rights)

This deployment example uses distinct submission and egress queues. A local file spool has one writer. Replicas of a shared queue coordinate only through its queue service and authorized store. Other instances have independent credentials. Repeated roles denote separate processes with bounded local worker capacity. The optional MCP endpoint only reads: it asks the management API of the roles, here shown for the queue.

**Acceptance scenario.** Deny queue writes by receive, delivery and script processes. Isolate two equal queue IDs in different instances. Transfer exclusive source IP ownership and durable local rate state before activating a replacement.

![Roles and separate trust boundaries. Text description and acceptance scenario immediately above.](uml/10-deployment.svg)

## View 11

### Two queues and one final answer

[Open SVG](uml/11-handoff.svg) · [PlantUML source](uml/11-handoff.puml) · [Architecture contract](../../ARCHITECTURE.md#optional-internal-handoff-over-grpc-and-protobuf)

Submission already owns this mail. The same responsibility boundary applies to internal SMTP and optional gRPC. Decide recipients independently before the final common result for the admitted set. Skip the transfer when roles already work from the same logical queue.

**Acceptance scenario.** Interrupt after the receiving commit. Preserve uncertainty and duplicate risk. Do not retry via a second transport in parallel or return a later SMTP error to the original submitting client.

![Two queues and one final answer. Text description and acceptance scenario immediately above.](uml/11-handoff.svg)

## View 12

### JMAP submission between three products

[Open SVG](uml/12-jmap.svg) · [PlantUML source](uml/12-jmap.puml) · [Architecture contract](../../ARCHITECTURE.md#jmap-submission-server)

`switchpost-jmap` owns schedule, cancellation and delivery status. The mail store owns the message, and the submission instance owns the rules and the queue. The service reads the message once, with the credentials of the user, and hands its copy over under one job ID. A mail store with a submission service of its own, such as ShardPost over SMTP, takes the place of `switchpost-jmap` and never stands beside it ([migration](../../ARCHITECTURE.md#migrating-shardpost-submission-from-postfix)).

**Acceptance scenario.** Cancel at the moment of the release, refuse one recipient, lose the answer of a handoff and kill the service after it. No canceled message leaves, no message leaves twice, and no refusal is reported while an earlier call may still queue the message.

![JMAP submission between three products. Text description and acceptance scenario immediately above.](uml/12-jmap.svg)

## View 13

### Forwarding without queue access

[Open SVG](uml/13-forwarding.svg) · [PlantUML source](uml/13-forwarding.puml) · [Architecture contract](../../ARCHITECTURE.md#forwarding-without-shared-queue-access)

The existing srsmail adapter reads Postfix queue files. This target contract instead receives a scoped push. A provider must first support SwitchPost provenance. Bind actual actions to the mailbox receipt and protect prepared copies from renewed signing, archive duplication and forwarding loops.

**Acceptance scenario.** Try a forged handle, absent action completion and a lost prepared-copy acknowledgment. Reconcile the scoped receipt before any replay. This extra evidence belongs only to the private forwarding adapter.

![Forwarding without queue access. Text description and acceptance scenario immediately above.](uml/13-forwarding.svg)

## View 14

### Configuration generation and recovery

[Open SVG](uml/14-reload.svg) · [PlantUML source](uml/14-reload.puml) · [Architecture contract](../../ARCHITECTURE.md#shared-configuration-compiler)

CLI validation, startup and reload use the same compiler. Validate references, grants, defaults and required dependencies. Coordinate process readiness before admitting work. A store migration or binary replacement requires a separate plan. A valid certificate refresh applies to the next handshake.

**Acceptance scenario.** Break a required script, rotate a key and reduce a pool while jobs run. Keep the last good generation after a failed reload. A worker panic never instructs the pool to replay a delivery.

![Configuration generation and recovery. Text description and acceptance scenario immediately above.](uml/14-reload.svg)

## View 15

### Durable identities and content ownership

[Open SVG](uml/15-model.svg) · [PlantUML source](uml/15-model.puml) · [Architecture contract](../../ARCHITECTURE.md#storage-decision-and-shared-contract)

This is a conceptual model, independent of SQL tables or file layout. One origin session may submit several jobs. Branch links preserve the many-to-many relationship between accepted addresses and effective targets. A report, if generated, is a separate job. Historical attempts need not be retained as a database history.

**Acceptance scenario.** Collapse two aliases onto a shared destination without losing either reporting obligation. Keep referenced bytes until the last branch or report releases them. Remove completed active rows only when all required follow-up work is safe.

![Durable identities and content ownership. Text description and acceptance scenario immediately above.](uml/15-model.svg)

## View 16

### Delivery slots and overload

[Open SVG](uml/16-scheduling.svg) · [PlantUML source](uml/16-scheduling.puml) · [Architecture contract](../../ARCHITECTURE.md#delivery-slots-and-overload-control)

Choose among runnable recipients only. A successful allocation moves the shared cycle forward. Three new deliveries and one due retry are the starting weights even with one slot. If only one class is runnable, use it. Enforce separate resource limits for large messages and fanout. Per-source SMTP rate budgets stay local to the exclusive egress owner.

**Acceptance scenario.** Race two workers for a due recipient. Exactly one claim succeeds. Block a domain and flood the queue with retries. Other destinations progress and no job runs early. Stop a worker before and after the risk marker and verify different recovery paths.

![Delivery slots and overload. Text description and acceptance scenario immediately above.](uml/16-scheduling.svg)
