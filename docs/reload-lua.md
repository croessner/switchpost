# Configuration changes and Lua at processing stages

[Documentation](README.md) · [Architecture and responsibilities](../ARCHITECTURE.md#2-division-of-responsibilities)

## Required behavior

SwitchPost plans for reloads and optional Lua policies from the first iteration. Every new configuration key needs a defined activation point, validation, rules for work in progress and a rollback path. Routine operation, including certificate, rule and script changes, should require no process restart. Disclose any required drain, restart or data migration before activation.

**Confirmed.** SwitchPost includes [Gopher Lua JIT](https://github.com/croessner/gopher-lua-jit) as a built-in capability. Operators can enable scripts at individual stages. Without configured scripts, all functions remain available without an active Lua VM. Protocol semantics, instance isolation and queue invariants apply regardless of the policy language. [Lua API v1](../ARCHITECTURE.md#10-switchpost-lua-policy-api-v1) defines the callbacks and results.

### Confirmed switchover points

- The next TLS handshake uses the new certificate, including STARTTLS on an existing connection. A handshake already in progress keeps its original configuration.
- The next mail transaction or delivery attempt receives the new rules, maps and scripts. Running transactions and attempts retain their entire generation.
- Removed listeners stop accepting connections and drain existing ones within a finite period. If a script fails preparation, the previous configuration stays active.
- Any switch between FileQueueStore, PostgreSQLQueueStore and RedisQueueStore requires a planned migration. A new binary requires rolling process replacement.

The [operating profiles](../ARCHITECTURE.md#operations-rollout-and-qualification) define switchover boundaries. Separate Lua workers are mandatory whenever scripts run. The library comparison describes the version inspected locally. Each platform requires its own qualification tests.

### Certificate rotation

**Two triggers, one validation path.** At the configurable interval `tls.profiles → <name> → tls.reload → tls.check_interval`, SwitchPost rechecks the configured paths with `stat`. Check file identity as well as modification time and size to detect replacements and changes to symlink targets. Any detected change automatically triggers validation of the entire affected profile. Explicit reload rereads files even if metadata is unchanged.

Load all default and SNI chains and their private keys as one set. Check local validity and key pairing and detect files replaced during reads. Atomically publish only a consistent set for new handshakes. On read errors, unstable files or invalid pairs, retain the previous set, alert operations and retry at the next check. Never mark a failed candidate as installed.

A new key follows the same procedure as renewal with the existing key. Activation requires no additional approval or lookup of the operator’s own DNS or TLSA records. Administrators coordinate DNS maintenance and file replacement, allowing for DNS cache lifetimes. Outbound DANE verification of the peer remains mandatory.

## Activating a generation

A generation bundles resolved configuration, versioned maps, scripts, catalog text, trust profiles and references to specific key versions. It carries a unique ID, a content digest and the expected predecessor generation. Log references and versions. Keep secrets in protected storage.

1. **Plan.** For each instance, the CLI shows differences from the active state, affected resources, the earliest effective time and any special measures required. Validation alone reads the candidate and local fixtures. It binds no ports, registers no hooks and makes no external requests.
2. **Prepare.** In a separate explicit step, validate the entire configuration, open new maps, compile Lua and run tests, check certificates against keys, verify dependencies and reserve new listeners. New endpoints do not yet handle live traffic. Give external registrations distinct IDs and a cleanup deadline. If a peer prevents parallel preparation, the plan calls for a drain.
3. **Publish.** Each process replaces its complete local view in one step only if the expected predecessor matches. Two competing changes to the same generation cannot both win. Failures before publication leave existing resources untouched. Close prepared resources and track outstanding external cleanup visibly.
4. **Drain.** Each unit of work retains a reference to its generation. After the last use, release old pools, maps, key handles, registrations and Lua workers. Bound concurrent generations, preparation time and drain time. When the budget is exhausted, the next reload waits for a bounded period or fails with an explanation. Never close a map still in use.
5. **Verify.** The CLI shows desired and actual generations, remaining users of old resources by type, time left and specific errors. Report an expired drain as incomplete. Reconcile outstanding handoffs normally before another worker takes over.

Each role starts its long-lived components in a fixed order. Each component prepares replaceable resources. The YAML library reads files directly. Activation requires [schema validation](../ARCHITECTURE.md#reading-yaml-directly-and-reporting-errors) and complete preparation. File watchers and operating system signals may only trigger the same validated procedure as the administrative API.

## Where changes take effect

| Area | Switchover point | Work in progress and rationale |
|---|---|---|
| Listeners and PROXY | Activate new bindings after successful preparation. Close removed listeners to new connections | Existing connections keep their instance and framing. Coordinate a change from direct SMTP to PROXY or implicit TLS on the same socket with the peer and drain inbound traffic. No automatic protocol detection |
| TLS, CAs and keys | Select an immutable TLS configuration at the start of each handshake | Running handshakes retain their configuration. Existing TLS connections are not retroactively reauthenticated. When narrowing trust, explicitly terminate affected old connections and invalidate session resumption |
| SMTP, submission and AUTH | Connection data remains session-scoped. AUTH pins its configuration for the exchange. MAIL FROM selects the transaction’s rule generation | Honor EHLO commitments. Recheck sender and relay rights under current rules for each new transaction. Completed AUTH establishes the session identity. Require another EHLO or an orderly reconnect for incompatible capabilities |
| [Inbound quotas](../ARCHITECTURE.md#sliding-window-rate-limits-for-inbound-mail-and-submission) | Validate profiles, windows and the effective reference list per instance before activation. Apply the new selection at the next MAIL FROM | Running transactions retain their generation. Reload must neither reset shared counters and pending reservations nor duplicate them per pod. Reconcile uncertain handoffs under the same acceptance ID |
| JMAP, HTTP API and CLI | Each new request or coherent submission job | Running operations keep their identity and version. After revocation, recheck permissions before the next protected action. Terminate long streams separately |
| Domains, rules, maps, Lua, status catalog and cleanup | One set per mail transaction or delivery attempt | No switch between recipients of one inbound transaction or between content validation and commit. Live external answers remain time-dependent. Record their actual findings |
| Nauthilus, Milter, Policy Service, Socketmap and MTA Hooks | New pools and registrations for new contexts | Finish existing exchanges and filter chains in the same order with the same grants and deadlines. Stop using revoked rights immediately. Never silently omit a mandatory service |
| Routing, DNS, DANE, delivery and signatures | Pin the generation before each attempt. Transfer only compatible recipients of the same generation together | Retries check new rules while preserving the bound route and explicit source IP. Recheck required TLS protection and stored route data. Missing profiles block affected recipients pending resolution. Discard old DNS caches and SMTP pools when the trust basis changes |
| [Local outbound rates](../ARCHITECTURE.md#weighted-route-groups-and-limits-per-source-ip) | Apply new limits at the next local budget check. Preserve the bound route and source IP | Retain active windows, consumption and open reservations. Wait if a lower limit leaves no budget. Reload never transfers an IP. Allow a replacement only after exclusive takeover of the IP and persistent counter state |
| Queue, retry and DSN | Apply new limits to new allocations, new intervals at the next scheduling calculation and new lifetimes at acceptance. At commit, locally generated DSNs inherit the instance’s effective mail lifetime unless `queue.retry` contains an explicit `queue.dsn_max_age` | Preserve stored delivery budgets, original timestamp, ID, due time, attempt limit, absolute lease expiry, completed recipients and existing DSN obligations. Reduce concurrency by draining |
| Logging, Prometheus and OpenTelemetry | Switch new events and instrumentation scopes after approval | Drain old exporters within a deadline and end active spans cleanly. Incompatible metric definitions require a new name or coordinated version change. Maintain uninterrupted full operational logging |

For TLS, never modify a [Go tls.Config](https://pkg.go.dev/crypto/tls#Config) already in use. If a key is compromised, include ticket keys and client caches in the change. [TLS 1.3 resumption](https://www.rfc-editor.org/rfc/rfc8446.html#section-2.2) can rely on previously negotiated keys. For HTTP, [Server.Shutdown](https://pkg.go.dev/net/http#Server.Shutdown) requires separate handling of hijacked connections. SwitchPost manages SMTP and LMTP connections itself.

**Emergency block.** A narrowly scoped, separately logged block on affected identities, scripts, keys or connections takes precedence over draining. It can only revoke rights. Check the block before any further external effect. If continuing safely is impossible, return a temporary failure before acceptance or defer after acceptance. If SMTP completion may already have occurred and the result is missing, mark the outcome uncertain. A block never reverses a confirmed commit.

## Special cases and rollback

| Action | Example | Rationale and procedure |
|---|---|---|
| Drain | Transfer a binding to another instance, change PROXY mode or replace a pool whose credentials cannot coexist | Stop new admissions or allocations in the affected scope, finish active work within a deadline, reassign the resource and verify before release |
| Restart the affected process | New Go binary, different embedded Lua runtime, new OS identity or changed process isolation | Loaded machine code and process privileges are established at startup. With isolated Lua, replacing workers alone may suffice. Drain and replace nodes one at a time |
| Migration | Change of QueueStore type, spool, queue identity or logical hash tags, or an incompatible journal | All data must be fully and unambiguously accessible at the new location. Simply reconnecting to the same PostgreSQL or Redis data set is a separate case |

**Queue migration.** First prepare a consistent backup and a rollback path. Pause submission and allocation for the affected queue. Complete active leases or persist the uncertainty. Transfer content, checksums, commit evidence, origin and queue IDs, recipient states, due times, attempt history and reporting obligations. Old tokens must confer no write access at the destination. After full reconciliation, fence the previous writer before releasing the destination. The old side can resume before the first new write. After that, rollback requires verified reconciliation of new changes or a reverse migration.

**Multiple nodes.** A logical queue needs a traceable target generation. An authorized rollout through the management API can coordinate nodes without centralizing delivery job allocation. Each node reports its prepared version, content digest and supported contract version. Compatible changes may roll out incrementally. For incompatible changes, stop all affected participants including the scheduler and ingress or demonstrably fence them from writes and delivery. Block the switch if acknowledgment is missing and isolation is unproven. Returning nodes check the active version before resuming work. An atomic local swap does not activate a generation simultaneously across the cluster.

Each node verifies the signed manifest with content digests and local secret references. For incompatible changes to permissions, route ownership or namespace, block affected admissions and allow up to five minutes for work to drain. Verify that lagging nodes are fenced. Release the new generation only when all remaining active owners agree. A missed deadline keeps admission blocked until reconciliation. A preparation failure leaves the last valid generation active.

**Rollback.** Revalidate previous settings and publish them as a new generation. Expired certificates, revoked rights, missing maps and incompatible storage formats can rule out this path. Completed deliveries, external effects and data migrations stand. History records the actor, expected and actual active generation per node, time, reason and remaining cleanup. The CLI separates validation, preparatory access, activation, drain, status and rollback through distinct permissions. Document the corresponding HTTP operations in OpenAPI.

**Implementation status (M3.6 WP-1, December 20, 2026).** Receive, cleanup and deliver reload on SIGHUP with one local generation per process ([configuration](configuration.md)). A session's transaction, a cleanup message and a delivery attempt pin the generation of their start; the replaced generation closes its clients, Lua runtime or hook registrations after its last user. A candidate that does not compile, does not build or changes a restart-class value is refused and the active generation keeps serving. A rollback is the previous file offered again with SIGHUP: it passes the same checks and becomes a new generation. Since M4.5 WP-1 the queue manager reloads soft bounce, the report settings and the log level in place, since M16.3 also the retry schedule, the concurrency and the routes, and receive its listeners; the TLS reporting role reloads its TLS files and log level. Since M4.5 WP-2b the queue manager's management API plans and activates a candidate through the same reloader as SIGHUP, with an audited reason. Since M16.3 receive, cleanup, queue and deliver have that API, prepares and publishes in two steps, goes back to an earlier configuration and keeps a history, and `switchpost-rollout` brings a signed configuration to several nodes, one after the other, and takes the nodes that have it back when one refuses; a node that cannot be reached for that is named. A change of what a role builds once at its start is refused by the preparation; draining and fencing for such a change stay the operator's, one restarted node after the other.

## Lua library assessment

Inspected locally on December 16, 2026. In `go.mod` line 195, Nauthilus replaces the import path `github.com/yuin/gopher-lua` with `github.com/croessner/gopher-lua-jit v0.2.2`. The local checkout’s `gopher-lua-jit/go.mod` retains the original module name. This review used the Go module cache for v0.2.2. SwitchPost uses the same code under the fork's own module path, v0.2.2-standalone (`go.mod`).

The fork is a Go runtime with its own optional native compiler. Integration requires no binding to the separate LuaJIT C runtime. Among other features, Nauthilus uses precompiled prototypes, a fresh restricted state, explicit library selection and a context in `server/lualib/policyprovider/script.go`.

| Location reviewed in v0.2.2 | Available API and limits |
|---|---|
| [state.go](https://github.com/croessner/gopher-lua-jit/blob/v0.2.2/state.go#L94-L125) | `NewState` with `Options` supports `SkipOpenLibs`, `CallStackSize`, `RegistrySize`, `RegistryMaxSize`, `LanguageVersion` and `JIT`. The default is Lua51 with JIT disabled. Select Lua55 explicitly to use it |
| [Loading and compilation](https://github.com/croessner/gopher-lua-jit/blob/v0.2.2/state.go#L2069-L2086) | `LState.Load` aligns the parser and compiler with the language profile. For separate preparation, `parse.ParseWithOptions` and `CompileWithOptions` must use the same profile. `NewFunctionFromProto` binds a matching prototype to the individual state |
| [Protected call](https://github.com/croessner/gopher-lua-jit/blob/v0.2.2/state.go#L2205-L2217) | With `Protect`, `CallByParam` uses the protected call `PCall`. Errors can be inspected. Process failure and memory exhaustion require a separate isolation boundary |
| [Context and memory](https://github.com/croessner/gopher-lua-jit/blob/v0.2.2/state.go#L2344-L2377) | `SetContext` enables cooperative cancellation. `SetMx` monitors Go memory usage across the entire process and calls `os.Exit(3)` when the limit is exceeded. It is unsuitable as a per-script memory limit |
| [JIT configuration](https://github.com/croessner/gopher-lua-jit/blob/v0.2.2/jit.go#L21-L44) and [runtime limits](https://github.com/croessner/gopher-lua-jit/blob/v0.2.2/docs/jit.md#resource-bounds) | `JITOptions.Enabled`, `Threshold`, `MaxCodeBytes` and `SafePointInterval` control the compiler and interruption points. The code budget limits executable memory per state. It covers neither tables nor strings nor the entire heap. `Close` releases the state and its code resources |

## Operating Lua API v1

An adapter implements the small policy interface for its stage. Configuration specifies instance, stage, order, script ID, content version, language profile, read and mutation permissions, budget and error handling. A local Lua policy and an external MTA Hooks service have separate permissions. The same domain validator checks both sets of results.

Each of the [41 signatures](../ARCHITECTURE.md#callback-registry) takes `ctx` and `params`. The [complete example](../ARCHITECTURE.md#complete-binding-example) links scripts, callbacks, custom parameters and permissions. `observe` logs without intervening. In `enforce` mode, Go checks the entire response before applying it. A `Notice` cannot change an already recorded result.

1. **Input.** The stage supplies a bounded copy of authorized fields. A script may modify its local table. It receives no queue object pointers, socket handles, AUTH data, keys or lease tokens. By default it has no access to message content.
2. **Functions.** Expose only narrowly defined helpers as needed, such as a lookup in a named read-only local map. No arbitrary network targets, paths, process launches or dynamic modules. Each host function checks permissions, remaining time and call budget. Simulation permits only fixtures and immutable snapshots.
3. **Result.** A bounded typed result contains the decision, reason and permitted changes. Check depth, length, cycles, unknown fields and result count when receiving it. Accept or discard the complete result as a unit. Invalid partial results have no effect on the next step.
4. **Example Q17/B.** Within `smtp.route_selection`, `outbound.route(ctx, params)` may choose an authorized route for an unbound recipient. Q17/B already has a route. The binding persists even after two 451 replies. A conflict with a mandatory check defers B. Through `queue.retry`, the script may suggest an approved retry profile for the known temporary failure. `outbound.delivery` cannot reopen completed recipient A.

**Enforceable protocol actions.** For example, an enabled policy may reject the current inbound RCPT with a permitted catalog status or choose an authorized outbound route for an unbound recipient before the first attempt. Once validation succeeds, Go applies the action. The next stage sees the updated state. The protocol engine and queue manager retain exclusive write authority over their respective state.

### Five additional use cases

These additions are confirmed. Lua supplies a reasoned recommendation that Go evaluates against configured permissions and fixed invariants. Each of the five [advisory callbacks](../ARCHITECTURE.md#reports-and-additional-advisory-functions) returns `Advice`.

| Use case | Suggested action | Validation and effect in Go |
|---|---|---|
| `queue.classify` · Queue priority by delivery class | Assign the transactional class to an authenticated submission from an authorized service | Allow only configured classes. The scheduler checks quotas and fairness. A class cannot bypass a due time or block |
| `queue.pace` · Temporary destination rate reduction | Lower the rate for ten minutes after repeated 4xx replies from a relay | Check destination binding, maximum duration, local IP and domain rates and queue concurrency limits. Store an absolute expiry and restore the normal rate at expiry. Restart never extends the exception |
| `queue.retry` · Failure classification and retry profile | Classify repeated 451 replies from a destination as temporary overload and select a slower profile | Preserve the original diagnostic and SMTP class. Use approved profiles only. Doubling, jitter, remaining lifetime and attempt limits still apply. Never reopen completed recipients |
| `config.check` · Pre-reload validation | Flag a completely shadowed static route selection | Expose only the authorized candidate view without secrets. Go classifies the finding as a warning or activation error under the validation profile. No bypass of built-in checks or self-approval of new scripts |
| `ops.explain` · Operational diagnostics | Explain how much of Q17/B’s wait came from destination throttling and the retry interval | Read-only access to documented events. Mark the assessment as inferred and keep it separate from historical decisions and simulations. No sending, release or change of due time |

For each suggestion, Go logs the stage or operational trigger, script and configuration versions, rationale, limit checked, acceptance or rejection and actual effect. For temporary changes include the previous value, new value and expiry. Historical CLI queries read this evidence without rerunning the script.
### Isolation, budgets and errors

Each instance runs separate restricted workers per trust domain. The MTA retains ownership of connections and the queue. The worker receives only the bounded invocation over a private channel. It needs no queue file permissions, network access or service secrets. Compilation and test runs also fall under process limits. If isolation is unsupported, the profile must never silently fall back to execution in the MTA process.

The [initial profile](../ARCHITECTURE.md#complete-binding-example) specifies two workers with 128 MiB each and one active call each. The pool permits at most 16 waiting calls. Limit restarts to three per minute. Preparation allows 256 KiB of source and one second of compilation time. Each call has 25 ms including wait time, 64 KiB of input, 8 KiB of output, eight map lookups and a maximum depth of eight. The shorter stage or script deadline wins. A binding can only lower these limits. CPU, call stack, registers, native code and aggregate work per message require finite, verified platform limits.

Start each invocation with a fresh `LState` using `SkipOpenLibs`. Expose only individually selected pure functions. Even the full base library contains code loading functions. Never use a state concurrently. Close it after the call. Test in the interpreter first. Enable JIT (`lua.jit`) only for scripts with long loops: every call has a fresh state, which compiles its loops anew, so a short script gains nothing. The worker refuses it on a platform that has not passed parity, cancellation and memory tests (`make lua-jit-qual`; qualified: Linux on amd64 and arm64, and macOS on arm64 for development). It maps at most 1 MiB of code per call, returns to Go every 4096 loop iterations, where the deadline applies, and needs a system that allows executable memory. Report actual activation through `JITStats`. Measure the cost of fresh states against the speedup for long loops.

The MTA enforces an independent outer deadline. A [Go context](https://pkg.go.dev/context#CancelFunc) cannot terminate an arbitrarily blocked host function. In native code, cancellation takes effect at interruption points. If a worker continues after cancellation, the supervisor terminates it after a short bounded grace period and discards late replies. The [Go memory limit](https://go.dev/doc/gc-guide#Memory_limit) is soft. On Linux, separate [cgroup v2 limits](https://docs.kernel.org/admin-guide/cgroup-v2.html) for memory and CPU can further constrain the process. They replace neither privilege restrictions nor an external deadline.

Syntax errors, incompatible language profiles and missing permissions for declared functions prevent activation. For a required check before acceptance, runtime errors, invalid responses, overload or worker failure trigger a temporary reply appropriate to the phase. After acceptance, defer only open recipients. For a DSN, defer the report. Preserve confirmed handoff results. An observation-only policy may be skipped with a logged error. Never switch automatically to an older script mid-transaction.

### Versions and operations

Prepare a new script version with its content digest, language profile, matching permissions and library version. Use precompiled prototypes only within the validated runtime and generation. New contexts receive new workers. Old workers finish only their assigned calls, transactions and attempts within the drain limit. At expiry, apply the defined cancellation rules. Rollback recompiles the previous source under its approved runtime. Replacing the embedded library requires a new worker process.

For each stage the CLI explains the specific script generation, authorized view, result, reason and error policy. With tracing enabled it links the invocation to the relevant session, queue and attempt. Preserve full operational metadata. Exclude script source, internal VM dumps, secrets and AUTH payloads from logs.

## Acceptance tests before release

Change profile selection while a reservation is active. The next transaction uses the new list and the old reservation completes exactly once. For equal window durations under the same key, such as `1h` and `60m`, report both locations and retain the previous generation.

- Test a valid and invalid change for each configuration group. Failures during port binding, certificate validation, map opening, hook registration and Lua compilation must never leave a partially published generation. Test two competing changes to the same starting generation.
- Reload during AUTH, after the first RCPT, during DATA, between commit and final reply, during partial LMTP replies and during DSN processing. Verify no mixed rules, lost IDs or duplicate commits. On the same session, the next transaction after DATA or RSET must use the new generation. A retry applies new rules while retaining its age and due time.
- Test periodic checks and explicit reload with both retained and new keys. Replace a file without changing size or modification time, switch a symlink and use explicit reload to bypass unchanged metadata. A locally valid set must activate without approval even when the operator’s DNS is unreachable.
- During concurrent handshakes, initially supply only a new chain with a mismatched old key. Verify an alert and unchanged default and SNI chains. After adding the matching key, the next check must install the entire profile atomically. Outbound delivery must still detect a TLSA mismatch at a DANE destination and prevent transfer to that destination.
- Rotate certificates and trust anchors. Test STARTTLS on an existing connection after rotation, new handshakes, existing connections, resumption with old tickets and revocation separately. Switching between PROXY and direct operation must never create a false client identity.
- Test failed nodes, stale generations and blocked drains with all three QueueStores. For each supported store pair, test migration in both directions with open recipients and reporting obligations. Reject a configuration-only rollback after the first destination write.
- Compare the interpreter and enabled JIT on identical inputs for every approved profile. Bound the effects of infinite loops, deep recursion, large allocations, blocking host functions, prohibited fields and worker crashes. Ensure no globals leak between calls and no processes, handles or code regions remain after repeated changes.
- Test failure after the last SMTP data byte during a script change. History must show the uncertain outcome under the original generation. Simulation must have no external effect.
- Test all five additional cases with valid and invalid suggestions. Use a simulated clock to let a destination throttle expire across a restart. Confirm identical queue state before and after read-only diagnostics. Also observe an RCPT rejection in the SMTP exchange and verify the first route selection for an unbound recipient at the actual test destination.

- Check authorized inputs and actions for [all callbacks](../ARCHITECTURE.md#activation-evidence-and-tests). For Q17/B request a prohibited route change after two 451 replies and verify rejection. Isolate a node during an incompatible reload. After five minutes verify that it neither assigns jobs nor sends messages.
