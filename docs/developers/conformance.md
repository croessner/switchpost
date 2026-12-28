# Architecture and implementation compared

[ARCHITECTURE.md](../../ARCHITECTURE.md) says what SwitchPost has to do. This page says where each part is built, which tests show it, and where the program deliberately does something else. It was made by reading every section against the code (M18); `tools/checklinks` checks that every test and path named here exists.

A status paragraph inside the architecture records the state at its milestone. Where such a paragraph and this page differ, this page is right.

## Sections, code and evidence

| Architecture | Code | Evidence |
|---|---|---|
| 1 Requirements, named instances and listeners | `internal/config`, `internal/receive/sockets.go` | `TestInvalidConfigurations`, `TestOverlappingListenerBindings`, `TestReloadListeners` |
| 2 Toolchain, packages, module boundaries | `tools/importcheck`, `Makefile`, `scripts` | `make guardrails` |
| 2 Shared worker management | `internal/worker`, `internal/lookup/limit.go`, `internal/deliver` slots | `TestWaitersAreFIFO`, `TestLimiterShared`, `TestSlots`, `TestLinksBound` |
| 2 Separate programs and access rights | `cmd`, `internal/ipc` | `TestRolesAsSeparateUsers`, `TestSystemRoleNeedsQueueUser`, `TestRoleViews` |
| 2 YAML, includes, compiler | `internal/config`, `internal/yamlsrc` | `TestIncludeOrderAndProvenance`, `TestPatchOperations`, `TestMasterExample`, `TestConfigurationReference` |
| 2 Limits at startup and on reload | `internal/config/validate.go`, `internal/manage/control.go`, `internal/generation` | `TestDeliveryBounds`, `TestControlBounds`, `TestDrainTimeout`, `TestRestartChanges` |
| 2 Sliding-window limits for inbound mail | `internal/queue/quota.go` | `TestContract`, `TestAdmissionQuota`, `TestGRPCServiceQuota` |
| 2 Condition sets, rule evaluation, relay and RCPT chains | `internal/config/sets.go`, `internal/receive/policy.go`, `internal/receive/rcpt.go` | `TestConditionSets`, `TestRelayRules`, `TestRecipientChain`, `TestRuleOutcomes`, `TestHeaderLuaPermit` |
| 2 Local quarantine | `internal/queue/hold.go`, `internal/receive/hold.go` | `TestAcceptanceHold`, `TestHoldByRule`, `TestMilterHold`, `TestHoldWatch`, `TestHoldDigest` |
| 2 Lookups: Socketmap, gRPC, files | `internal/lookup`, `internal/lookupconn`, `internal/lmdb`, `internal/cdb`, `internal/lookuphelper` | `TestSocketmapResults`, `TestGRPCMap`, `TestGRPCIdentity`, `TestMapFiles`, `make lookup-qual`, `make pfxhttp-qual` |
| 3 Rejection policy, disclosure, footers, soft bounce | `internal/receive/rcptreply.go`, `internal/receive/footer.go`, `internal/receive/softbounce.go` | `TestRcptReply`, `TestFooter`, `TestSoftBounceClassified`, `TestSoftBounceSessions` |
| 3 Framing and admission safeguards | `smtp`, `internal/receive/admission.go` | `TestAdmissionConnections`, `TestAdmissionHarvesting`, `TestTransactionLimits`, `TestErrorDelay` |
| 3 Mail for Postmaster | `internal/receive/rcpt.go` | `TestPostmasterRecipient`, `TestBarePostmaster` |
| 3 External domain authentication | `internal/authres`, `internal/receive/authresults.go` | `TestAuthResults`, `TestFindingRules`, `TestKeepARC` |
| 3 HELO, null sender, loop detection | `internal/receive/stages.go`, `internal/cleanup/received.go` | `TestStageSessions`, `TestReceivedBound`, `TestHeaderScannerHops` |
| 3 SMTP AUTH and mechanisms by client | `internal/receive/auth.go`, `internal/nauthilus` | `TestSubmissionAuthentication`, `TestCapabilityRuleMatch`, `TestSubmissionPorts`, `make nauthilus-qual` |
| 3 MAIL FROM conditions and sender authorization | `internal/receive/policy.go`, `internal/receive/headers.go` | `TestSenderLoginGRPC`, `TestSenderLoginSocketmap`, `TestVisibleSenders` |
| 3 DATA and BDAT | `smtp`, `internal/receive/handler.go` | `TestReceiveBdat`, `TestOutcomeTable`, `TestMalformedNotQueued` |
| 3 Milter, MTA Hooks, policy services at reception | `internal/receive/milter`, `internal/hooks`, `internal/receive/policysvc` | `TestMilterStages`, `TestHookStages`, `TestPolicyServiceEntries`, `make milter-qual` |
| 3 PROXY protocol, XCLIENT, XFORWARD | `internal/proxyproto`, `internal/receive/xclient.go`, `internal/receive/xforward.go` | `TestProxySession`, `TestXClientView`, `TestXForwardRecord`, `make postfix-qual` |
| 3 JMAP submission | `internal/relay/submit.go`, `internal/receive/submit.go` | `TestJMAPSubmission`, `TestJMAPSubmitConcurrent`, `TestSubmitRefusalIsFinal` |
| 3 Pre-queue cleanup | `internal/cleanup` | `TestBeforeQueueLua`, `TestChangedHeaderFits`, `TestStructureLimits`, `TestLostPublishReply` |
| 4 Domains, routes, selection, preview | `internal/receive/domains.go`, `internal/deliver/route.go`, `internal/deliver/sender.go`, `internal/deliver/preview.go` | `TestRouteSelectionMap`, `TestTransportKeys`, `TestSenderRoutes`, `TestPreviewRoute`, `TestRoutesUsed` |
| 4 Delivery headers, loops to the own instance | `internal/deliver/self.go`, `internal/deliver` | `TestDeliveryHeaders`, `TestDialOwnEndpoint`, `TestOwnEndpoints` |
| 4 Network boundaries, MX selection, outage control | `internal/deliver/mx.go`, `internal/deliver/exchanger.go`, `internal/queue/service/outage.go` | `TestMXPlan`, `TestAllowedNetworks`, `TestOverrideKeeps`, `TestExchangerOutage`, `TestPausedEndpoint` |
| 4 Source addresses, groups, egress budgets | `internal/deliver/source.go`, `internal/deliver/budget.go` | `TestRouteSource`, `TestRouteGroup`, `TestBudgetDelivery`, `TestEgressHandover` |
| 4 Outbound AUTH, connection reuse | `internal/deliver/links.go`, `smtp` | `TestRelayAuth`, `TestConnectionReuse`, `TestLinkKey` |
| 4 Internal handoff over gRPC | `internal/relay`, `internal/receive/relay.go`, `internal/deliver/relay.go` | `TestGRPCHandoff`, `TestGRPCHandoffLostReply`, `TestHandoffFacts`, `TestHandoffCopy`, `TestSecretRotation` |
| 4 TLS policies, DANE, MTA-STS, REQUIRETLS | `internal/deliver/tlspolicy.go`, `internal/dane`, `internal/mtasts`, `internal/dnsres` | `TestPolicyMapMX`, `TestMXDANE`, `TestMXSTS`, `TestCandidateFloor`, `TestRequireTLSAcrossHops` |
| 4 TLS-RPT service | `internal/tlsrpt` | `TestAcceptBatches`, `TestSendReports`, `TestMailReports`, `TestSharedServices` |
| 5 Queue contract, uncertain commit, content release | `internal/queue/storetest` for both stores | `TestContract`, `TestPublicationCrashes`, `TestUnknownOutcomeAfterCommit`, `TestNoBlindReplay` |
| 5 PostgreSQL store, shared queues, failover | `internal/queue/pgstore` | `TestSharedManagersRace`, `TestFailoverSynchronous`, `TestDurabilityRequired`, `TestReservedConnections` |
| 5 File store | `internal/queue/filestore` | `TestCrashAtEveryJournalOffset`, `TestFsyncFailureStopsTheStore`, `TestDiskFull` |
| 5 Slots, 3:1 selection, overload | `internal/queue/service` | `TestNewRetryRatioCycles`, `TestNoStarvationBehindBacklog`, `TestOverload`, `TestQueueLoad` |
| 5 Retries and expiry | `internal/queue/retry.go`, `internal/queue/service` | `TestContract`, `TestRetryAndPaceAdvice` |
| 5 Reports, templates, returned content | `internal/queue/dsn`, `internal/queue/service/report.go` | `TestFailureReport`, `TestReportWhoSaid`, `TestDelayNotice`, `TestDoubleBounce`, `TestReturnOriginal` |
| 5 DKIM2 | `internal/dkim2`, `internal/deliver/dkim2.go` | `TestDKIM2Signs`, `TestDKIM2ReviseBatch`, `TestDKIM2RoleChain`, `make dkim2-qual` |
| 6 Nauthilus policy API | `internal/nauthilus/policy.go`, `internal/receive/nauthiluspolicy.go` | `TestNauthilusEntries`, `TestRealNauthilusDecisions` |
| 6 MTA Hooks | `internal/hooks`, `internal/hookhost`, [completeness table](mta-hooks-03.md) | `TestHookScanner`, `TestOutboundHookStages`, `TestDirectRoute`, `TestCheckOutbound` |
| 7 Logging, identities, administration | `internal/receive/requestlog.go`, `internal/deliver/attemptlog.go`, `internal/queue/admin`, `internal/manage` | `TestRequestLog`, `TestAttemptLog`, `TestProvenance`, `TestDecisions`, `TestQueueAdministration` |
| 3 JMAP submission server | `internal/jmapserver`, `cmd/switchpost-jmap` | `TestImmediate`, `TestOpen`, `TestCancelRace`, `TestFence`, `TestIfInState`, `TestWithdrawnAddress`, `TestEvents`, `TestJMAPServer` |
| 7 Read-only MCP endpoint | `internal/mcpserver`, `cmd/switchpost-mcp` | `TestToolsCoverContract`, `TestTokens`, `TestGuard`, `TestInstanceGrants`, `TestMCPEndpoint` |
| 7 Scaling, telemetry | `internal/metrics`, `internal/timing`, `internal/scrape` | `TestScrape`, `TestTrace`, `TestLoadWithExport`, `make otlp-qual`, `make alert-rules` |
| 8 Joining an existing mail system: forwarding, copies, archives | `internal/deliver/srsmail.go`, `internal/receive/bcc.go`, `internal/receive/canonical.go` | `TestSRSMailRelayedRedirect`, `TestAutomaticCopies`, `TestArchiveCopies`, `TestCanonicalRewrite`, `TestPreparedCopyLostReply` |
| 9 Rollout and qualification | `internal/rollout`, `internal/manifest` | `TestRollout`, `TestApplyStops`, `TestManifest`, `make skew-qual`, `make image-rehearsal`, `make image-memory` |
| 10 Lua policy API | `internal/luareg`, `internal/luavm`, `internal/luaapi`, `internal/luahost`, [completeness table](lua-v1.md) | `TestLuaStages`, `TestOutboundLua`, `TestPoolInputBudget`, `make lua-jit-qual` |

## Deferred by decision

These parts of the design have no code. The loader refuses their settings, and the master example shows them only in comments that say "Deferred".

| Part | Why |
|---|---|
| RedisQueueStore, Redis Cluster and Sentinel profiles | The PostgreSQL store covers shared queues with a durability Redis would first have to prove across a failover. |
| etcd as a coordinator, Kafka as an event stream | Leases, turns and leadership live in PostgreSQL; the log and OTLP carry events. |
| `cleanup.hook_ref` | MTA Hooks has no stage behind `data`, which runs directly before `cleanup.before_queue`. A local program decides there as a Lua binding. |
| Nauthilus policies after acceptance (delivery, reports) and obligations | No operation needs them yet. A decision with an obligation is refused rather than half carried out. |
| Encrypted evidence store for returning DKIM2 reports, reports correlated with the original attempt | The daemon validates a report by the signatures inside it, and the queue draws no conclusion from a report. |
| BINARYMIME | No next hop in use offers it, and a conversion on the way out would break signatures ([decision](../../ARCHITECTURE.md), "Decision on BINARYMIME"). |
| SASL EXTERNAL | The identity provider would have to accept a login that is only a certificate. |
| Fencing nodes of a rollout, emergency revocation past a pinned generation | A rollout activates one node after the other and rolls back on a failure. To cut a node off, stop it; a revoked login or certificate counts at the next session. |
| Distinct permissions per configuration step, a generation identity over certificate and key versions | One permission covers them. The manifest covers settings and scripts; certificates renew on their own. |
| A fixture runner for scripts, a simulation of cleanup and of supplied hook answers | `switchpost-receive simulate`, the route preview and observed bindings show what the rules do. |

## Deliberate differences

| Architecture asks | The program | Because |
|---|---|---|
| Fx manages each role's lifecycle; YAML v3 and a validator library | Cobra, contexts and `internal/config` with YAML v4 | One construction order per role is easier to read than a graph, and the schema has to know more than tags of a library can say. |
| A recovery boundary around every goroutine | Boundaries around sessions, attempts and connections; a panic in a loop that owns shared state ends the process | Continuing on state that may be inconsistent is worse than a restart, which the store survives. |
| Client name, HELO name and block lists are asked at their own stage | They are asked when a rule needs them, at RCPT | A client that never names a recipient costs no DNS query. |
| Quota reservations before publication | The check and the charge are part of the publication's transaction | Nothing has to be reconciled after an uncertain commit. |
| A sliding window counts each acceptance at its own time | Charges within a small part of the window share one entry, dated by the latest | The store keeps a bounded number of entries per account; the limit errs on the strict side. |
| A submission over its quota is always deferred | One that could never fit, whatever the window, is refused for good | The client would otherwise try for days. |
| Parser limits change at the next transaction | At the next connection | The parser belongs to the connection. |
| Per-next-hop concurrency over all routes to an address | Per route | A route is what the operator limits; exchangers have limits of their own. |
| Pauses of mail exchangers shared by all workers | Each deliver process keeps its own table | It protects, it promises nothing, and sharing it would cost a write per failed connection. |
| Handoff ends within the protocol deadline | Receive waits `queue.handoff_timeout` and a clarification time beyond the end of the data | Clients wait ten minutes for this reply (RFC 5321 §4.5.3.2.6); a late answer prevents a duplicate. |
| Header refusals at the boundary of a BDAT chunk | At the last chunk | RFC 3030 allows both, and the rules see the whole header once. |
| Every RCPT counts against the admission window | Those of a logged-in session count against the account's quota instead | The account is known and answerable. |
| Native submission replays ordered status events | It answers the latest state per recipient | A client that asks after an interruption needs the state, not its history. |
| Transmit hooks see the recipients of each SMTP transaction | They see those of the attempt, before a budget or a peer's limit splits it | A scanner is asked once per copy. |
| Delivery hooks run after results are stored | Before, under the lease and its risk marker | Their decision about retries and reports belongs in the same durable step; a crash leaves the outcome uncertain, never repeated blindly. |
| `Remote-MTA` always | Only where the sender knows the destination | An alias must not give away where it leads. |
| File store: indexed views of due work | It scans the open jobs | It serves one host; the shared store has the index. |
| Default disclosure by service role | `generic` everywhere | One predictable default; submission instances can say more. |
| Compiler findings of scripts are checked for truth | Their path must exist; they only ever warn | Only a person can judge the claim. |

## Acceptance scenarios proven in parts

The architecture names some scenarios as one long run. The tests prove their steps one by one, and these combinations have no run of their own:

| Scenario | What the tests show instead |
|---|---|
| One, two and four nodes per role under mixed load, and the scaling factor it should reach | Load runs on one node (`TestLoad` and the host run of the image), and several queue managers racing on one PostgreSQL store (`TestSharedManagersRace`). |
| Latency, memory and CPU of delivery with export off, on and impaired, and of SMTP against gRPC, in one report | Delivery under an impaired export (`TestLoadWithExport`), and both transports side by side (`TestRelayComparison`). |
| 100 egress instances with separate domain budgets | Budgets of two owners and the handover of one (`TestBudgetPairs`, `TestEgressHandover`). |
| Every Lua callback with every malformed result, in both modes and during a reload | The result contract is tested once for all callbacks, each callback with its own effects, and replacement of the runtime on its own. |
| Two mail exchangers with a changing DNSSEC, TLSA and MTA-STS zone in containers | The same changes against a test resolver and policy server in the process. |
