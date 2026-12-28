# Timing, Prometheus and OpenTelemetry

[Documentation](README.md) · [Operational logging and identities](../ARCHITECTURE.md#operational-logging-and-identities)

**Required from the first iteration.** Every component provides detailed timings in the full operational log, Prometheus metrics and OpenTelemetry instrumentation. Export, scope and cost controls are configurable. A standalone server needs no external collector. The [initial values and acceptance criteria](../ARCHITECTURE.md#operations-rollout-and-qualification) apply from the first iteration. Metric names and sample configurations illustrate the planned implementation.

ShardPost separates Prometheus measurement in internal/metrics from optional OTLP tracing over HTTP or gRPC in internal/telemetry. Nauthilus groups metrics in server/stats and uses tracers per instrumentation scope in server/monitoring/trace. SwitchPost adopts this separation. A shared event with defined start, end and outcome supplies different fields for each signal.

## Measuring elapsed time

Within a service, use a monotonic clock for elapsed time. Operational events also record UTC start and end timestamps, duration in microseconds, outcome and reason for cancellation. Across processes and nodes, use timestamps persisted by the queue manager. Report negative differences as clock skew and exclude them from duration histograms. A missing end timestamp after a crash indicates an incomplete measurement, never zero duration.

| Per-recipient measurement | Start | End and interpretation |
|---|---|---|
| Acceptance | Start of submission, the MAIL command for SMTP | Durable commit or abort. Measure time to the actual final reply separately |
| Initial wait | Commit | First reservation. For scheduled delivery, report time until due separately |
| Retry interval | Persisted deferral | Next attempt becomes due. Record scheduled time and actual wait separately |
| Scheduler lag | Recipient due and released | Worker reservation. Account for administrative hold time separately |
| Attempt | Reservation with a new attempt ID before route evaluation | Durably recorded attempt result. Even a cycle stopped before SMTP has a duration |
| Network handoff | Connection setup or acquisition of an existing connection | Last relevant reply or abort. Record completion time per recipient for LMTP |
| Total delivery | Commit | Durable terminal state for this recipient, including all waits and attempts |
| Report | Report job becomes due | Confirmed handoff, permitted suppression or permanent DSN failure |

Queue wait includes all periods without active processing between commit and completion. The scheduler records nonoverlapping intervals for scheduled waits, due work, holds and uncertain handoffs. On early release, the wait ends at the actual transition. Attempt time already includes component timings such as DNS and TLS. Never add parallel or nested durations to the total.

**Example Q17/B with an explicitly chosen 30-minute retry interval.** Commit at 10:00:57, V2 reservation at 10:00:59, deferral at 10:01:02, due at 10:31:02, V3 reservation at 10:31:06 and completion at 10:31:07. The total of 1,810 seconds includes a 1,800-second retry interval, six seconds of scheduler lag and four seconds of active attempts. Anna’s delivery remains complete after her first success.

With the default five-minute interval and no jitter, V3 would be due at 10:06:02. With the same scheduler lag and attempt duration, V3 ends at 10:06:07, for a total of 310 seconds. Waiting for local rate capacity triggers neither an attempt nor a retry. Hold contributes to total elapsed time and pauses the active delivery clock.

## Measurement contract by area

Prefix all metrics below with `switchpost_`. Use histograms in seconds for durations, counters ending in `_total` for cumulative events and gauges for current values. Each timing has a similarly named span or an event in the responsible span and a complete timing record in the log. Mark phases that did not run as skipped. The table specifies minimum coverage and examples of bounded dimensions.

| Area | Metrics | Separate processing steps |
|---|---|---|
| Listeners and PROXY | connections_total, connections_active, connection_setup_seconds | Accept, header read, trust check, greeting and session duration |
| Inbound SMTP and submission | smtp_command_seconds, smtp_replies_total, submission_seconds, message_bytes | By command and reply class, data reception, end of DATA or BDAT LAST, sending the reply |
| [Inbound quotas](../ARCHITECTURE.md#sliding-window-rate-limits-for-inbound-mail-and-submission) | rate_limit_check_seconds, rate_limit_decisions_total, rate_limit_reservations_active, rate_limit_commits_total | Distinguish checks, exceeded limits and technical failures. Track pending reservations until reconciliation. Count each submission charge once. Use bounded dimensions such as instance and outcome. No account IDs, IPs or acceptance IDs as labels |
| [Internal handoff](../ARCHITECTURE.md#optional-internal-handoff-over-grpc-and-protobuf) | relay_attempts_total, relay_commits_total, relay_response_seconds | For each transport separate the source view (confirmed, rejected, uncertain) from local commits at the destination. A lost result can lead to two accepted copies. Use queue and attempt IDs only for correlation in logs and authorized spans |
| [Local outbound rates](../ARCHITECTURE.md#weighted-route-groups-and-limits-per-source-ip) | egress_recipient_attempts_total, egress_rate_wait_seconds, egress_rate_blocks_total | Record outbound RCPT attempts, waits and blocking reasons separately per active egress instance. Use a bounded set of reasons such as IP limit, domain limit or unresolved takeover |
| AUTH and Nauthilus | auth_seconds, auth_checks_total | Entire exchange, wait for client, backend call, timeout and authorization |
| Rules, maps and filters | policy_seconds, map_lookup_seconds, filter_seconds, policy_decisions_total | Phase, local access, Socketmap, Policy Service, Milter, hit, miss and service outage |
| Lua policies | lua_stage_seconds, lua_worker_queue_seconds, lua_failures_total, lua_workers_active | Compilation, waiting, execution, cancellation, worker replacement and result validation by stage and runtime mode |
| Configuration changes | config_prepare_seconds, config_drain_seconds, config_changes_total, config_generations_active | Preparation, publication, rejection, drain and rollback. Version ID only in logs and authorized spans |
| MTA Hooks | hook_invocation_seconds, hook_request_seconds, hook_failures_total | All nine phases, registration, individual HTTP request, retry, patch validation and total time per subscription |
| Cleanup and signatures | cleanup_seconds, signature_seconds, mutations_total | Inbound checks, SPF, DKIM, DKIM2, DMARC, ARC, rewriting and signing by direction |
| Storage and queue commit | storage_operation_seconds, queue_commit_seconds, storage_errors_total | Writes, synchronization, replication, metadata transaction, reads, recovery and release |
| [Queue cleanup](../ARCHITECTURE.md#releasing-message-content-and-removing-queue-jobs) | queue_deletion_pending_bytes, queue_deletion_oldest_seconds | Prometheus gauges per logical queue. Count pending content bytes once per block and measure age from the oldest outstanding deletion request. Both values are zero for an empty backlog. Restart never resets age. Implemented in M2.5: computed from the store when the metrics file is written; a failed read keeps the last values, and no value is written before the first successful read |
| Queue and scheduler | queue_recipients, queue_oldest_ready_seconds, queue_wait_seconds, scheduler_lag_seconds, retry_scheduled_total | Counts by state, age of due work, waits by cause, reservation, rescheduling and recovery |
| Per-recipient delivery | attempt_duration_seconds, attempt_cycles_total, delivery_attempts_total, recipient_lifetime_seconds | Route decision, delivery started, aborted cycle, result persistence and terminal state |
| DNS and TLS | dns_lookup_seconds, dns_queries_total, tcp_connect_seconds, tls_handshake_seconds, tls_policy_total | Resolver, query type, cache, RCODE, DNSSEC, DANE, MTA-STS, TCP, handshake and certificate verification |
| SMTP and LMTP clients | transport_command_seconds, transfer_seconds, final_reply_seconds, recipient_results_total | Greeting, EHLO or LHLO, STARTTLS, MAIL, each RCPT, content and final replies by protocol |
| ShardPost and JMAP | storage_handoff_seconds, jmap_submission_seconds, jmap_events_total | Submission retrieval, permission check, cancellation, handoff and status feedback. Job ID recognition only with the native adapter |
| HTTP API and CLI server access | api_request_seconds, api_requests_total, api_inflight | OpenAPI operation ID, authorization, execution and reply class. Separate simulation from live operation |
| DSNs and bounces | dsn_build_seconds, dsn_lifetime_seconds, dsn_events_total | Delay, generation, verification, forwarding, suppression and completion |
| Operations and telemetry | reload_seconds, worker_active, telemetry_dropped_total, exporter_errors_total | Startup, reload, lease renewal, expiry and rejected stale results, overload, export errors, dropped records and shutdown |

Count one shared SMTP data transfer once and its result per affected recipient. An LMTP transfer with two final replies produces two recipient results. A delivery skipped because a mandatory hook failed increments the cycle and hook failure counters without counting as a delivery attempt under MTA Hooks. The queue manager counts a state transition at commit. Repeated observation by an API client never counts it again.

During the [ShardPost migration](../ARCHITECTURE.md#migrating-shardpost-submission-from-postfix), distinguish scheduled waiting and cancellation in ShardPost from SwitchPost delivery time starting at commit. An uncertain source outcome can coincide with successful acceptance at the destination. For SMTP and the general gRPC relay, correlated IDs imply no cross-protocol deduplication. Replaying the same native JMAP job counts as one acceptance.

## Tuning outbound rates manually

**Prometheus and Grafana design.** Use a stable configured short name from a bounded set for each egress. Preserve the mapping across pod replacement. In addition to instance, use only predefined bounded dimensions such as limit scope. Never create dynamic series per destination, IP or recipient.

- **Actual rate and total load.** Show the hourly increase in `switchpost_egress_recipient_attempts_total` per egress. Sum increases over the same interval for the fleet. Count each transmitted RCPT including 4xx, 5xx and retries. Report commands conservatively charged after uncertain writes separately. Local waiting never counts as an attempt. Use the aggregate view to adjust local values manually.
- **Local utilization.** Compare usage with the configured limit for the same egress and window. Example metrics include `switchpost_egress_window_used` and `switchpost_egress_window_limit`. For many destination domains, report the highest local window utilization ratio per egress. Never compare the total egress rate with a single domain’s limit.
- **Distinguish causes.** Display local blocks and waits from `switchpost_egress_rate_blocks_total` and `switchpost_egress_rate_wait_seconds` separately from actual temporary SMTP replies received from peers, for example using `switchpost_egress_smtp_replies_total{class="4xx"}`. A local decision to wait creates no external SMTP reply.
- **Completeness.** Compare expected egresses from the operational inventory with reachable, current series. Flag failed scrapes using `up` and separately identify missing or stale series. Mark the sum as incomplete when gaps exist. Never assume a zero rate for missing egresses. Monitoring neither allocates delivery slots nor changes quotas.

## Hold notifications

**Primary channel.** Prometheus evaluates thresholds per SwitchPost instance. Alertmanager groups and distributes warnings and escalations. Operators should choose a channel independent of the affected delivery path. Thresholds, grouping intervals and repeat intervals are configurable. The gauges below are implemented (M4.5 WP-4c). The configured instance name suffices as the business label. Exclude addresses and operation IDs.

Initial warning thresholds are 80% of configured hold capacity or 24 hours of continuous hold. Critical severity starts at 95% utilization. Repeat at most hourly per instance and trigger. No threshold authorizes release, deletion or a change to the delivery deadline.

| Metric | Measurement per instance |
|---|---|
| `switchpost_queue_hold_messages` | Count each message with at least one held recipient once |
| `switchpost_queue_hold_bytes` | Measure storage occupied by holds, counting shared content only once |
| `switchpost_queue_hold_oldest_seconds` | Elapsed time since the earliest active hold began, zero if none are active |
| `switchpost_queue_hold_capacity_messages`, `switchpost_queue_hold_capacity_bytes` | The limits of `queue.hold`, zero without one (M13.1) |

Measure each shared queue’s inventory once. Across disjoint partitions sum counts and bytes and take the maximum duration. A missing measurement does not indicate an empty queue. Restarts must never shorten the reported hold duration.

**Optional email digest.** `queue.hold_notify_by_mail_enabled` defaults to `false`. Each instance inherits the global `core.postmaster` unless it sets its own address in `core.instances → <name> → core.postmaster`. An address alone never enables mail. Prometheus remains independent. An existing forwarding address suffices. Send at most one digest per instance per configured interval even with multiple workers. Exclude internally generated digests and their subsequent failures from triggers for further digests. If local delivery of alerts is impaired, report errors locally and bound retries.

**Acceptance tests.** Hold several recipients of one message, release one and check all three measurements before and after restart. Cross thresholds repeatedly with concurrent workers. The default profile must generate no digest. When enabled, simulate grouping, failure and a hold on the digest itself. Verify no recursion, alert flood or change to the delivery deadline or hold.

## Correlation and cost

- **Operational log.** The structured completion event per recipient contains only the queue ID, job-scoped recipient identifier and result code. For requests and delivery attempts, preserve all available session, queue and attempt IDs and full unmasked request and delivery metadata in JSON and text. Never sample operational logs. Add trace and span IDs when context is available. All operational timings remain available with export disabled. Exclude secrets, AUTH data and message content.
- **Prometheus.** Use bounded values only, such as direction, protocol, stage, result class or queue state. Group unknown commands in a catch-all category. Instance and listener must come from controlled configuration with a series budget. Exclude addresses, IPs, domains, queue, session, attempt and trace IDs, free text, map keys and raw URL paths from labels. Apply the same restrictions to OTLP metric attributes. Exemplars may optionally reference individual traces. See [Prometheus naming rules](https://prometheus.io/docs/practices/naming/).
- **OpenTelemetry.** Use one trace per submission and a new trace per attempt. Persist the local span context with the message at commit. Link each new attempt to the acceptance context and, if available, the previous attempt. DSNs link to the triggering attempt. A shared transfer links participating recipient attempts up to the configured link limit. Beyond that limit, retain the association in logs. Never keep a root span open for days. See [OpenTelemetry Span Links](https://opentelemetry.io/docs/specs/otel/trace/api/#specifying-links).
- **Trust.** Use origin, queue and attempt IDs as span attributes only when tracing is authorized. Never export full operational logs or external baggage values automatically. Public ingress creates local context. Propagate only between approved internal services. Never add internal trace headers to SMTP messages.

## Configuration design

The following keys illustrate the contract. Prometheus scraping (M4.5 WP-4a) and OTLP metrics export (M4.5 WP-4d) are implemented; see [configuration](configuration.md) for the implemented keys. Trace and log export are implemented since M7.1. Each instance receives a validated configuration. Prometheus scraping, OTLP metrics, traces and optional log export can be enabled independently. When sharing a measurement point, update instruments only once.

**Initial profile.** Prometheus is active. Each process has a budget of 10,000 time series including reserved overflow series per metric family. When the budget is reached, count new combinations in the corresponding overflow series. Enable trace export explicitly per trust domain. Start with 1% sampling and an asynchronous buffer for 2,048 spans. Count losses separately. Sampling and export failures affect neither the full operational log nor delivery.

| Setting | Standalone | Cluster example |
|---|---|---|
| prometheus.listeners per role (tlsrpt.metrics_listen, mcp.metrics_listen, jmap.metrics_listen) | 127.0.0.1:9464 to 9470 | 10.0.0.12:9464 to 9470 on the management network, prometheus.tls_profile_ref with a client certificate |
| prometheus.scrape: prometheus.path and prometheus.scrape_timeout | /metrics, 3 s | /metrics, 5 s |
| otel.service_name and otel.resource | switchpost, local environment | switchpost, production environment and stable node identifier |
| otel.traces and otel.sampler | Export disabled | OTLP over HTTP with Protobuf, parentbased_traceidratio with 0.01 for new local traces |
| otel.metrics and otel.interval | Export disabled | OTLP over HTTP with Protobuf every 30 s, only for a separate receiver |
| otel.logs | Export disabled, full local operational log | Export disabled, full local operational log |
| otel.endpoint, otel.traces_endpoint, otel.logs_endpoint | No endpoint required | https://collector.example.net:4318/v1/metrics, /v1/traces and /v1/logs |
| otel.tls and otel.credentials | No external credentials | CA and client certificate as file references, key from an instance-scoped secret |
| otel.traces_batch | Inactive | Buffer of 2,048 spans, batch of 256, interval of 2 s, export deadline of 3 s |
| metrics.buckets_seconds, metrics.queue_buckets_seconds | Short operations 0.001 / 0.01 / 0.1 / 1 / 5 / 30 | Queue profile 1 / 10 / 60 / 300 / 1,800 / 7,200 / 86,400 / 432,000 |

Also configure detail level, histogram boundaries, allowed attributes and series budget per scope. A classic histogram with six finite boundaries produces nine series per label combination including +Inf, sum and count. Two directions, nine phases and four outcomes already yield 648 series per target. CI checks the actual combination before release. Never double-count scraped and OTLP data sent to the same metric store.

Configuration validation checks, among other things, positive timeouts, ascending buckets, sampling rate between zero and one and batch size no larger than the buffer. Enabled export requires a valid destination. Invalid changes leave the last valid configuration active. See [OpenTelemetry SDK configuration](https://opentelemetry.io/docs/specs/otel/configuration/sdk-environment-variables/), [OTLP exporter](https://opentelemetry.io/docs/specs/otel/protocol/exporter/) and the [Prometheus security model](https://prometheus.io/docs/operating/security/).

## Failure scenarios and acceptance tests

**Implementation status (M4.5 WP-4a, December 21, 2026).** Every role process serves its registry to Prometheus on its own listener (`prometheus.listeners` per instance, `tlsrpt.metrics_listen` for the reporting service), with the shared `prometheus.scrape` settings in place of the illustrative `prometheus.enabled` and `prometheus.listen` above: a role without a listener serves nothing, and optional mutual TLS reuses a TLS profile. A scrape reads local counters and the queue manager's sampled inventory, never the store (`TestServe`, `TestServeTLS`, e2e `TestScrape`, which also shows a stopped role as a failed scrape while the others answer and mail flows). A listener that fails is logged and never stops its role. The per-role metric families of the table above, OTLP export and alert rules follow in the next work packages of M4.5.

**Implementation status (M4.5 WP-4b, December 21, 2026).** The roles export these families; labels are configured names (listener, route, organization, the egress instance in lower case) and fixed words, never addresses, domains, accounts or reply text, and the registry's series budget bounds them:

| Role | Family | Labels | Meaning |
|---|---|---|---|
| receive | `switchpost_connections_total`, `switchpost_connections_active` | listener | Accepted and open inbound connections |
| receive | `switchpost_smtp_replies_total` | listener, command, class | Every reply written: the greeting and a 421 over a connection limit as `connect`, the command it answers otherwise, an unknown verb or a line that does not parse as `other` |
| receive | `switchpost_submission_seconds` | listener, class | From the start of message data to its final reply as written, after the SMTP layer's size and content checks |
| receive | `switchpost_message_bytes` | listener | Size of messages answered 2xx |
| receive | `switchpost_auth_checks_total` | listener, mechanism, result | AUTH checks: `ok`, `invalid`, `unavailable`, after the Lua gate |
| receive | `switchpost_admission_refusals_total` | listener, limit | Commands refused by an `smtpd.admission` limit: `connections_per_ip`, `connection_starts`, `tls_starts`, `auth_attempts`, `rcpt_attempts`, `rcpt_rejections`, `client_entries` (created at the first refusal) |
| receive | `switchpost_proxy_refusals_total` | listener, reason | Connections a PROXY listener closed before SMTP (`smtpd.proxy_protocol`): `untrusted` peer, `header` missing, invalid or late, `busy` over a connection limit |
| receive | `switchpost_client_workarounds_total` | listener, workaround | Commands to which an entry of `smtpd.client_workarounds` applied; no growth over a long time means the entry is no longer needed |
| cleanup | `switchpost_cleanup_seconds`, `switchpost_cleanup_messages_total` | outcome | From the begin frame to `released`, `not_released` or `unresolved` |
| deliver | `switchpost_delivery_cycles_total` | route | Leases reported to the queue manager, also those that reached no peer because of a scanner, a budget or a pause |
| deliver | `switchpost_delivery_attempts_total`, `switchpost_attempt_duration_seconds` | route | Cycles that were an attempt, and their time from the lease to the last result |
| deliver | `switchpost_recipient_results_total` | route, outcome | Reported recipient outcomes |
| deliver | `switchpost_egress_recipient_attempts_total` | egress | Every RCPT encoded and flushed to a peer, refused, deferred or cut off later included; recipients a local limit or check held back are not |
| deliver | `switchpost_egress_smtp_replies_total` | egress, class | The peer reply that decided a recipient: the RCPT reply for a refusal, the MAIL, DATA or final reply otherwise |
| deliver | `switchpost_egress_rate_blocks_total`, `switchpost_egress_rate_wait_seconds` | egress, scope | Recipients a local window held back, once per attempt at its final result: `ip`, `domain`, or `unavailable` when the counters failed |
| deliver | `switchpost_egress_window_used`, `switchpost_egress_window_limit` | egress, scope | Every 10 s, the window closest to its limit per scope; 0 of 0 without an active window |
| deliver | `switchpost_smtp_auth_failures_total` | route, class | Service logins to a relay host refused or failed at AUTH (`none` without a reply); a failure before AUTH (STARTTLS, EHLO) is a session failure, not counted here |
| tlsrpt | `switchpost_tlsrpt_batches_total` | organization, result | Stored result batches: `accepted`, `duplicate`, `conflict`, or `failed` when the journal could not write |
| tlsrpt | `switchpost_tlsrpt_report_attempts_total` | organization, status | Report deliveries by resulting state |
| tlsrpt | `switchpost_tlsrpt_received_reports_total` | organization, result | Foreign reports about own domains: `stored`, `duplicate` or `refused` for lack of space |
| tlsrpt | `switchpost_tlsrpt_received_sessions_total` | organization, result | Sessions those reports claim, `successful` or `failed` |
| mcp | `switchpost_mcp_requests_total` | result | Requests of the MCP endpoint: tool calls (`ok`, `tool_error`) and refusals (`unauthorized`, `forbidden`, `rejected`, `rate_limited`, `busy`, and `error` when the issuer did not answer) |
| jmap | `switchpost_jmap_requests_total` | resource, status | HTTP requests of the JMAP submission server |
| jmap | `switchpost_jmap_submissions` (gauge) | phase | Submissions that have not ended: `waiting` for their time, `sending`, `tracking` the delivery |
| jmap | `switchpost_jmap_pending_bytes` (gauge) | none | Size of the messages not handed over yet |
| jmap | `switchpost_jmap_foreign_submissions` (gauge) | none | Submissions that another instance than the one in `jmap.handoff` got first; without a server for that instance they never end |
| jmap | `switchpost_jmap_event_streams` (gauge) | none | Open event streams |

Tests: `TestServerOnReply`, `TestClientRcptWritten`, `TestReceiveTelemetry`, `TestTelemetrySession`, `TestBudgetScopesAndPeaks`, `TestScrapeTLSChanged`, `TestAcceptBatches`, `TestSendReports` and e2e `TestScrape` for every role. Not yet covered by WP-4b and owed by the next work packages of M4.5: queue inventory by state and holds (WP-4c), command and phase timings, DNS, TLS, hook, Lua and API families of the table above, which follow in M7.1 below.

**Implementation status (M4.5 WP-4c, December 21, 2026).** The queue manager reads its store's inventory every 10 seconds in one snapshot (`queue.Store.Inventory`, both stores) and exports `switchpost_queue_recipients{state}` (ready, active, deferred, uncertain, held; a held recipient counts as held whatever its underlying state), `switchpost_queue_messages`, `switchpost_queue_oldest_ready_seconds` (how long the oldest due recipient without a lock or lease has waited past its due time), the three hold gauges of "Hold notifications" above, and the configured `switchpost_queue_capacity_bytes` and `switchpost_queue_capacity_messages`; `switchpost_queue_admission_state` (0 open, 1 throttled, 2 refused) follows `queue.overload` since M15.1. A failed read keeps the last values and the last `switchpost_queue_inventory_sampled_timestamp_seconds`, which moves only with a successful inventory read, with one warning and one recovery note; the next attempt still waits 10 seconds. PostgreSQL reads the inventory in one statement, so one snapshot, with one pass over the open recipients and the held ones through a partial index (schema version 25; the upgrade builds it inside the migration and blocks writes to `sp_recipient` meanwhile, so plan it for a quiet time on a large queue); 5 million recipient rows took 1.7 s in a probe, and a read has 8 s. The deletion backlog and the inventory are read independently, and the oldest due and held ages run on from the last read between reads, so an outage never freezes a hold below its threshold. Every role exports `switchpost_process_start_time_seconds`. The counters the alert rules watch (rate blocks per egress, login failures per route with a service login, endpoint pauses and failed automatic copies per route) exist at zero from the start, so a first failure is an increase. Since no separate hold capacity exists yet, the hold capacity thresholds use the queue's `queue.max_bytes`. [Alert rules](../contrib/prometheus/switchpost-alerts.yml) ship with unit tests (`make alert-rules`, promtool from the pinned Prometheus image, no network): a role that does not answer (`up == 0` for 2 minutes), the queue or deliver series absent for 5 minutes (a missing scrape is never an empty queue), a stale inventory or one never read since the start, a target that vanished from discovery within the last hour (one instance among several), a role restarting more than twice in 15 minutes, a relay host refusing the service login (pause the route by hand), 20 % temporary refusals per egress over at least 50 replies, local rate limits holding recipients back for 30 minutes, failed rate counters, paused endpoints, failed automatic copies, due work waiting 15 minutes, a deletion backlog of an hour, a hold of 24 hours and held content at 80 % and 95 % of the queue's capacity. Recording rules sum hold counts and bytes across instances and partitions, take the maximum hold age, and sum hourly attempts per egress. `queue.max_bytes` and `queue.max_messages` belong to the store, so a change needs a restart and the capacity gauges are set once. The rule tests replay an outage (a role stops answering, then its series vanish) and a missing scrape target; e2e `TestScrape` checks that every series the rules read is exported by a role and that a stopped role is a failed scrape while the others answer.

**Implementation status (M4.5 WP-4d, December 21, 2026).** OTLP metrics export: with `otel.metrics: true` each role pushes its registry over OTLP/HTTP with binary Protobuf every `otel.interval` (default 30 s) to `otel.endpoint`, over a client TLS profile and with an optional bearer token, both read again at every export. The request is encoded by hand after opentelemetry-proto v1 with the Protobuf wire library the module already uses, so there is no new dependency. Counters are cumulative monotonic sums from the process start, histograms cumulative explicit-bucket histograms; labels become attributes under the same bounded rules, so OTLP attributes follow the Prometheus label restrictions above. A failed export is logged when it starts and when its cause changes, counted in `switchpost_otlp_exports_total{result}` and `switchpost_otlp_failing_since_timestamp_seconds` and retried at the next interval, never blocking a role; redirects are not followed. `make otlp-qual` exports through the configured path (`scrape.Export` with a TLS profile and a token file) to the OTLP receiver of the pinned Prometheus image behind HTTPS and queries the received counter, build series, resource attributes (`target_info`) and the export counters of two processes exporting at once, kept apart by their `service.instance.id`. Follow-up fix: `Retry-After` on 429 and 503, a log line when the cause of a failure changes, exports cut short by a stop not counted, the first export after at most 5 s, a User-Agent, `switchpost_otlp_exports_total` primed and `switchpost_otlp_failing_since_timestamp_seconds` (the start of the current failure, 0 while exports succeed) with the alert `SwitchPostOTLPExportFailing` after 15 minutes of failure whatever `otel.interval` is (which also split the logged causes by stage and caps a huge `Retry-After` instead of overflowing), and `SwitchPostDueWorkWaiting` silent while the inventory is stale; the qualification now exports a histogram and passes a TLS proxy that verifies the bearer token, which refuses a third process with the wrong one. Follow-up fix: an OTLP-only queue manager counts into the exported registry, each process has its own `service.instance.id`, exporter-owned resource names are refused in `otel.resource`, and only `200` with an empty or well-formed OTLP answer counts as success; the recording rules sum disjoint inventories, since one queue manager owns a namespace at a time. Deviation (target M7.1): trace export with persisted span context, links between attempts, sampling and the span batch, and optional log export, are not part of this milestone; `otel.traces` and `otel.logs` accept only `false`, and the trace keys are refused as unknown fields.

**Native submission (M17.1).** `switchpost_jmap_submissions_total` and `switchpost_jmap_submission_seconds` count and time the calls of the JMAP service by result: `accepted`, `replayed`, `refused`, `conflict`, `stale`, `busy`, `unknown` (the outcome is open) and `error` (nothing usable was asked or the stream broke). The log line `submission finished` names the service, the job, the result and the queue ID.

**Implementation status (M8.1, December 22, 2026).** The receiving side of an internal gRPC handoff exports `switchpost_relay_handoffs_total` and `switchpost_relay_handoff_seconds` by service and result: `accepted`, `rejected`, `refused` (before the content), `busy`, `cut` (the stream broke before its end) and `unknown` (no result may be claimed). The source counts its attempts and recipients like every delivery; the transport's duration is a `transport` measuring point with the protocol `grpc`.

**Implementation status (M7.1, December 22, 2026).** One measuring point (`internal/timing`) gives an operation its histogram and, in a sampled trace, its span. The roles export these histograms beside the families above; labels follow the same bounded rules:

| Role | Family | Labels |
|---|---|---|
| receive | `switchpost_smtp_command_seconds` | listener, command, class |
| receive | `switchpost_connection_setup_seconds` (to the greeting, PROXY header and implicit TLS included) | listener, class |
| receive | `switchpost_policy_seconds` (rule entries that ask a service, filter, hook or script) | stage, kind, result |
| receive, deliver | `switchpost_tls_handshake_seconds` | direction, result |
| receive, deliver, tlsrpt | `switchpost_dns_lookup_seconds` (retries included) | type, result (the DNSSEC finding) |
| receive, deliver | `switchpost_map_lookup_seconds` (maps over a connection, the wait for a slot included) | map, result |
| receive, deliver | `switchpost_hook_invocation_seconds` | registration, stage, result |
| receive, deliver | `switchpost_hook_request_seconds` | registration, result |
| all but tlsrpt | `switchpost_lua_stage_seconds` (stage, mode, result), `switchpost_lua_worker_queue_seconds` (stage, mode, result), `switchpost_lua_worker_restart_seconds` (mode, result) | as named |
| deliver | `switchpost_tcp_connect_seconds` | network, result |
| deliver | `switchpost_transport_command_seconds` | protocol, command, class |
| queue | `switchpost_api_request_seconds` | operation, class |
| queue | `switchpost_queue_reports_total` (a counter: delivery reports and alerts) | result (`published`, `failed` once, `discarded` for good) |
| queue | `switchpost_queue_store_seconds` (storing content, publication and recording results, each to its commit) | operation (`content`, `publish`, `report`), result (`ok`, `refused` by the queue's rules, `failed`) |
| receive, cleanup, queue, deliver | `switchpost_config_change_seconds` | operation, result (`activated`, `ready`, `refused`, `dropped`) |
| mcp | `switchpost_mcp_tool_seconds` (a tool call from its admission to its result) | tool, result (`ok`, `tool_error`) |
| jmap | `switchpost_jmap_method_seconds` | method (such as `email_submission.set`), result (`ok` or the error type, such as `unknown_method`) |
| jmap | `switchpost_jmap_mail_store_seconds` (one request to the mail store) | operation, result |
| jmap | `switchpost_jmap_handoff_seconds` (one call of the submission instance) | result (the answer, or that there was none) |

Counts of these operations are the histograms' `_count` series, so the separate `_total` families of the table (`hook_failures_total`, `lua_failures_total`, `dns_queries_total`, `api_requests_total`) are not exported.

Traces: a sampled submission is one trace from `MAIL` to the final reply, continued by cleanup. Its span context is stored with the job. Each delivery attempt is a trace of its own whose identifiers are derived from the acceptance, the queue ID and the attempt's number, so a later attempt links to the acceptance and to its recipients' last attempts without another stored field, also after a restart; a generated report links to the acceptance and the attempts that decided it. A context from outside is never read and none is written into a message or sent to a peer. Span names and attributes are configured names, fixed words, queue, session and attempt IDs, never addresses. The queue log's `message queued` names `trace_id` and `span_id`. Log export copies each operational record after it was written locally. Not covered: spans over the MTA hook, srsmail, Nauthilus and DKIM2 requests carry no trace header, and the metrics export stays on its own endpoint and interval. Tests: `TestFamilies`, `TestTrace`, `TestSampler`, `TestSpans`, `TestBatchLoss`, `TestRecords`, e2e `TestScrape` and `TestTrace`.

**Implementation status (M16.4, December 23, 2026).** The operational log holds the full request and attempt metadata with its timings, without any export (`internal/receive/requestlog.go`, `internal/deliver/attemptlog.go`): the operations that feed the histograms also count into the totals of their request or attempt (`timing.Totals`). `metrics.series_budget`, `metrics.buckets_seconds` and `metrics.queue_buckets_seconds` are configurable; the boundaries of outbound commands, attempts, submissions and sizes are fixed. The completion line per recipient, `recipient outcome` of the queue manager, keeps its small field set.

**Implementation status (M3.6 WP-5, December 20, 2026).** The implemented telemetry is the queue role's metrics file in the Prometheus text format and the structured operational log; Prometheus scraping, OTLP export and the other roles' metrics are not built yet. For this part: every family reserves its overflow series and the process keeps the 10,000-series budget, so 20,000 distinct route names stay within it (`TestBoundedLabels`, `TestTelemetryBoundedLabels`); labels carry configured route names and fixed outcome, state and result keys, never addresses, queue IDs or reason text. The text is rendered under the registry lock and written after it, so a stalled metrics destination never blocks an observation on the report path (`TestStalledWriterDoesNotBlock`). A metrics file that cannot be written is logged once and its recovery once (`TestMetricsFileFailure`), and an unreadable deletion backlog keeps the last gauge values (`TestDeletionGauges`). Log output is not isolated: the roles write the operational log synchronously, so a stalled log destination stalls the role, which is the usual contract for a local log and keeps every record. The remaining acceptance tests of this section come with the exporters.

Plot `switchpost_queue_deletion_pending_bytes` and `switchpost_queue_deletion_oldest_seconds` together in Grafana. For shared queues use one authoritative measurement per inventory. Across independent queues sum the bytes and display the maximum age. Interrupt deletion under load and verify that the backlog drains after restart. Content still referenced, for example during hold, does not belong in the deletion backlog.

Trigger local throttling and a remote SMTP 451 separately. Fail one scrape and remove one egress from monitoring. Both gaps must be visible while delivery continues under local limits. For 100 egress instances calculate increases per series over the same interval and then sum them. After pod replacement, never report inherited consumption as new delivery. The aggregate view supports capacity planning. A telemetry outage must neither reset local limits nor authorize takeover. Exclude IPs and destination domains from labels.

With two competing pods report shared reservations only once per instance. Test lost commit acknowledgment and repeated reconciliation. Retries and splitting deliveries into separate transactions cause no additional charge. Even during an export outage only quota management decides admission.

A scrape reads local counters and precomputed inventories. It triggers no DNS lookups, full queue scans or external calls. OTLP uses bounded asynchronous buffers, time-limited retries and a fixed shutdown deadline. Under overload, drop export data in a controlled manner, count losses and report locally. Collector failure must never block SMTP replies, commit, retries or DSNs. The local operational log path remains independent. Report failure of its own write destination separately.

1. Test success, failure and timeout for each table row where applicable. Use a controlled clock to reproduce the 1,810 seconds for Q17/B. A shared transfer must never double-count bytes or connections.
2. With full test sampling trace submission, partition change, V2, V3 and an alternative failure DSN through links and IDs. Without tracing, the complete timeline must remain reconstructible from logs.
3. Supply many changing addresses, IDs and unfamiliar commands. Series counts must stay within budget. Both log formats retain the original values. Exported attributes contain only authorized fields.
4. Disconnect the collector, fill buffers, simulate slow scrapes and an invalid reload. Check the loss counter and warning and verify unchanged delivery decisions. Compare latency, memory and CPU with export disabled and enabled under identical load.

**Load qualification.** After a ten-minute warm-up measure each load level for at least 30 minutes. For a local test peer with 64 KiB and one recipient, the initial target is p99 queue acceptance below two seconds without sustained backlog growth. With one, two and four worker nodes, test the target factor of 1.6 per doubling at the same latency limit. Repeat with large messages, high fan-out, retry waves and impaired export. Report throughput, recovery time and cost per recipient. These are test targets without a performance guarantee.
