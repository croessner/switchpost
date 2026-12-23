# MTA Hooks draft-03: completeness

[Developer guide](README.md) · [Architecture](../../ARCHITECTURE.md#full-adapter-for-revision--03) · [Draft](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03)

These tables record how the inbound adapter of M3.3 WP-5 and the outbound adapter of WP-7a cover [draft-degennaro-mta-hooks-03](https://datatracker.ietf.org/doc/html/draft-degennaro-mta-hooks-03). Section numbers refer to the draft. **Done** means implemented and tested. **Gap** means the configuration refuses the feature at load, so it is never silently ignored. **Deviation** means SwitchPost behaves differently on purpose. The outbound tables are at the end; route selection by name followed in M3.4 WP-9a.

Code: `internal/hooks` (state, CBOR, JSON Pointer and Patch, grants, validation, client), `internal/mailobj` (messages as Email objects), `internal/receive/hookentry.go` (binding), `internal/config/validate_hooks.go` (load checks). Tests: `internal/hooks/*_test.go`, `TestHookStages` and `TestHookFailures` in receive, `TestHookRegistrations` in config, and `TestHookScanner` in the e2e suite (real roles, HTTPS scanner found by discovery).

## Transport, discovery and registration

| Section | Rule | Status | Evidence |
|---|---|---|---|
| §2.2 | JSON serialization | Done | All requests and replies |
| §2.2 | CBOR serialization | Done (M14.1) | `hooks.serialization: cbor`, or `auto` with a discovery document that offers it. Own codec for the JSON data model with byte strings for Bytes values, the examples of RFC 8949 Appendix A and fuzzing (`TestCBORVectors`, `TestCBORRefused`, `FuzzCBOR`, `TestClientCBOR`, `TestBytesValues`); every scanner test of both roles gives the same results over CBOR (`TestHooksOverCBOR`) |
| §3 | Discovery document, version 1.0, same-origin registration URL | Done | `TestClientConfirmation` (version 2.0), `TestHookScanner` |
| §4.1 | Registration request with name, label, timeoutMs, expiresAt and subscriptions | Done | `TestClientInvoke`, `TestClientConfirmation` |
| §4.1 | Label syntax, not `mta` | Done | `TestHookRegistrations` (`label mta`), `hooks.New` |
| §4.1 | First matching subscription per stage | Done | `hookEntry.call`, `TestHookStages` |
| §4.1.1 | Filter conditions envelopeFrom, envelopeTo, clientIp, serverPort, tls, authenticated, authLogin | Done | `TestFilter` |
| §4.1.1 | An unavailable fact makes its condition false; NOT then matches | Done | `TestFilter` |
| §4.1.1 | AND, OR, NOT operators | Done (M14.1) | `hooks.operator` with `hooks.conditions`, at most three operators deep, which expresses every combination (`TestFilter`, `TestHookRegistrations`, `TestHookContent`) |
| §4.1.1 | RFC 8621 Email filter conditions | Done (M14.1) | minSize, maxSize, hasAttachment, text, from, to, cc, bcc, subject, body and header at the data stage; false without a message, as at the other stages, where load refuses them (`TestMessageFilter`). A message that cannot be read for such a filter fails the scanner instead of slipping past it |
| §4.1.2 | Grant path covers its subtree; most specific path wins; literal segment before `*` | Done | `TestCheck` (`specific max`, `literal beats star`, `star applies`) |
| §4.1.2 | `values` with `*` patterns, `max` as number or serialized size | Done | `TestCheck` |
| §4.1.2 | A narrower grant also applies when a patch adds, removes or retypes its ancestor in one operation | Done | `TestCheck` (`parent bypasses values`, `parent bypasses max`, `appended address`) |
| §4.1.2 | `relax` | Done (M14.1) | On `/action` in a subscription for mail, rcpt or data, where a quarantine is what can be relaxed (`TestCheck`, `TestHookRelax`) |
| §4.2 | 201 with Location of the same origin; other origins only when configured | Done | `TestClientConfirmation`; `hooks.origins` must be bare origins (`TestHookRegistrations`), and TLS verifies each request's own host |
| §4.2 | No redirects | Done | `TestClientFailures` (`redirect`) |
| §4.2 | A confirmation may only remove properties and grants, never a grant that restricts part of a kept one | Done | `TestClientConfirmation` (`grant widened`, `grant added`, `restriction dropped`, `stage removed`, `filter changed`) |
| §4.3 | Bearer token on every request but discovery; TLS client certificate | Done | `TestClientInvoke`, `TestHookScanner`; the client certificate comes from `hooks.tls_profile_ref` |
| §4.3 | Requests always authenticated | Done | `TestHookRegistrations` (`no credential`) |
| §4.4 | Renewal before expiry, deletion of the replaced registration | Done | `TestClientRegistrationLifecycle` |
| §4.4 | 404 means register again and repeat the invocation once | Done | `TestClientRegistrationLifecycle` |
| §4.4 | Registration failures and unusable lifetimes | Done | A failed registration backs off from 1 s to 1 min before the next try; a lifetime under 30 s is a contract error; renewal starts `hooks.renew_before` ahead, at the latest halfway (`TestClientRegistrationBackoff`). Deviation: a confirmation SwitchPost refuses is not deleted and expires at the scanner |
| §4.4 | Deletion when the registration is no longer used | Done | A generation's clients delete their registrations when it closes (`TestHookScanner`) |
| §7.1 | TLS 1.2 or later; plain HTTP only to loopback when configured | Done | `TestClientConfirmation`, `TestHookRegistrations` (`plain http`, `loopback no flag`); TLS 1.3 is negotiated where both sides offer it |
| §7.1 | HTTP/2 | Done | Negotiated by ALPN over TLS |
| §7.1 | HTTP/3 | Done (M14.1) | `hooks.http3: true` speaks HTTP/3 only, through quic-go (`TestClientHTTP3`) |

## Requests

| Section | Rule | Status | Evidence |
|---|---|---|---|
| §5.1 | MTA-Hooks-Registration, MTA-Hooks-Request-Id (stable across retries), MTA-Hooks-Context (session ID) | Done | `TestClientInvoke`, `TestClientFailures`, `TestHookScanner` |
| §5.2 | stage, timestamp, timeoutMs always; action, decidedBy, response at inbound stages; others only when covered | Done | `TestClientInvoke`, `TestHookStages` |
| §5.2 | timeoutMs at most the registered value, reduced by the stage budget and by earlier attempts | Done | `hooks.timeout` bounds the whole invocation, retries included (`TestClientTimeout`) |
| §5.2 | traceId | Done (M14.2) | Null until a scanner with a grant sets it, then fixed; kept with the message and shown at every later stage. SwitchPost takes none from other MTAs and hands none on (§9.9): an identifier across MTAs comes from the scanner (`TestHookDataKept`, `TestOutboundHookData`) |
| §5.3 | Session: id, startedAt, client ip, port and ehlo, server name, ip and port, tls version and cipher, auth login and method | Done | `TestHookStages` |
| §5.3 | ptr, activeConnections, proxy, counters, peerCertificate | Done (M14.2) | The PTR name is looked up only for a subscription that is shown it, once per client, by the resolver of `dns` checks, and prefers a name that resolves back (`TestReverseOf`); proxy names proxy-v1, proxy-v2 or xclient with what it replaced; counters are those SwitchPost maintains: commands, errors, invalidCommands, rsets, transactions, messagesAccepted, messagesRejected and firstCommandDelayMs (`TestHookSession`). asn and country are null: SwitchPost has no source for them (§5.2) |
| §5.3 | Implicit TLS: connect after the handshake | Deviation | The connect list runs before the handshake, so that a refused client costs none, and `tls` is null at connect on an implicit TLS listener; a `hooks.tls` filter on a connect subscription is refused at load |
| §5.4 | Envelope from and to; RCPTs in order with status, including rejected and deferred ones; the current one `pending` | Done | `TestHookStages` |
| §5.4 | ESMTP parameters, expansion, the reply of each recipient | Done (M14.2) | xtext in ENVID, AUTH and ORCPT decoded; expansion after alias expansion and rewriting (`TestHookSession`). Changes of parameters are not granted (§2.3) |
| §5.5 | `message.headers` in raw form and `message.size` | Done | `TestHookStages` |
| §5.5 | Other Email properties, body parts, `rawMessage` | Done at data (M14.2) | `internal/mailobj`: the Email object of RFC 8621 §4.1 with `blob` as Bytes, built only as far as the subscription reads or changes it; `header:` forms are no defined members and not offered (`TestObject`, `FuzzParse`) |
| §5.5 | Changes of `bodyValues`, `bodyStructure` and `rawMessage` | Done at data (M14.2) | What a patch leaves alone keeps its octets, transfer encoding included; new texts are UTF-8 in 7bit or quoted-printable, new blobs base64; later entries, Milters included, see the result (`TestChangeText`, `TestChangeStructure`, `TestHookContent`) |
| §5.6, §5.7 | senderAuth, queue | Done (M14.2), senderAuth in part | `queue.id` at data is the ID the client is told and the outbound stages show. senderAuth has iprev; spf, dkim, dkim2 and dmarc are null, not evaluated before the data stage (`TestHookSession`, `TestReverseOf`) |
| §5.8 | ext: copied into each transaction, kept with the message, there at route, transmit, delivery and dsn | Done (M14.2) | `TestHookStages`, `TestHookDataKept`, `TestOutboundHookData`; both stores (`testHookData`), at most 16 KiB with the identifier, beyond which the patch is invalid. Attempts that run at the same time join their changes by namespace |
| §5.10 | capabilities at ehlo | Done (M14.1) | Sent with the offer the hello would get; what a scanner withholds is neither announced nor served until the next hello, a lower SIZE holds for MAIL and the content, and without SIZE MAIL takes no such parameter (`TestWithhold`, `TestHookCapabilities`) |

## Responses and validation

| Section | Rule | Status | Evidence |
|---|---|---|---|
| §6.1 | 200 with a JSON Patch or 204 | Done | `TestClientFailures` |
| §6.2 | Patch applies to the MTA's copy all or nothing; a failed test fails it | Done | `TestPatchRFC6902`, `TestPatchFailures` |
| §6.2 | test, copy and move read only visible properties | Done | `TestCheck` (`test unseen`, `copy unseen`) |
| §6.2 | Every change covered by a grant with values and max | Done | `TestCheck` |
| §6.2 | stage, timestamp, timeoutMs, decidedBy unchangeable; traceId only while null | Done | `TestCheck` |
| §6.2 | Types and protocol validity of the result | Done | `TestCheck` (response, headers, ext, recipients) |
| §6.3 | Action ordering and relax | Done | `TestCheck` (`relax missing`, `relax granted`) |
| §6.3 | Initial action that a scanner may relax | Done for a quarantine (M14.1), Deviation for refusals | A scanner sees a quarantine set before it, by a rule or another scanner, with its label. With `relax` it may lift any; without, it may only move its own chain's to a discard, and an operator's hold stays. A refusal ends the list before the scanner is reached (ARCHITECTURE section 3), so there is none to relax (`TestHookRelax`) |
| §6.4 | accept, reject and disconnect at connect, ehlo, rcpt and data | Done | `TestHookStages` |
| §6.4 | reject at connect is permanent | Done | `hookAction` |
| §6.4 | quarantine and discard | Done | `TestHookHold`, `TestHookRcptAction`: quarantine at mail, rcpt and data holds the message, discard at mail and data accepts and drops it and at rcpt ends the one recipient with 250 and without a report, where the grant names the action; an unconfined `/action` grant that receives them makes the patch invalid. Both count at rcpt only once the RCPT is accepted |
| §6.4 | /response and delayMs | Done (M14.2) | The scanner's code, enhanced code and text are sent where they suit the action and are one line of at most 400 printable ASCII characters, without a reject footer; otherwise SwitchPost's own reply. Soft bounce still turns a 5xx into a 4xx (`TestScannerReply`, `TestHookStages`). The delay is honored up to the `max` of an exact `/response/delayMs` grant, which every grant covering the delay requires (at most 60 s) |
| §6.4 | mail stage with accept, reject and disconnect | Done | `smtpd.mail_from_rules` with `smtpd.mta_hook_ref` (`TestHookMailStage`, `TestMailHook`); extension data written at mail belongs to the transaction; an envelope sender filter is known there, a recipient filter is refused |
| §6.4 | mail stage and Canonical | Deviation | The scanner decides the sender the client sent; the canonical form is checked again by the static and Lua rules only, so the scanner is not asked twice (`TestMailLuaPermitKeepsHooks`). A Lua permit never skips a later hook entry |
| §6.5 | Recipients never removed; added only at data as accepted; data may discard | Done (M3.4 WP-9c, M13.2) | Recipients appended with status accepted, an address and no parameters are added; the changed envelope is resolved again like a Lua change, and a later entry sees it. A grant on `/envelope/to/*/status` with the value `discarded` lets a scanner discard an accepted recipient without a report; it stays in the list with that status. Every other change of an existing recipient's status, and an appended recipient with parameters or a response, makes the result invalid (`TestHookEnvelopeChanges`, `TestHookRecipientDiscard`) |
| §6.5 | Reverse-path and recipient addresses changed at mail, rcpt and data | Done (M14.2) | Grants on `/envelope/from/address`, `/envelope/to/*` and `/envelope/to/*/address`. A changed recipient keeps its place, its originalRecipient and what its sender asked to be told; it is queued with the path of its RCPT, as a canonical address is, so its reports and the parameters for the next hop stay those of the RCPT. At rcpt the change counts once the RCPT is accepted, and later scanners and their filters see it at once (`TestHookChangesCarryOn`). All changes are resolved at the end of the message by the static sender, relay and recipient rules, aliases and the directory; a refusal defers. The received reverse-path stays the report target. Entries before data other than hooks see the address the client gave. Parameters are not granted (§2.3) (`TestHookAddressChange`) |
| §6.5 | Header changes through `/message/headers`, untouched fields kept octet for octet | Done | `TestHookStages`, `TestHookScanner` |
| §6.5 | New or changed fields valid, ASCII, lines of at most 998 octets; received fields not judged again | Done | `TestCheck` (`header 8-bit added`, `header long line`, `received field kept`) |
| §6.5 | Header section over 1 MiB | Done | Refused with a permanent reply, so onFailure continue cannot skip the scanner (`TestHookOversizedHeader`) |
| §6.5 | Derived message properties unchangeable | Done | `TestCheck` (`subject derived`) |
| §6.9 | 401 and 403 credentials, 429 pause with Retry-After (60 s without one), 5xx retried | Done | `TestClientFailures`, `TestClientRateLimit` |
| §6.2 | An invalid patch is logged with its request identifier | Done | `invalid_patch (request …)`, never the patch or scanner text |

## Failures and chains

| Section | Rule | Status | Evidence |
|---|---|---|---|
| §7.2 | Retries after a network error or 5xx with jittered back-off within timeoutMs | Done | `TestClientFailures` (`retry 5xx`, `retries exhausted`) |
| §7.3 | onFailure continue and tempfail; an invalid patch is a failure | Done | `TestHookFailures` |
| §7.3 | Stop calling a scanner that keeps failing | Done (M14.1) | `hooks.max_failures` (5) failed invocations in a row, invalid patches included, pause it for `hooks.failure_pause` (30s); onFailure applies meanwhile, and one more failure after the pause pauses it again (`TestClientLimitAndPause`) |
| Load | A subscribed inbound stage must be named by the matching list | Done | `TestHookRegistrations` (`stage not called`): otherwise the scanner would never be asked |
| §7.3 | tempfail answers 421 4.3.0 at connect and ehlo, 451 4.3.0 otherwise | Done (M14.2) | `TestHookFailures` |
| §2.4 | Chains: each scanner sees the changes of the previous ones | Done | Hook and Milter entries in one list see the pending header section of earlier entries, so a Milter's index-based change addresses the field it saw (`TestHookThenMilter`); the body a later entry sees is the one earlier entries left (`TestHookContent`) |
| §9.7 | Well-formed MIME after a body change | Done (M14.2) | `TestChangeRefused`, `TestCheckRaw`; a structure that was broken before and stayed is not judged |
| §3, §9.3 | maxMessageSize of the discovery document | Done (M14.1) | A larger message is not sent and counts as a failure of the scanner; `hooks.max_message_bytes` (25 MiB) is the own limit, `hooks.working_set_bytes` bounds the memory of all requests (`TestClientLimitAndPause`, `TestHookContent`) |
| §9.7 | Header injection refused | Done | `TestCheck` (`header injection`, `header bad name`) |
| Observation | An observed hook entry changes nothing | Done | `TestHookFailures` (`observed rejected`) |

## Outbound stages (WP-7a)

Code: `internal/deliver/hooks.go` (chain, requests, results), `internal/hookhost` (registrations shared with receive), `internal/hooks/validate.go` (`checkOutbound`), `internal/config/validate_hooks.go` (`validateOutboundSub`, `validateOutboundHooks`), the queue stores (`OutcomeDiscarded`, `Result.NotBefore`, `hook.skipped`). Tests: `TestOutboundHookStages`, `TestOutboundHookTempfail`, `TestOutboundHookUncertainHidden` in deliver, `TestCheckOutbound` in hooks, `TestOutboundHooks` in config, and the store contract cases `a hook's discard and next attempt time` and `a transaction a hook skipped is no attempt`.

| Section | Rule | Status | Evidence |
|---|---|---|---|
| §2.3 | route before the connection, transmit for the final envelope of one transaction, delivery after it | Done | `TestOutboundHookStages` |
| §2.4 | Ordered chain; each registration sees the changes of the previous ones | Done | `smtp.outbound_hooks` orders the registrations; deliver opens them at start (restart to change) |
| §2.5 | A recipient that left accepted or deferred is not offered again in the attempt | Done | `TestOutboundHookStages` (transmit and RCPT see only the rest) |
| §4.1 | First matching subscription per registration: per recipient at route and delivery, per transaction at transmit | Done | `stageHooks`, `TestOutboundHookStages` |
| §4.1.1 | Envelope filter conditions at outbound stages; session conditions refused | Done | `TestOutboundHooks` (`session filter`) |
| §5.2 | timeoutMs, stage, timestamp; MTA-Hooks-Context is the queue ID | Done | `TestOutboundHookStages` |
| §5.4 | Recipients with address, status, decidedBy, response (code and enhanced code only), originalRecipient, attempts, route name | Done | `TestOutboundHookStages` |
| §5.4 | ESMTP parameters, lastAttempt, nextAttemptAt and nextDsnAt before a change | Done (M14.2) | From the lease; lastAttempt has time, host, address, port, source address and TLS version, cipher and policy type from the recorded evidence, at delivery those of this attempt, for a recipient that took part in it (`TestOwnAttempt`). The peer's certificate is not kept, so it is null. nextAttemptAt before delivery is this attempt's time; nextDsnAt is null until a time is recorded (`TestOutboundHookData`) |
| §5.4 | Peer reply text in `response.message` | Deviation | Always empty: peer text never reaches a scanner (POLICY "Trust and scope") |
| §5.7 | queue id and expiresAt | Done | `TestOutboundHookStages`; expiresAt is null while a recipient is held |
| §6.5, Table 5 | Status transitions per stage; 4xx with deferred, 5xx with failed; delivery may discard a failure | Done | `TestCheckOutbound` |
| §6.5 | nextAttemptAt at route and delivery while deferred; the queue schedules it, capped by the lifetime | Done | `TestCheckOutbound`, `TestOutboundHookStages`, store contract; at least `queue.retry` initial interval away, so a scanner cannot drive a tight retry loop |
| §6.5 | A deferral a scanner decides at route counts as an attempt | Decision | A scanner that always defers stays bounded by the attempt cap as well as the lifetime, and the final report carries its 4xx; a rate-limiting scanner therefore ends in a bounce after the cap. Only a tempfail skip is no attempt |
| §6.5 | discarded: final without a report | Done | `OutcomeDiscarded` maps to failed without `ReportPending`; the grant must name `discarded` explicitly (`TestOutboundHooks`, `status default`) |
| §6.5, §6.6 | route name | Done (M3.4 WP-9a) | `/envelope/to/*/route/name` in a route-only subscription with the permitted routes as values, placed in `smtp.route_selection`; only for an unbound recipient no earlier entry decided, else the whole patch is invalid; the choice is bound for good (`TestRouteSelectionHook`, storetest "route selection binds a recipient to its route") |
| §6.6 | nextHop, port, mxLookup, sourceIp, tls | Done (M14.3) | Grants below `/envelope/to/*/route` in a route-only subscription of a registration in `smtp.route_selection`; nextHop and sourceIp need `hooks.values`. Null inherits from the named route, no name from the recipient's own. The choice binds with the route for good (`testRouteOverride`, both stores) and recipients with different ones never share a transaction. A chosen hop is resolved and guarded like a mail exchanger: never this instance, public addresses only or those of the route's `routing.allowed_networks`; it gets no login and no origin of the message, so routes with either refuse it, as do final, LMTP, gRPC and srsmail routes. `tls` below the route's own needs `hooks.relax`, then also leaves out DANE and MTA-STS, and never applies to a REQUIRETLS message. Its outcomes do not count for the route's outage control (`TestDirectRoute`, `TestOverridden`, `TestDirectRouteGrants`) |
| §6.5 | nextDsnAt at route and delivery while deferred | Done (M3.5 WP-7a) | Grant `/envelope/to/*/nextDsnAt` in a route or delivery subscription, refused with transmit. The queue keeps it per recipient as the due time of a delay notice not yet recorded. The time may be earlier or later than `dsn.after` and never changes the lifetime. A later deferral without a time keeps it, and a recorded notice ignores it. A time alone, for a recipient already deferred, is no decision: the attempt and its own result stand. A stored time cannot be withdrawn; a later scanner can only set another one. Every change is logged with `next_dsn_at` (`TestOutboundHooks`, `TestOutboundHookStages`, `TestResultsDelayAt`, store contract "a hook reschedules a delay notice") |
| §6.6, §6.7 | dsn stage | Done (M3.5 WP-7b) | A report the queue manager generated passes the dsn stage alone, before each attempt, matched and reconciled as a whole; route, transmit and delivery never see it. An administrative double-bounce alert is no report here and passes the ordinary stages (`TestWireLeaseReport`). `queue.id` names the reported original and `expiresAt` is null; the report's own queue ID stays the request context. Each recipient is shown as accepted, and a grant in a dsn-only subscription may only discard one, which is final without a report. Under tempfail a failing scanner holds the report back without counting an attempt (`TestOutboundHookDSN`, `TestHookStateReport`, `TestOutboundHooks`) |
| §5.5, §6.7 | The message at transmit and dsn, content changes | Done (M14.2) | A stage that a registration looks into the message at runs once the copy is there, after Lua `outbound.transmit` and before DKIM2 signing and the delivery header fields; a change belongs to this copy alone, on srsmail routes too. Properties, grants, limits and memory as at data; a copy srsmail prepared cannot be changed (`TestOutboundHookContent`) |
| §7.3 | tempfail at route or transmit keeps the recipients deferred without counting an attempt; failure at delivery loses the changes | Done | `TestOutboundHookTempfail`, store contract (`hook.skipped`, which keeps the last reply); the failure count still lengthens the retry delay; the lifetime ends repeated skips |
| §7.3 | An invalid patch is a failure | Done | Under `continue` the mail goes on unchanged; under `tempfail` at route or transmit the recipients are skipped; at delivery the transaction's outcomes stand |
| Automatic copies | Automatic blind copies are never shown to an outbound scanner and are sent and reported as without hooks | Done | `TestOutboundHookHiddenCopy`; receive hides them from inbound entries likewise, so no scanner can drop a compliance copy |
| Control suppression | An uncertain handoff is never shown at delivery, so no scanner can fail or discard it | Done | `TestOutboundHookUncertainHidden` |
| §6.5 | Every change is logged with registration and recipient | Done | `outbound hook changed recipient`; never patch or scanner text |
| Load | Inbound and outbound stages in separate registrations, checked per registration; every outbound registration listed in `smtp.outbound_hooks` | Done | `TestOutboundHooks` (`mixed`, `mixed registration`, `not listed`) |
| Least privilege | Each role receives only the registrations it calls and the TLS profiles its settings name | Done (M14.3) | `TestViewNarrowed` |
