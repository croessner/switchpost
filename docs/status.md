# SMTP replies, delivery reports and DNS

[Documentation](README.md) · [Queue and delivery status](../ARCHITECTURE.md#5-queue-retries-and-delivery-status)

The status catalog is mandatory. The keys and default texts below form an initial draft. The SMTP engine selects an entry by phase and outcome. The queue uses recipient state and ownership of delivery responsibility to determine whether a report is permitted. No state transition depends on diagnostic wording.

## Three distinct views

1. **Local reply.** The catalog defines a stable key, permitted phase, SMTP code, applicable Enhanced Status Code, fixed protocol fields, base text and next state. Only approved rejections may carry a footer.
2. **Observed reply.** For each outbound attempt, retain the peer, command, timestamp, all reply lines, original code and enhanced code actually received. The engine interprets the three-digit code in the context of the command. Flag missing or inconsistent enhanced codes. They override neither the primary class nor the original diagnostic.
3. **Delivery report.** The DSN describes the action ultimately taken for each recipient and its reason. Subsequent expiry may warrant a separate local status. The relay’s last reply remains identifiable as the underlying cause.

## Initial catalog

The ESC column gives the Enhanced Status Code when applicable to the session. A dash means no such prefix is sent. The examples follow [SMTP §§4.2 and 4.5](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2), [SMTP AUTH](https://www.rfc-editor.org/rfc/rfc4954.html), [STARTTLS](https://www.rfc-editor.org/rfc/rfc3207.html) and the [IANA registry](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml).

| Key and phase | SMTP | ESC | Default text or fixed field | Effect |
|---|---|---|---|---|
| session.ready before the dialog | 220 | – | mx.example.net ESMTP ready | Greeting with fixed hostname |
| hello.features at EHLO | 250 | – | Hostname and advertised extensions | Send capabilities over multiple lines |
| tls.begin after STARTTLS | 220 | 2.0.0 | Ready to start TLS | Start the TLS handshake immediately |
| tls.required before STARTTLS | 530 | 5.7.0 | Must issue a STARTTLS command first | A listener with `smtpd.tls_mode: starttls_required` answers every command but NOOP, EHLO, HELO, STARTTLS and QUIT before TLS ([RFC 3207 §4](https://www.rfc-editor.org/rfc/rfc3207.html#section-4)); octets pipelined after STARTTLS close the session without a handshake |
| auth.challenge at AUTH | 334 | – | Challenge payload only | Await the client response without logging payloads; for XOAUTH2 and OAUTHBEARER a refused token first gets a 334 with `{"status":"invalid_token"}` ([RFC 7628 §3.2.2](https://www.rfc-editor.org/rfc/rfc7628.html#section-3.2.2)), then auth.invalid |
| auth.ok | 235 | 2.7.0 | Authentication successful | Session authenticated with the account ID Nauthilus names; AUTH is no longer offered |
| tls.deferred at STARTTLS | 454 | 4.7.0 | TLS not available due to temporary reason | An `inbound.starttls` Lua binding refuses; the session continues in cleartext ([RFC 3207 §4](https://www.rfc-editor.org/rfc/rfc3207.html#section-4)) |
| auth.unavailable | 454 | 4.7.0 | Temporary authentication failure | No login, retry permitted: Nauthilus or the introspection endpoint unreachable, slow, refusing SwitchPost's service credential, or answering outside the contract |
| auth.invalid | 535 | 5.7.8 | Authentication credentials invalid | Login denied; also malformed or contradictory credentials (such as a PLAIN authzid for another identity on a listener without `smtpd.auth_proxy_accounts`), which are never sent to Nauthilus |
| auth.mechanism at AUTH | 504 | 5.5.4 | Unrecognized authentication type | Mechanism unknown or not offered to this session; never sent to Nauthilus |
| auth.cancelled at AUTH | 501 | 5.0.0 | Authentication canceled | The client answered a challenge with `*` ([RFC 4954 §4](https://www.rfc-editor.org/rfc/rfc4954.html#section-4)) |
| auth.encoding at AUTH | 501 | 5.5.2 | Invalid base64 data | A response that is not strict base64 |
| auth.required at MAIL | 530 | 5.7.0 | Authentication required | A submission listener before a successful AUTH, unless a relay permit names the client certificate ([RFC 6409 §4.3](https://www.rfc-editor.org/rfc/rfc6409.html#section-4.3)) |
| mail.ok at MAIL | 250 | 2.1.0 | Sender OK | Envelope opened |
| rcpt.ok at RCPT | 250 | 2.1.5 | Recipient OK | Record only this recipient |
| rcpt.unknown (reason) | 550 | 5.1.1 | No such mailbox | Reject only this recipient; the default disclosure `generic` answers `550 5.0.0 Recipient unavailable`, and `smtpd.reject_policy` may make it `450 4.0.0` (see below) |
| rcpt.relay_denied | 550 | 5.7.1 | Relaying denied | Relaying prohibited: a relay rule rejects, or none matches and `smtpd.relay_default` applies |
| rcpt.relay_deferred at RCPT | 451 | 4.7.1 | Relaying temporarily refused | A relay rule with `smtpd.action: defer` |
| rcpt.no_route at RCPT | 451 | 4.4.0 | No route for this recipient | A permitted external recipient without an effective relay host; the load rule prevents it, so this is a guard |
| mail.sender_denied at MAIL | 553 | 5.7.1 | Sender address not permitted | An enforced MAIL FROM rule rejects, `smtpd.mail_from_default: reject` applies, `sender_login` finds no mapping of the sender to the session's account, or `unlisted_sender` (M5.3) finds the sender in neither the alias nor the recipients map |
| mail.sender_deferred at MAIL | 451 | 4.7.1 | Sender check unavailable, try again later | An enforced rule or access map defers, a lookup or `unknown_sender_domain` question fails, or `sender_login` has no account to compare |
| mail.unknown_domain at MAIL | 451 or 550 | 4.0.0 or 5.1.8 | Sender domain not found | `unknown_sender_domain` (M5): the sender domain does not exist, has a Null MX, or neither MX nor an address; temporary unless `smtpd.reject_policy` says permanent |
| rcpt.lookup_unavailable | 451 | 4.3.0 | Recipient lookup unavailable | Resubmit later: the recipient directory or an access map in `smtpd.rcpt_rules` failed, timed out or answered an empty or invalid value, or a DNS check had no conclusive answer |
| rcpt.unknown_domain at RCPT | 450 or 550 | 4.0.0 or 5.1.2 | Recipient domain not found | `unknown_recipient_domain` (M5): the domain does not exist, has a Null MX, or neither MX nor an address; temporary unless `smtpd.reject_policy` says permanent |
| helo.unknown_domain at RCPT | 450 or 550 | 4.0.0 or 5.7.1 | Helo name not found in DNS | `unknown_helo_hostname` (M5): the HELO name has neither an address nor MX records |
| connect.unknown_client at RCPT | 450 or 550 | 4.0.0 or 5.7.1 | Client host name not found in DNS | `unknown_reverse_client_hostname` (M5): the client address has no PTR record |
| rcpt.denied at RCPT | 550 | 5.7.1 | Recipient address rejected | An enforced RCPT rule or access map rejects, or `smtpd.rcpt_default: reject` applies; the access map text never reaches the reply |
| rcpt.deferred at RCPT | 450 | 4.7.1 | Recipient temporarily refused, try again later | An enforced RCPT rule or access map defers |
| connect.denied at connect | 554 | 5.7.1 | Service refused | An enforced `smtpd.connect_rules` entry or `smtpd.connect_default: reject`; the session ends after the greeting reply ([RFC 5321 §3.1](https://www.rfc-editor.org/rfc/rfc5321.html#section-3.1)) |
| connect.deferred at connect, hello.deferred at HELO or EHLO | 421 | 4.7.0 | Service not available, closing connection | An enforced connect or hello entry defers or fails; the connection closes |
| hello.denied at HELO or EHLO | 550 | 5.7.1 | Hello rejected | An enforced `smtpd.helo_rules` entry rejects |
| data.denied at DATA or BDAT | 554 | 5.7.1 | Transaction refused | An enforced `smtpd.before_data_rules` entry rejects |
| data.deferred at DATA or BDAT, message.deferred and header.deferred after content | 451 | 4.7.1 | Transaction deferred, try again later | The DKIM2 daemon's verification answers tempfail, fails or is busy, or an enforced before-data, end-of-headers Lua, `inbound.body_chunk`, end-of-message or `cleanup.before_queue_rules` entry defers or fails; nothing is published |
| message.denied and header.denied after content | 550 | 5.7.1 | Message refused | The DKIM2 daemon's verification rejects (`dkim2.verify`), or an enforced `smtpd.end_of_message_rules` entry, `smtpd.end_of_headers_rules` Lua entry, `inbound.body_chunk` call or `cleanup.before_queue_rules` entry rejects; cleanup refuses only after a durable abort, so nothing is published |
| data.continue before content | 354 | – | `End data with <CRLF>.<CRLF>` | Read content without assuming responsibility yet |
| data.committed after commit | 250 | 2.0.0 | Queued as {queue_id} | Responsibility assumed |
| data.storage_full before commit | 452 | 4.3.1 | Insufficient system storage | Reject temporarily; also when a staged message would exceed `cleanup.staging.max_bytes` |
| message.too_large | 552 | 5.3.4 | Message too large | Size limit exceeded, at MAIL with SIZE or after the content |
| command.sequence | 503 | 5.5.1 | Bad sequence of commands | Invalid state transition |
| session.unavailable | 421 | 4.3.2 | Service not available | Close connection |
| session.quit | 221 | 2.0.0 | mx.example.net closing connection | End gracefully |
| command.ok at RSET and NOOP | 250 | 2.0.0 | OK | No state change beyond RSET's reset |
| verify.unsupported at VRFY | 252 | 2.1.5 | Cannot VRFY user, but will accept message and attempt delivery | Never disclose whether an address exists |
| help at HELP | 214 | 2.0.0 | List of supported commands | Informational |
| command.unknown | 500 | 5.5.2 | Command unrecognized | Includes LHLO over SMTP and HELO or EHLO over LMTP |
| command.too_long | 500 | 5.5.2 | Line too long | Sent after the over-long line was consumed to its end |
| command.syntax | 501 | 5.5.4 | Syntax error in parameters | Invalid argument, parameter value or hello name |
| mail.syntax | 501 | 5.1.7 | Bad sender address syntax | Reject this MAIL |
| rcpt.syntax | 501 | 5.1.3 | Bad recipient address syntax | Reject only this recipient |
| command.not_implemented | 502 | 5.5.1 | Command not implemented | Command known but not offered, such as EXPN or an unadvertised STARTTLS or AUTH |
| parameter.unknown | 555 | 5.5.4 | Parameter not recognized | MAIL or RCPT parameter that is not advertised |
| address.non_ascii | 553 | 5.6.7 | Non-ASCII address not permitted | 8-bit address without SMTPUTF8 |
| rcpt.too_many | 452 | 4.5.3 | Too many recipients | Recipient limit reached ([RFC 5321 §4.5.3.1.10](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1.10)), or the error budget ran out in a transaction that already has recipients; charges no budget, so the accepted part can be sent; more than 1000 such RCPTs in one transaction close the session with session.limit |
| data.malformed after content | 554 | 5.6.0 | Message content malformed | Bare CR or LF or an over-long line; nothing is published |
| data.unavailable at DATA or after content | 451 | 4.3.0 | Message not accepted, try again later | Cleanup or the queue unavailable before the end of content, or a durable abort after it; nothing is published. An unknown outcome after the end of content closes the connection without a reply |
| data.header_too_large after content | 552 | 5.3.4 | Header section too large | The header section exceeds `smtpd.max_header_bytes` (default 1 MiB) or `smtpd.max_header_fields` (default 5000); nothing is published |
| data.too_many_hops after content | 554 | 5.4.6 | Too many hops | More outer `Received` fields than `smtpd.max_received_headers` (default 100), RFC 5321 §6.3; nothing is published, and soft bounce keeps it permanent |
| data.structure_limit after content | 554 | 5.6.0 | Message structure exceeds a limit | More MIME levels, parts or boundary octets than `smtpd.max_mime_depth`, `smtpd.max_mime_parts` and `smtpd.max_mime_boundary_bytes` allow; nothing is published, and soft bounce keeps it permanent (M10.3) |
| data.unverifiable after content | 552 | 5.3.4 | Message too large to verify | A message no account submitted exceeds `dkim2.message_bytes` while `dkim2.verify` is on; refused unverified, nothing is published; soft bounce answers 451 4.7.0 (M3.5 WP-7c3) |
| rcpt.postmaster_unrouted at RCPT | 451 | 4.3.0 | Recipient lookup unavailable | The bare `<Postmaster>` target is not at a served domain (configuration gap); same reply as rcpt.lookup_unavailable |
| session.timeout | 421 | 4.4.2 | Timeout, closing connection | Command, DATA or session deadline expired |
| session.limit | 421 | 4.7.0 | Too many errors or commands, closing connection | Error, non-progress or message budget exhausted; after a DATA outcome, at the next command; AUTH after `smtpd.authentication.smtpd.max_attempts_per_session` checks (default 3), without another check |

The outbound client records local refusals with the same reply shape, marked as local, so a report never attributes them to the peer:

| Key | SMTP | ESC | Default text | Effect |
|---|---|---|---|---|
| client.too_large | 552 | 5.3.4 | Message size exceeds the peer's fixed maximum | Not sent ([RFC 1870 §6](https://www.rfc-editor.org/rfc/rfc1870.html#section-6)); permanent |
| client.content | 554 | 5.6.0 | Content cannot be sent | Stored content has a bare LF or CR or lacks the final CRLF; found before the handoff-risk marker, no terminator is sent; permanent |
| client.eight_bit | 554 | 5.6.3 | 8-bit content and the peer lacks 8BITMIME | No downgrade ([RFC 6152](https://www.rfc-editor.org/rfc/rfc6152.html)); permanent |
| client.utf8_address | 553 | 5.6.7 | Non-ASCII address and the peer lacks SMTPUTF8 | A message with SMTPUTF8 to a peer without it: a path with a non-ASCII local part is not sent; a recipient's affects only that recipient, the sender's every recipient. An ASCII local part goes with its domain as an A-label ([RFC 6531 §3.2](https://www.rfc-editor.org/rfc/rfc6531.html#section-3.2)); permanent (M3.6 WP-3b) |
| client.utf8_header | 554 | 5.6.9 | UTF-8 header and the peer lacks SMTPUTF8 | A message with SMTPUTF8 whose stored header section has non-ASCII octets ([RFC 6532](https://www.rfc-editor.org/rfc/rfc6532.html)); not sent to a peer without SMTPUTF8, no downgrade; permanent (M3.6 WP-3b) |
| limits.recipients | 452 | 4.5.3 | Over the peer's recipient limit for one transaction | Left out by the peer's LIMITS RCPTMAX or RCPTDOMAINMAX ([RFC 9422](https://www.rfc-editor.org/rfc/rfc9422.html)); not sent, no attempt; due at once, or after the initial interval when the transaction made no progress (M3.6 WP-3a) |
| client.address | 553 | 5.1.3 | Address cannot be sent | A stored address fails the encoder; a recipient address affects only that recipient, the sender address every recipient |
| dkim2.too_large | 554 | 5.3.4 | Message too large to be signed | The DKIM2 daemon refused the submitted copy with HTTP 413; nothing is sent; permanent (M3.5 WP-7c2) |
| dkim2.unavailable | — | — | — | The DKIM2 daemon failed or answered outside its contract, or the instance has no daemon for a copy the queue marked; deferred before any connection |
| dkim2.refused | — | — | — | The daemon answered reject or tempfail, for example because its self-check found no published key; deferred before any connection |
| dkim2.revise_refused | 550 | 5.7.1 | — | The daemon refused to revise a forwarded copy of a DKIM2-signed message (reject or permerror); the copy fails before any connection instead of passing a failed verification on |
| dkim2.rejected | — | — | — | The daemon refused the request itself (HTTP 4xx other than 408 and 413), for example a wrong capability; a configuration fault, logged as an error and deferred before any connection |
| dkim2.busy | — | — | — | No room in `dkim2.working_set_bytes` within 30 seconds; deferred before the content is fetched, so the worker is free |
| dkim2.one_recipient | — | — | — | A signed lease with more than one recipient, which only an older queue sends; the others are deferred so that `rt=` names no one else |

A 3xx reply does not complete delivery. Under [RFC 2034 §4](https://www.rfc-editor.org/rfc/rfc2034.html#section-4), with ENHANCEDSTATUSCODES, 2xx, 4xx and 5xx lines carry a matching enhanced code except for the greeting and replies to HELO/EHLO. Use the same enhanced code on every line of a multiline reply. Omit it for 334 and 354. An empty AUTH challenge consists of 334, a space and CRLF. BDAT receives no 354. With CHUNKING, acknowledging an intermediate chunk does not confirm completion of BDAT LAST. See [RFC 3030 §2](https://www.rfc-editor.org/rfc/rfc3030.html#section-2).

## Lua reply keys

A Lua binding never returns SMTP text or a code ([architecture](../ARCHITECTURE.md#return-types)). A `reject` or `defer` result names a `reply_key` that the binding lists in `lua.reply_keys` and that is registered for its stage and action; SwitchPost then answers with the catalog reply above. Any other key, a permanent key with `defer` or a temporary key with `reject` makes the result invalid, so the binding's `lua.on_error` applies. The configuration refuses a binding that lists a key of another stage, or that grants `reject` or `defer` without a matching key.

| Stage | `reject` | `defer` |
|---|---|---|
| `inbound.connect` | connect.denied | connect.deferred |
| `inbound.helo` | hello.denied | hello.deferred |
| `inbound.starttls` | – | tls.deferred |
| `inbound.auth` | auth.invalid | auth.unavailable |
| `inbound.mail_from` | mail.sender_denied | mail.sender_deferred |
| `inbound.relay` | rcpt.relay_denied | rcpt.relay_deferred |
| `inbound.rcpt` | rcpt.denied | rcpt.deferred, rcpt.lookup_unavailable |
| `inbound.end_of_headers` | header.denied | header.deferred |
| `inbound.before_data` | data.denied | data.deferred |
| `inbound.body_chunk` | message.denied | message.deferred |
| `inbound.end_of_message` | message.denied | message.deferred |
| `cleanup.before_queue` | message.denied | message.deferred |

Notice and Narrow callbacks never refuse and have no keys. The other registry stages have no keys in this build, because their bindings are refused at load (M3.3 WP-6, [coverage](developers/lua-v1.md)).

## Rejection disposition by reason

**Required.** Operators can select temporary or permanent rejection per instance for explicitly approved reasons. The catalog table shows base replies before adjusting external detail. The catalog must provide a valid reply pair for the phase. The mapping depends on when a reply is permitted. Postfix comparison values do not require sending the same code immediately. Neither arbitrary numeric codes nor acceptance may be selected.

Only reliable confirmation that a local mailbox does not exist yields `rcpt.unknown`. Timeouts, outages and invalid answers yield `rcpt.lookup_unavailable` and always remain temporary. An unknown domain is a separate reason. The [architecture](../ARCHITECTURE.md#rejection-policy-by-reason) explains the Postfix comparison and illustrates the proposed syntax with `smtpd.reject_policy`, `smtpd.reply_key` and `smtpd.disposition`.

Determine the cause first, then apply the catalog default or permitted per-reason setting. Next, `core.soft_bounce` always takes precedence over permanent policy rejection. Only then select the footer by the original key. Log the original reason, catalog decision, diagnostic, effective override, soft-bounce effect and final result separately.

This table applies only when a check is active and the rejection reason is established. It enables no checks. The linked Postfix values are for comparison. A DNSBL match requires a positive listing. A technical error establishes neither a match nor an unknown destination.

| Reason when check is enabled | Proposed key | Postfix comparison | SwitchPost default | Configurable |
|---|---|---|---|---|
| Unknown client name in DNS | `connect.unknown_client` | [450](https://www.postfix.org/postconf.5.html#unknown_client_reject_code) | temporary | Yes |
| Unknown HELO name in DNS | `helo.unknown_domain` | [450](https://www.postfix.org/postconf.5.html#unknown_hostname_reject_code) | temporary | Yes |
| Unknown sender domain | `mail.unknown_domain` | [450](https://www.postfix.org/postconf.5.html#unknown_address_reject_code) | temporary | Yes |
| Unknown recipient domain | `rcpt.unknown_domain` | [450](https://www.postfix.org/postconf.5.html#unknown_address_reject_code) | temporary | Yes |
| Unknown local mailbox | `rcpt.unknown` | [550](https://www.postfix.org/postconf.5.html#unknown_local_recipient_reject_code) | permanent | Yes |
| Unknown relay recipient | `rcpt.unknown_relay_recipient` | [550](https://www.postfix.org/postconf.5.html#unknown_relay_recipient_reject_code) | permanent | Yes |
| Unknown virtual alias | `rcpt.unknown_virtual_alias` | [550](https://www.postfix.org/postconf.5.html#unknown_virtual_alias_reject_code) | permanent | Yes |
| Unknown virtual mailbox | `rcpt.unknown_virtual_mailbox` | [550](https://www.postfix.org/postconf.5.html#unknown_virtual_mailbox_reject_code) | permanent | Yes |
| DNSBL match | `connect.dnsbl_listed` | [554](https://www.postfix.org/postconf.5.html#maps_rbl_reject_code) | permanent | Yes |
| Relaying denied | `rcpt.relay_denied` | [554](https://www.postfix.org/postconf.5.html#relay_domains_reject_code) | permanent | Yes |
| Invalid HELO syntax | `helo.invalid_syntax` | [501](https://www.postfix.org/postconf.5.html#invalid_hostname_reject_code) | 501 permanent | No |
| DNS or directory outage | At RCPT, e.g. `rcpt.lookup_unavailable` | — | temporary | No |

**Confirmed RCPT pairs.** For all four unknown recipient types, replies disclosing the reason use temporary `450 4.0.0` and permanent `550 5.1.1`. Unknown recipient domains use `450 4.0.0` and `550 5.1.2`. Relay denial uses `450 4.7.0` and `550 5.7.1`. Both dispositions deny relaying. RCPT lookup failure remains `451 4.3.0`. Emit enhanced codes only when applicable to the session.

**Implemented (M10.2):** all of them; a listing comes from `smtpd.use: dnsbl`, the recipient reasons from `smtpd.recipient_class`.

**Reply timing.** Record client and HELO DNS findings and DNSBL matches at check time. By default, apply the resulting restriction to each affected RCPT while its context remains valid. Reestablish the HELO context after STARTTLS. A client IP mismatch alone never justifies HELO rejection. DNS failure remains temporary.

| Confirmed finding | Reply phase | Temporary | Permanent |
|---|---|---|---|
| Unknown client or HELO name in DNS | RCPT | `450 4.0.0` | `550 5.7.1` |
| Positive DNSBL match | RCPT | `450 4.7.0` | `550 5.7.1` |
| Unknown sender domain | MAIL | `451 4.0.0` | `550 5.1.8` |

## Detail disclosed to the submitting peer

**All three modes are confirmed per instance.** Public MX instances default to `generic`. The configured service role determines the default, never the freely chosen instance name. The submission example explicitly selects `reason`. Only explicit selection enables `address`. The [proposed syntax and sample replies](../ARCHITECTURE.md#disclosure-to-the-submitting-peer) use `smtpd.unknown_recipient_reply` for the four confirmed unknown recipient types. Render the effective class only after soft bounce. Keep the actual reason in the operational log. Never disclose internal addresses, alias targets, table names or lookup data. Technical failures, unknown domains and relay denials remain distinct cases. Even a generic reply cannot prevent address enumeration based on 250 versus 550.

- `generic` returns `550 5.0.0 Recipient unavailable` or `450 4.0.0 Recipient unavailable`. Omit all footers so neither specific nor general footers reveal differences.
- `reason` returns `550 5.1.1 No such mailbox` or `450 4.0.0 No such mailbox` without an address.
- `address` adds only the address supplied by the peer in the current RCPT TO before any rewriting. Never use ORCPT, headers, other commands or directory data. Omit the address if rendering is unsafe, the character set is unsuitable or the result is too long.

## Safe text customization

An instance can use [`smtpd.reject_footers`](../ARCHITECTURE.md#smtp-reject-footers-and-soft-bounce) to append exactly one footer to an explicitly approved local 4xx or 5xx reply. Where the disclosure mode permits a footer, the exact catalog key in `smtpd.reply_key` takes precedence over `"*"` regardless of list position. With no match, leave the reply unchanged. `smtpd.text` contains only the footer. SwitchPost controls the base text, codes, separators and fixed protocol fields. Leave greetings, successes, EHLO capabilities, AUTH challenges and intermediate replies untouched. Hook replies remain subject to the permissions and checks in section 6 of the architecture. Never forward a remote diagnostic to another client unchecked.

**Soft bounce.** Each instance defaults to `core.soft_bounce: false`. When enabled, SwitchPost centrally treats permanent rejections as temporary failures. The catalog key remains stable for footer selection. Retain the original decision, codes and diagnostic separately from the effective reply. The engine matches the enhanced status class to the SMTP code. A local permanent policy refusal at MAIL, at the DATA command or at end of DATA then yields `451 4.7.0`. At RCPT it yields 450 and keeps the enhanced subject and detail, such as `450 4.7.1` for a rule's refusal. The two keys with a configurable pair use its temporary half: `450 4.0.0` for `rcpt.unknown` and `450 4.7.0` for `rcpt.relay_denied`. A refused login counts as a permanent rejection: it yields `454 4.7.0`, after the OAuth error exchange where the mechanism has one. `530` for a required AUTH or STARTTLS stays, because RFC 4954 and RFC 3207 define no temporary reply for it. A temporary AUTH failure yields `454 4.7.0`. Early service refusal yields `421` and closes the connection. Mandatory syntax, sequencing, framing and extension errors retain their protocol-defined replies. The footer changes neither the decision nor DSN templates.

- **Build status.** The [architecture](../ARCHITECTURE.md#smtp-reject-footers-and-soft-bounce) lists the 19 keys that may carry a footer in this build (M3.5 WP-6c2).
- **Proposed macros.** Allow only `{session_id}`, `{server_name}`, `{timestamp_utc}` and an already assigned `{queue_id}`. No arbitrary execution, secrets or message data. Reject duplicate entries including duplicate wildcards, unknown or prohibited keys, empty text, unknown placeholders, CR, LF, NUL and other control characters at load time.
- Validate the character set and safety before and after expansion. Printable ASCII only: [RFC 6531 §3.7.4](https://www.rfc-editor.org/rfc/rfc6531.html#section-3.7.4) allows UTF-8 in replies for mailbox names in answers to VRFY, EXPN and with 251 and 551 only, none of which SwitchPost sends, and forbids it everywhere else, whatever the client announced (checked for M10.6). The entire reply line including codes, separators and CRLF must not exceed [512 octets](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1.5). If any value is missing, output is unsafe or the line is too long, omit the entire footer, send the effective base reply unchanged and log a safe diagnostic. Never truncate or try the wildcard again. A confirmed commit remains a success.
- History shows the catalog key, configuration version and actual wording sent. The full operational log preserves remote diagnostics separately with lossless escaping. Exclude secrets, AUTH data and message content.

**Uncertain acceptance.** A negative final reply after DATA requires durable exclusion of any later release of that operation. If the commit outcome remains unknown after a bounded reconciliation period, close the connection without a final reply. This creates no additional SMTP status. See [reconciliation by QueueStore](../ARCHITECTURE.md#handling-of-an-uncertain-inbound-commit).

## Mapping outcomes to DSNs and retries

Apply [RFC 3461](https://www.rfc-editor.org/rfc/rfc3461.html), [RFC 3463](https://www.rfc-editor.org/rfc/rfc3463.html) and [RFC 3464 §2.3](https://www.rfc-editor.org/rfc/rfc3464.html#section-2.3). The table shows possible reports subject to NOTIFY, the reverse-path and DKIM2 verification. A status alone never generates a DSN.

| Event | Queue action | Action and Status if reported |
|---|---|---|
| Local RCPT rejection or DATA rejected before acceptance | No responsibility for rejected delivery | No local DSN |
| Relay accepts RCPT, DATA still pending | Await completion | No success DSN |
| Confirmed final LMTP storage with 250 2.1.5 | Complete only this recipient | delivered, 2.1.5 |
| Handoff to a relay without DSN support when success was requested | Record acceptance without claiming mailbox delivery | relayed, e.g. 2.0.0 under the forwarding rules |
| Multi-target alias with SUCCESS requested under the [expansion profile](addresses-and-provenance.md#reports-and-blind-recipients) | Track downstream deliveries separately and remove SUCCESS from them | expanded for the alias, e.g. 2.0.0. No claim of storage at final destinations |
| Relay replies to RCPT with 451 4.7.1 | Defer and schedule retry | delayed, 4.7.1 only when a delay notice is due |
| Relay replies to RCPT with 550 5.1.1 and soft bounce disabled | Finalize only the affected recipient | failed, 5.1.1 |
| Attempt limit exhausted after temporary failures | No further attempt. Store the local reason for termination separately from the last reply | failed on final termination, local 5.4.7 (the closest RFC 3463 code; no peer rejection is invented), last temporary reply retained separately |
| Retry lifetime expired after temporary failures | Finalize delivery state | failed, local 5.4.7 for expiry, last temporary reply retained separately |

**Outbound soft bounce.** Preserve permanent peer rejections with their original codes. With soft bounce enabled, treat only the affected open recipient as temporarily failed and reschedule normally. A success remains final. Neither the delivery lifetime nor the attempt limit is extended. Final completion triggers the normal reporting decision exactly once.

Include Reporting-MTA and, for each recipient, Final-Recipient (the address as received), Action and Status in the machine-readable part. Populate Original-Recipient and Original-Envelope-Id according to ORCPT and ENVID. Remote-MTA and Diagnostic-Code associate the diagnostic with the actual peer. A valid SMTP reply might yield `Diagnostic-Code: smtp; 451 4.7.1 Try later`. If the enhanced code is missing or invalid, use a substantiated catalog replacement where possible, otherwise the generic class X.0.0. Never invent an SMTP reply for a local DNS error. DSN MIME and privacy limits differ from the complete internal history.

**Example Q17.** Anna’s delivery is already complete. Ben receives a 451 in attempt V2. A delayed report is possible only when due and permitted by NOTIFY. A successful V3 ends retries. If the deadline expires instead, the local reason is 5.4.7. The postmaster still sees the relay’s full 451. Neither a new SMTP footer nor DSN generation changes the V2 record.

All three queue stores apply the same limits to [retry and expiry calculations](../ARCHITECTURE.md#retries-and-expiration). The CLI explains the stored due time or why no further attempt will occur.

**Lifetimes.** In the [initial profile](../ARCHITECTURE.md#queue-operating-profiles), the interval doubles from five minutes to four hours. Random upward jitter is at most ten percent of the individual base interval. The total is capped at four hours. The initial safety limit is 64 attempts. The YAML example specifies a different limit of 48. Locally generated DSNs inherit the instance’s effective delivery lifetime from `queue.retry` → `queue.max_age`, defaulting to 120 hours (five days). Only an explicit positive finite `queue.dsn_max_age` in the same block overrides this duration for local DSNs. The report receives the full lifetime from its own queue commit even if the original mail has expired. On an instance configured for 192 hours, both types of job receive eight days unless overridden. The attempt limit remains independent. Hold pauses the applicable clock. Release resumes the remaining budget. Neither restart nor repeated holds reset it.

**Reports.** By default, send one [delay notice](../ARCHITECTURE.md#delay-notices-success-reports-and-undeliverable-bounces) after four hours for eligible recipients still pending. Each instance may disable it. Without NOTIFY, apply `FAILURE,DELAY`. With an explicit request, report only the requested types. Success requires `SUCCESS`. `NEVER` stands alone and suppresses all DSNs for the recipient. After permanent failure or expiry, direct any permitted failure report to the original envelope sender. Never bounce to a null reverse-path. Locally generated DSNs use a null reverse-path. If a local bounce fails permanently, generate at most one separate administrative alert to `dsn.double_bounce_recipient`. If omitted, use the effective `core.postmaster` address. Do not automatically forward third-party original content. If there is no destination or the alert fails permanently, log the discard with object type, queue ID and reason. Never generate a recursive DSN.

Only the authorized local failure report generator may use the dedicated [DKIM2 signing path](../ARCHITECTURE.md#bounces-and-requested-reports). A null MAIL FROM and external headers do not establish system origin. Defer the operation if required authorization is missing. [Returning the original](../ARCHITECTURE.md#returning-the-original-message-in-locally-generated-failure-reports) respects RET, confidentiality, REQUIRETLS and the configured size limit.

<a id="dns-resolver-profiles"></a>

## Configurable DNS resolvers

Each instance may supplement system resolution with a named resolver profile. It specifies validating resolvers, their trust relationship, order, retries, time budgets and cache limits. For security-sensitive queries the interface must report RCODE and DNSSEC findings separately. An address list alone is insufficient for DANE.

**Time budget and trust domain.** The initial profile allows two attempts within five seconds total per resolution. The stage’s remaining time limits both attempts together. Sharing a profile requires a common trust basis and network view. Split DNS and separate tenants receive distinct profiles. A timeout never permits switching to an unverified source.

- **Trust.** Validate locally or obtain results from a trusted validator over a protected channel. An isolated AD bit from an arbitrary server is insufficient under [RFC 4035 §4.9](https://www.rfc-editor.org/rfc/rfc4035.html#section-4.9). Separate caches and trust anchors by security context.
- **Answers.** Distinguish NXDOMAIN for the final destination domain, NOERROR without MX and explicit Null MX. Only an existing domain with no MX can have an implicit MX. Null MX rules out delivery. SERVFAIL, timeout and validation failure do not establish an unknown mailbox. Limit negative caching according to [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html).
- **DANE.** For eligible secure MX targets, check TLSA at the actual service name. Distinguish secure, insecure, bogus and indeterminate. On TLSA resolution errors try another permitted server or defer. Never fall back to plaintext because validation failed. Handle authenticated absence of TLSA, present but unusable TLSA and usable TLSA separately under [RFC 7672 §2.1](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.1). Additional TLS requirements still apply.
- **Observability.** Measure query type, resolver profile, cache result, RCODE, validation and duration per query. Record the exact question and diagnostic in operational history. Simulation uses supplied answers only.

**MTA-STS.** Persist validated policies by policy domain and trust profile with provenance, ID, mode, MX patterns and absolute expiry. Use local durable storage for a single owner and shared PostgreSQL for interchangeable workers. Refresh halfway through the lifetime or on an ID change. A failed fetch never clears or extends a valid policy. Defer when the cache is inaccessible and protection requirements remain uncertain. DANE precedence and REQUIRETLS still apply.

## Acceptance tests

For [optional DSN templates](../ARCHITECTURE.md#optional-templates-for-failures-and-delays), test the English default and an override of the failure subject alone. The failure body and delay notice must remain in English. Present distinct reasons and status codes separately for two affected recipients. Exclude a successful third recipient and hidden forwarding targets from the template text. Test external text containing an address, CR/LF in the subject, unknown placeholders and missing references. On invalid reload, retain the previous output. CLI preview with fixtures must neither create nor send mail. Compare reporting obligations, machine-readable status, RET, REQUIRETLS and size limits before and after a template change.

For `rcpt.unknown`, test the default, `temporary` and `permanent` with and without soft bounce. Where permitted, the same key must select the footer. Simulate a technical lookup failure and rule out permanent overrides for it. Duplicate, unknown or prohibited keys, a wildcard, missing reply pairs and invalid values must block activation. Reload retains the previous version.

Rename a public MX instance with no explicit setting and still expect `generic`. For all four recipient reasons test all three detail levels with and without soft bounce. Within the same class, generic output must remain identical despite specific and general footers. Test two pipelined RCPT commands using PIPELINING, an unrelated ORCPT, rewritten and oversized addresses and an invalid mode during reload. Compare the external reply with the original internal reason. DNS and directory failures remain temporary.

Check all catalog entries with and without the negotiated extension. Also test an empty challenge, multiline EHLO, BDAT, exact key precedence over wildcard, prohibited replies, duplicate keys, missing queue ID, invalid placeholders and line breaks. At 512 octets include the permitted footer. At 513 expect only the base reply and an internal diagnostic. With soft bounce, verify the temporary class, unchanged key and preserved original diagnostic. For Q17 compare the original reply before and after a footer change. Cover mixed SMTP and LMTP replies, NOTIFY=NEVER, a null reverse-path, uncertain handoff and expiry with the last 4xx diagnostic. For DNS use a controlled test zone with missing MX, Null MX, bogus, timeout and valid TLSA. Simulation must never contact a resolver.

Use a simulated clock to test the difference between configured limits of 48 and 64 attempts, expiry by age, hold and restart. Trace the same remote 550 with and without soft bounce. Generate exactly one delay notice across a restart. Cover administrative notification failure and node replacement with an intact or corrupted STS policy.
