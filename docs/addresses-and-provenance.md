# Alias targets and SMTP provenance

[Documentation](README.md) · [Inbound mail and submission](../ARCHITECTURE.md#3-inbound-mail-and-submission)

These boundaries apply to [rules at each stage](../ARCHITECTURE.md#static-rule-coverage-and-precedence). Evaluate rules in the configured order until the first terminal result. At RCPT, start the list afresh for each recipient. Instance boundaries, the prohibition on unauthorized relaying and exclusive authentication through Nauthilus always apply.

## Aliases and forwarding

An alias maps an envelope address to one or more destinations. Recursive expansion follows the approach in [Postfix virtual(5)](https://www.postfix.org/virtual.5.html). The distinction between an alias and a mailing list that assumes responsibility follows [RFC 5321 §3.9](https://www.rfc-editor.org/rfc/rfc5321.html#section-3.9). Expansion affects the envelope only. It leaves To, Cc and the original message in ShardPost unchanged.

### Example with two domains

The Nord instance serves example.net and example.org. The alias team@example.net points to the local mailbox anna@example.net and to bereitschaft@example.org. The second alias forwards to dienst@example.com under an explicitly authorized rule. The message also has a direct RCPT for anna@example.net.

| Origin | Effective destination | Delivery path and result |
|---|---|---|
| R1 via team@example.net | anna@example.net | Local LMTP handoff A |
| R1 via team@example.net and bereitschaft@example.org | dienst@example.com | Authorized external SMTP handoff B |
| R2 directly to anna@example.net | anna@example.net | May share A if delivery conditions match |

If local destination A confirms delivery and external destination B returns 451, Anna’s delivery is complete for both matching paths. R1 remains open for B. Retry only B on its bound route. Changing the team alias later cannot redirect this accepted message to a new member.

### Recipients and permissions

- **Original recipient.** Assign a distinct origin ID to each incoming RCPT. Keep the original envelope recipient, any differing ORCPT and the NOTIFY request separate. For JMAP, start with the authorized envelope. A header address grants no additional delivery rights.
- **Expansion.** Record the instance, responsible domain, input, rule ID, map generation, result and basis for authorization at each step. Start with the full address in the responsible domain. Apply only that domain’s explicit comparison rules to local parts. A final mailbox is a typed result. A reference back to the same alias address does not terminate recursion.
- **Local destinations.** The destination domain’s directory confirms the mailbox. Crossing between domains in one instance requires an authorized mapping. Identically named domains in another instance remain out of reach. Handoff to that instance requires a separate authorized transport.
- **External destinations.** The public MX accepts the alias it serves. Forwarding configured by the operator or an authorized mailbox owner applies only within the permitted scope of the source address. The instance checks the destination and forwarding rights for each external branch. A direct external RCPT to dienst@example.com does not inherit that right. A filter with permission to make changes gains no blanket relay rights either.

### Timing and failure boundaries

1. **At RCPT**, record provenance and check reachable alias targets under the current transaction generation. A known invalid mapping affects only this RCPT. Return a temporary failure if a required map is temporarily unavailable. Expansion checks addresses without opening additional SMTP sessions or recursively running the RCPT rule list.
2. **During cleanup**, carry forward the provisional expansion. Apply envelope changes from Lua, Milter and MTA Hooks only in the permitted phase. Resolve affected branches again after changes and recheck permissions against the new context. Give new recipients their own provenance including the adapter ID. Remove only the association between each removed branch and the relevant origin. Never replay completed filter events.
3. **Before commit**, verify all remaining destinations, permissions and limits. A temporary failure on a required branch after DATA affects the entire final SMTP reply. Never accept a subset silently. Follow the adapter’s error policy for permanently prohibited changes. A rejected patch must leave no partial recipient changes. The reply restrictions for an uncertain commit still apply.
4. **At commit**, publish origin paths, effective destinations, visibility and reporting obligations together with the content. For an external Socketmap, save the actual resolved values. A local configuration version alone cannot reconstruct an earlier external response.
5. **On retry**, process only open destinations. Keep the stored route and explicit source IP. Recheck DNS destinations, loops back to the instance, blocks, TLS and permissions on every attempt. Defer a blocked route without automatic fallback. If forwarding permission is revoked, block the affected job and report the reason. Never silently replace the expansion using a new alias list. The stored delivery contract governs final disposition and reporting.

### Loops, limits and duplicates

Detect loops by tracking the instance, domain and local comparison key along the current path. A → B → A is a loop. Two independent paths to the same mailbox are valid. Merged paths retain their origins. Reuse an expansion only under the same effective lookup context. Transport loops through other MTAs also require a hop-count check.

Set finite limits on depth, direct targets per alias, total references visited, unique final destinations per message, map calls and execution time. Discarded and subsequently merged branches still consume work budget. Never deliver a truncated list when a limit is exceeded. Initially defer a broken operator-managed mapping and alert the operator. Reject a confirmed unknown recipient normally.

A shared handoff requires, among other conditions, the same effective destination, instance, reverse-path, transport, TLS protection, content variant and visibility, with compatible DSN parameters. Preserve distinct ORCPT or NOTIFY values. Keep jobs separate if one outbound RCPT cannot express them. A shared handoff has one actual result linked to multiple origins. On recovery, apply durably recorded success to every associated path.

### Reports and blind recipients

[RFC 3461 §5.2.7](https://www.rfc-editor.org/rfc/rfc3461.html#section-5.2.7) distinguishes several ways of handling DSN parameters. This profile links reports to the original recipients.

- **One destination.** Keep the envelope sender for an ordinary alias, forward DSN parameters when supported and issue no success report for expansion itself.
- **Multiple destinations.** Start with option 5.2.7.3(c). If SUCCESS was requested, report expanded once for the accepted alias. Remove SUCCESS from downstream jobs. Preserve other reporting obligations, ENVID, RET and ORCPT. If SUCCESS was the only request, use NEVER for downstream destinations. An expanded report confirms only the split. A subsequent branch failure follows that branch’s reporting obligations.
- **Confidential forwarding.** When the final destination must remain hidden, explicitly assume delivery responsibility under §5.2.7.4. Use a separate reverse-path for onward delivery. Downstream errors must never expose the destination address to the original sender, even through diagnostics or attached headers. Do not enable a confidential profile without that return path. Never bounce to a null reverse-path. Implemented in M12.5 as `lookup.alias_forward_return` ([configuration](configuration.md)): the return address belongs to a mailbox of the forwarding domain, and what arrives there is never passed on.
- **Report rows.** A locally generated report names the address SwitchPost accepted as Final-Recipient ([RFC 3464 §2.3.2](https://www.rfc-editor.org/rfc/rfc3464.html#section-2.3.2)), never the target of its own alias expansion or canonical rewrite, and takes Original-Recipient from the same received RCPT, only with ORCPT. Members of one fan-out that end alike share one row under the alias. A destination that several received RCPTs reach is reported once, under the first RCPT that asked for the report (the first with an ORCPT, if any); the other addresses get no row of their own (implemented in M3.5 WP-7c5c).
- **Bcc.** Derived destinations inherit the origin’s visibility. Send blind paths and paths of unknown visibility separately as a precaution. Never merge them with visible recipients if that could expose the destination in another variant or its DKIM2 `rt=` field. The [JMAP rule](../ARCHITECTURE.md#confirmed-decision-on-the-jmap-envelope-and-bcc) also applies after filter changes and on retry.

## Delivery to ShardPost

Use LMTP over a protected Unix socket for [final delivery](../ARCHITECTURE.md#final-delivery-and-delivery-headers-per-route). Only a route explicitly configured as final with verified storage permits the corresponding success report. Assign exactly one service to each new delivery header.

| Configuration | SwitchPost | ShardPost |
|---|---|---|
| SwitchPost adds Delivered-To | `smtp.delivered_to: true`, `smtp.return_path: false` | `server.lmtp_delivered_to: none`, `server.lmtp_return_path: true` |
| ShardPost adds both headers | `smtp.delivered_to: false`, `smtp.return_path: false` | `server.lmtp_delivered_to: final`, `server.lmtp_return_path: true` (defaults) |

The responsible service checks for loops before insertion. The qualified ShardPost revision inserts Delivered-To without that check, so prefer the first pairing (M4.1 WP-2). When SwitchPost adds Delivered-To or X-Original-To, transmit a separate copy per recipient. Leave the original unchanged and preserve existing trace fields. The per-recipient replies visible in the ShardPost source alone cannot prove durable storage.

## Submission from ShardPost

During [migration from Postfix to SwitchPost](../ARCHITECTURE.md#migrating-shardpost-submission-from-postfix), ShardPost retains sole responsibility for scheduling and cancellation. Assigned jobs finish on their existing path. Cutover and rollback apply only to new, unassigned jobs.

The current SMTP adapter can send `XCLIENT LOGIN` and optionally `ADDR`. SwitchPost does not accept LOGIN through that mechanism as authentication. Postfix remains the sole path until either a dedicated internal listener with verified service identity and a Nauthilus-confirmed user or the native adapter passes acceptance tests. In the current ShardPost exchange, even one rejected RCPT stops the entire handoff before DATA. With `ErrInData` the outcome is uncertain. Never resubmit blindly.

Only the [native submission service](configuration.md) (`jmap.submit`, off by default) recognizes a repeated job. Its producer persists the job ID, the user, the authorized envelope, the time of the first dispatch and a reference to the immutable content before the first call. Changed data under the same ID causes a conflict. The general gRPC relay and SMTP offer no such guarantee across separate submissions.

## Optional SMTP integrations

An upstream TCP proxy, a transparent SMTP filter and a downstream logging server serve different purposes. Enable only the extension required for each internal hop. The initial profile disables both SMTP extensions on public MX and submission listeners and for ordinary Internet delivery.

| Mechanism | Authoritative information and purpose | Lifetime |
|---|---|---|
| [HAProxy PROXY](../ARCHITECTURE.md#optional-proxy-protocol-per-listener) | The authorized TCP proxy supplies connection endpoints before TLS or SMTP. Retain the actual socket peer | Once per TCP connection |
| [Postfix XCLIENT](https://www.postfix.org/XCLIENT_README.html) | An authorized SMTP intermediary sets the effective client view for explicitly permitted inbound checks | Session scope, across RSET and multiple messages |
| [Postfix XFORWARD](https://www.postfix.org/XFORWARD_README.html) | An internal hop supplies additional origin and protocol data for tracing | Clear after the next mail transaction |

### XCLIENT for delegated inbound checks

**As server.** An internal SMTP gateway forwards the original client’s dialog to SwitchPost. If SwitchPost needs the original source address for connection rules or rate limits, the internal listener may offer XCLIENT to that gateway. Advertise only explicitly supported attributes such as NAME, ADDR, PORT, HELO and PROTO. DESTADDR and DESTPORT must never change the bound listener or instance.

After a valid XCLIENT outside a mail transaction, restart the SMTP dialog at the greeting. Apply inbound rules to the new view, retain assigned attributes and send 220 on success. Connection rules may still reject the client. ESMTP requires a new EHLO. Preserve active TLS and the verified identity of the intermediary. Keep the local session ID for correlation and record the change of view as a distinct event within it.

**As client.** An explicitly configured internal route may supply a downstream Postfix system with the original client view for inbound checks. Send only after negotiation, before MAIL and with reliably stored origin data. Wait for the new 220 and complete EHLO negotiation again. Since XCLIENT values survive the transaction, open a new connection for another origin. RSET alone is insufficient.

### XFORWARD for message provenance

**As client.** SwitchPost sends a message to an internal SMTP content filter and supplies origin data for its logs. On a reused connection, build the appropriate set of NAME, ADDR, PORT, PROTO, HELO, IDENT and SOURCE before each message according to the advertised attributes. IDENT may carry the sending hop’s local queue ID. Keep the originating local session and current attempt ID separate.

**As server.** When an authorized filter resubmits mail, keep forwarded values in a separate record. Fields omitted from the first XFORWARD are unknown. Further valid commands before MAIL extend the record. Never fill gaps from the current connection. Success yields 250 without a new greeting. Clear all forwarded values on RSET or transaction completion, including end of data. After an interrupted exchange, reset explicitly before reuse or close the connection. An incoming IDENT remains an external reference. It can neither select a local queue ID nor identify a message as a duplicate.

### Trust and errors

- Grant rights separately per listener, peer, command and attribute. Check the actual protected connection before advertising in EHLO and again at command time. The proposed setup uses dedicated internal listeners with service identities verified through mutual TLS and restricted source networks. Configure permitted data disclosure separately for each outbound hop.
- Permission to send a PROXY header grants no SMTP delegation. Behind a TCP proxy the SMTP intermediary must be independently identifiable. Without that proof, offer neither extension. Use only one authoritative source of the effective client address per listener in the initial profile. Never resolve conflicting values by accepting the last one received.
- XCLIENT may influence access decisions. The reported address must never elevate the intermediary itself, grant administrative rights or authorize unrestricted relaying. The SwitchPost profile must neither advertise nor send XCLIENT LOGIN nor accept it as authentication. XFORWARD SOURCE=LOCAL confers no local rights. Only Nauthilus confirms a user identity. Never repurpose a genuine SMTP AUTH session through XCLIENT.
- Accept only advertised and authorized attributes. Validate the entire line, xtext, lengths, addresses, ports and special values before applying any changes. Invalid values preclude partial updates. Both Postfix specifications use 501 for syntax errors, 503 for a transaction in progress and 550 for insufficient permission. Defer internal delivery before MAIL if required delegation is unavailable. For optional logging only, explicitly mark missing provenance.
- Record the actual peer, PROXY endpoints, effective XCLIENT view and XFORWARD record separately in the full operational log, including origin and scope. Exclude AUTH data. Never copy provenance into unbounded metric labels or derive it from unverified message headers.

## Acceptance tests

1. Test the two-domain example with identical and differing DSN parameters. For compatible paths verify exactly one local handoff and a separate external delivery. After a map change, retry only the stored open destination. Revoked permission and direct relaying to an unrelated destination must remain blocked.
2. Test a cross-domain loop, two paths to one leaf, depth and breadth limits and a Socketmap outage. Have a filter add, change and remove a destination. Allow no stale branch, repeated RCPT list execution or partial release of a faulty job.
3. Trace a single-target alias, a multi-target alias with SUCCESS, NEVER, a confidential reverse-path and a blind alias through actual DSN generation and DKIM2 signing. Hidden destinations must appear neither in visible copies nor in unauthorized reports.
4. Test client and server exchanges for both extensions against an internal Postfix peer. Cover EHLO before and after TLS, unauthorized peers, invalid xtext, unadvertised attributes, commands during a MAIL transaction and unavailable extensions. An earlier terminal rule match remains effective.
5. Test two messages on one connection. XCLIENT retains its view across RSET. XFORWARD loses it after RSET and after end of data. TLS must remain active after XCLIENT. LOGIN, SOURCE, IDENT and reported destination addresses must never cause user authentication, instance selection or relay authorization.
6. Test both LMTP configurations with an alias, a null reverse-path and a loop. After restart verify actual storage, exactly one new Delivered-To and a single authoritative Return-Path. If the connection breaks after the first positive per-recipient reply, mark only missing outcomes uncertain.
7. Test immediate JMAP submission, scheduled and canceled jobs, rollback with jobs in progress, mixed RCPT replies and a lost final acknowledgment. For native submission, also replay the same ID with a changed envelope.
