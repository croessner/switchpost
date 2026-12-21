---
name: switchpost-rfc-review
description: Review SwitchPost protocol changes or designs against applicable mail standards and derive wire-level acceptance cases. Use for SMTP, LMTP, DSNs, mail authentication or transport policy.
---

# Review a mail protocol change

1. Identify the actor, protocol phase, negotiated extensions, trust boundary and owner of the message. Trace the relevant [architecture section](../../../ARCHITECTURE.md) and [reply catalog](../../../docs/status.md) to the implementation or design under review.
2. Check the RFC Editor record for updates, obsolescence and relevant errata. Cite the applicable section. Separate mandatory behavior, recommendations with exceptions, optional features and local policy. Pin Internet-Draft revisions and label them as drafts. Postfix behavior is a comparison point.
3. Derive an independent dialogue with expected replies and durable effects. Include a valid case and a boundary or negative case. Where relevant, vary capabilities after STARTTLS, split input across reads, and interrupt before and after the acceptance boundary.
4. For mixed recipients distinguish RCPT admission, SMTP's common final reply and LMTP's per-recipient final replies. Check retries and DSN responsibility against the recorded outcomes.
5. Report each discrepancy with its source section, observed or designed behavior, impact and smallest corrective test. Mark untested cases explicitly. A design review alone cannot establish runtime conformance.
