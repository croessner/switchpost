# Changes

## 0.4.0, December 29, 2026

**Changes**

- `jmap.further_services` in `jmap.submit` admits several services that submit mail for their users, for example a calendar server beside `switchpost-jmap`. Each one has a client certificate and account domains of its own, and does not see the jobs of another one.

## 0.3.1, December 28, 2026

**Fixes**

- A configuration for `switchpost-tlsrpt`, `switchpost-mcp` or `switchpost-jmap` alone no longer needs an entry in `core.instances`. Until now the file was refused without a mail instance, so it had to carry a placeholder that no process served. Remove such a placeholder after the update; 0.3.0 and older still refuse the file without it.
- `switchpost_jmap_method_seconds` names the method and the error type. Until now every method was recorded as `invalid`, because a label takes neither capitals nor a slash.

## 0.3.0, December 28, 2026

**Changes**

- `switchpost-jmap`, a new and optional program, lets JMAP clients send mail through SwitchPost: identities, submissions, delayed sending, cancellation and delivery status (RFC 8621 sections 6 and 7). The mail store, such as ShardPost, keeps the messages; a front end such as Nauthilus Director shows clients one session. switchpost-jmap(8) and the [deployment guide](docs/deployment.md#jmap-submission-server) describe the setup. The container image has a new user for it, `sp-jmap` (2008).
- `jmap.submit` takes the hold request of a delayed submission, and delivery reports name it in `Future-Release-Request` (RFC 4865).

**Fixes**

- With `queue.shared: true`, two queue processes that deleted released message content at the same time could block each other until PostgreSQL ended one of the transactions (`SQLSTATE 40P01`). Nothing was lost, but the interrupted step, which could also be the start of a delivery, had to be repeated. A process now leaves content that another one is deleting to that one.

## 0.2.1, December 25, 2026

**Changes**

- `smtpd.client_workarounds` lets a submission listener tolerate named protocol errors of mail programs. It is empty by default, so nothing changes unless you set it. `whitespace-before-path` accepts `MAIL FROM: <user@example.org>` with a space before the address, as logs of Outlook 2016 and 2019 show it; without it such a program can log in but not send. The new metric `switchpost_client_workarounds_total` shows whether an entry is still needed.
- White space at the end of an SMTP command line is ignored, as RFC 5321 section 4.1.1 recommends. Before, such a command was refused.

## 0.2.0, December 25, 2026

**Before you update**

- `smtpd.greeting` in `smtpd.timeouts` is gone. It never had an effect. Delete the line where it is set; a configuration that still has it is refused as an unknown field. `smtpd.stage` bounds the checks before the greeting, `smtpd.command` the wait for each command, the first one included.

- The container image has a new user, `sp-mcp` (2007). Nothing uses it unless you run `switchpost-mcp`.

**Changes**

- `switchpost-mcp`, a new and optional program, lets AI assistants of authorized people read the queue, the history of a message, the decisions of a session and the state of the configuration. It speaks the Model Context Protocol, checks every access with your OAuth issuer and cannot change anything. switchpost-mcp(8) and the [deployment guide](docs/deployment.md#mcp-endpoint) describe the setup.
- The release archives contain a manual page for every program and for the configuration file, switchpost.yaml(5).
- The manual pages explain every setting, and what each program does, how it is protected, which signals it takes and how it behaves on errors. The configuration reference has the same explanations.
