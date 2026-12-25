# Changes

## 0.2.0, December 25, 2026

**Before you update**

- `smtpd.greeting` in `smtpd.timeouts` is gone. It never had an effect. Delete the line where it is set; a configuration that still has it is refused as an unknown field. `smtpd.stage` bounds the checks before the greeting, `smtpd.command` the wait for each command, the first one included.

- The container image has a new user, `sp-mcp` (2007). Nothing uses it unless you run `switchpost-mcp`.

**Changes**

- `switchpost-mcp`, a new and optional program, lets AI assistants of authorized people read the queue, the history of a message, the decisions of a session and the state of the configuration. It speaks the Model Context Protocol, checks every access with your OAuth issuer and cannot change anything. switchpost-mcp(8) and the [deployment guide](docs/deployment.md#mcp-endpoint) describe the setup.
- The release archives contain a manual page for every program and for the configuration file, switchpost.yaml(5).
- The manual pages explain every setting, and what each program does, how it is protected, which signals it takes and how it behaves on errors. The configuration reference has the same explanations.
