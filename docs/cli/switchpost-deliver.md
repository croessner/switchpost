# switchpost-deliver command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-deliver

SMTP and LMTP outbound delivery.

```text
switchpost-deliver [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |

## switchpost-deliver config

Check or show the configuration as this role compiles it.

```text
switchpost-deliver config [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-deliver config check

Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid.

```text
switchpost-deliver config check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-deliver config show

Print the compiled values of this role's view, optionally below a path given segment by segment.

```text
switchpost-deliver config show [SEGMENT...] [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--provenance` | show the source and origin of every value |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-deliver route

Explain route decisions without side effects.

```text
switchpost-deliver route [flags]
```

## switchpost-deliver route preview

Show the route a new recipient would take under the configuration file (no hook, script or live lookup runs).

```text
switchpost-deliver route preview [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance (required when the configuration has more than one) |
| `--json` | write JSON |
| `--queue-id string` | queue ID of a job, for its share of a route group |
| `--recipient string` | effective envelope recipient, after aliases and rewrites (required) |
| `--recipient-index int` | position of the recipient in that job, from 0 |
| `--route string` | inbound route of a relayed recipient (default: from smtpd.inbound_domains) |
| `--sender string` | effective envelope sender, <> for the null reverse-path (required) |
| `--without stringSlice` | group members left out at the attempt, as deliver logged them |
