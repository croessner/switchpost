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

## switchpost-deliver admin

Query and change the running role over its management socket.

```text
switchpost-deliver admin [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin activate

Activate the configuration on disk, or the prepared one of a revision.

```text
switchpost-deliver admin activate --reason TEXT --generation N [--revision R] [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--generation string` | the generation config-check showed; another active one is refused |
| `--reason string` | audited reason (1 to 200 characters) |
| `--revision string` | publish the prepared configuration of this revision instead of the one on disk |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin config-check

Plan the configuration on disk against the active generation without changing anything.

```text
switchpost-deliver admin config-check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin config-discard

Drop a prepared configuration.

```text
switchpost-deliver admin config-discard [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin config-history

List what happened to the configuration since the start, newest first.

```text
switchpost-deliver admin config-history [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin config-prepare

Build the configuration on disk and keep it ready, without serving it.

```text
switchpost-deliver admin config-prepare [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin map

Ask a map of the active generation for one key, as it stands.

```text
switchpost-deliver admin map NAME KEY [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin rollback

Return to the configuration before the active one.

```text
switchpost-deliver admin rollback --reason TEXT --generation N [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--generation string` | the generation config-check showed; another active one is refused |
| `--reason string` | audited reason (1 to 200 characters) |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

## switchpost-deliver admin status

Show the instance, its active configuration and your permissions.

```text
switchpost-deliver admin status [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-deliver.sock in the instance's runtime directory) |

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
