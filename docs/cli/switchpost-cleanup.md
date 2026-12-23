# switchpost-cleanup command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-cleanup

Input checks and outbound delivery drafts.

```text
switchpost-cleanup [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |

## switchpost-cleanup admin

Query and change the running role over its management socket.

```text
switchpost-cleanup admin [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin activate

Activate the configuration on disk, or the prepared one of a revision.

```text
switchpost-cleanup admin activate --reason TEXT --generation N [--revision R] [flags]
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
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin config-check

Plan the configuration on disk against the active generation without changing anything.

```text
switchpost-cleanup admin config-check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin config-discard

Drop a prepared configuration.

```text
switchpost-cleanup admin config-discard [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin config-history

List what happened to the configuration since the start, newest first.

```text
switchpost-cleanup admin config-history [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin config-prepare

Build the configuration on disk and keep it ready, without serving it.

```text
switchpost-cleanup admin config-prepare [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin rollback

Return to the configuration before the active one.

```text
switchpost-cleanup admin rollback --reason TEXT --generation N [flags]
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
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup admin status

Show the instance, its active configuration and your permissions.

```text
switchpost-cleanup admin status [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-cleanup.sock in the instance's runtime directory) |

## switchpost-cleanup config

Check or show the configuration as this role compiles it.

```text
switchpost-cleanup config [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-cleanup config check

Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid.

```text
switchpost-cleanup config check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-cleanup config show

Print the compiled values of this role's view, optionally below a path given segment by segment.

```text
switchpost-cleanup config show [SEGMENT...] [flags]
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
