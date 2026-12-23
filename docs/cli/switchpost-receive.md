# switchpost-receive command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-receive

SMTP reception and submission.

```text
switchpost-receive [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |

## switchpost-receive admin

Query and change the running role over its management socket.

```text
switchpost-receive admin [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin activate

Activate the configuration on disk, or the prepared one of a revision.

```text
switchpost-receive admin activate --reason TEXT --generation N [--revision R] [flags]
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
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin config-check

Plan the configuration on disk against the active generation without changing anything.

```text
switchpost-receive admin config-check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin config-discard

Drop a prepared configuration.

```text
switchpost-receive admin config-discard [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin config-history

List what happened to the configuration since the start, newest first.

```text
switchpost-receive admin config-history [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin config-prepare

Build the configuration on disk and keep it ready, without serving it.

```text
switchpost-receive admin config-prepare [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin map

Ask a map of the active generation for one key, as it stands.

```text
switchpost-receive admin map NAME KEY [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin rollback

Return to the configuration before the active one.

```text
switchpost-receive admin rollback --reason TEXT --generation N [flags]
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
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive admin status

Show the instance, its active configuration and your permissions.

```text
switchpost-receive admin status [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--server-uid int64` | user ID the role runs as, which its socket must belong to (default: your own); default `-1` |
| `--socket string` | management socket (default: admin-receive.sock in the instance's runtime directory) |

## switchpost-receive config

Check or show the configuration as this role compiles it.

```text
switchpost-receive config [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-receive config check

Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid.

```text
switchpost-receive config check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-receive config show

Print the compiled values of this role's view, optionally below a path given segment by segment.

```text
switchpost-receive config show [SEGMENT...] [flags]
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
