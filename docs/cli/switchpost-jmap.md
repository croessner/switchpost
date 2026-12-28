# switchpost-jmap command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-jmap

JMAP submission server.

```text
switchpost-jmap [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |

## switchpost-jmap config

Check or show the configuration as this role compiles it.

```text
switchpost-jmap config [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-jmap config check

Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid.

```text
switchpost-jmap config check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-jmap config show

Print the compiled values of this role's view, optionally below a path given segment by segment.

```text
switchpost-jmap config show [SEGMENT...] [flags]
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

## switchpost-jmap identities

Work on the stored identities.

```text
switchpost-jmap identities [flags]
```

## switchpost-jmap identities import

Take over the identities of another JMAP server.

Reads JSON objects with "account", the account's name at Nauthilus, and "identities", a list of Identity objects (RFC 8621 section 6), from FILE or, for "-", from standard input. All of them are checked before the first is stored. An account that already has stored identities keeps them.

```text
switchpost-jmap identities import FILE [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
