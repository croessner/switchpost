# switchpost-lookup command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-lookup

lookup helper.

```text
switchpost-lookup [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |

## switchpost-lookup config

Check or show the configuration as this role compiles it.

```text
switchpost-lookup config [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-lookup config check

Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid.

```text
switchpost-lookup config check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-lookup config show

Print the compiled values of this role's view, optionally below a path given segment by segment.

```text
switchpost-lookup config show [SEGMENT...] [flags]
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
