# switchpost-queue command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-queue

Durable acceptance, queue state and recovery.

```text
switchpost-queue [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to serve (required when the configuration has more than one) |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |

## switchpost-queue admin

Query and change a running queue manager over its management socket.

```text
switchpost-queue admin [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin activate

Activate the configuration on disk in the running queue manager.

```text
switchpost-queue admin activate --reason TEXT --generation N [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--generation string` | the generation config-check planned against; another activation since is refused |
| `--reason string` | audited reason (1 to 200 characters) |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin config-check

Plan the configuration on disk against the running generation without activating it.

```text
switchpost-queue admin config-check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin copy-failures

List one page of the durable failure records of automatic copies.

```text
switchpost-queue admin copy-failures [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--after int64` | continue after this sequence number |
| `--limit int` | records per page (1 to 100, default 50) |
| `--pending` | only records the queue manager has not yet escalated |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin explain

Ask the ops.explain Lua bindings about a job's recorded history (inferred, changes nothing).

```text
switchpost-queue admin explain QUEUE-ID [--question TEXT] [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--from int` | first recipient index of the history page |
| `--limit int` | recipients per history page (1 to 100, default 50) |
| `--question string` | optional question for the bindings (at most 200 printable characters) |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin history

Show a job's recorded recipient outcomes with their evidence IDs, a page of recipients at a time.

```text
switchpost-queue admin history QUEUE-ID [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--from int` | first recipient index of the page (the previous page's next) |
| `--limit int` | recipients per page (1 to 100, default 50) |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin hold

Hold recipients of a job (all when none is named).

```text
switchpost-queue admin hold QUEUE-ID --reason TEXT --version VERSION [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--reason string` | audited reason (1 to 200 characters) |
| `--recipient intSlice` | recipient index (repeatable; default every recipient) |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin inspect

Show a job's recipients, their state and the job version.

```text
switchpost-queue admin inspect QUEUE-ID [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin list

List one page of queued jobs, optionally by recipient state or hold.

```text
switchpost-queue admin list [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--after string` | continue after this queue ID |
| `--held string` | true or false: keep held or unheld jobs |
| `--limit int` | jobs to scan (1 to 100, default 50) |
| `--state string` | keep jobs with a recipient in this state |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin release

Release a hold of recipients of a job (all when none is named).

```text
switchpost-queue admin release QUEUE-ID --reason TEXT --version VERSION [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--lock string` | the lock to release: operator (default) or quarantine, the hold of the acceptance |
| `--reason string` | audited reason (1 to 200 characters) |
| `--recipient intSlice` | recipient index (repeatable; default every recipient) |

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue admin status

Show the instance, generation and the caller's permissions.

```text
switchpost-queue admin status [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--instance string` | instance to address (required when the configuration has more than one) |
| `--json` | write the API's JSON answer |
| `--queue-uid int64` | with --socket when the configuration on disk is invalid: the user ID the socket must belong to (default: your own); default `-1` |
| `--remote string` | host:port of an admin.remote listener, called over mutual TLS instead of the socket |
| `--server-name string` | with --remote: the name the server certificate must carry (default: the host of --remote) |
| `--socket string` | management socket (default: admin.sock in the instance's runtime directory) |
| `--tls-profile string` | with --remote: the tls.profiles entry with the client certificate and the CA that verifies the server |

## switchpost-queue config

Check or show the configuration as this role compiles it.

```text
switchpost-queue config [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-queue config check

Validate the configuration; exit 0 when valid (warnings allowed), 1 when invalid.

```text
switchpost-queue config check [flags]
```

Inherited flags:

| Flag | Meaning |
|---|---|
| `--config string` | main configuration file; default `/etc/switchpost/switchpost.yaml` |
| `--json` | write the JSON tool format |
| `--log-format string` | override logging.format (highest priority) |
| `--log-level string` | override logging.level (highest priority) |
| `--offline` | report unavailable protected files as not verified instead of failing (startup never does this) |

## switchpost-queue config show

Print the compiled values of this role's view, optionally below a path given segment by segment.

```text
switchpost-queue config show [SEGMENT...] [flags]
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

## switchpost-queue move-store

Move the queue to another store, with the queue roles of both stopped.

Move an instance's queue from the store of one configuration to the store of
another, from files to PostgreSQL, back, or to another directory or namespace.

Stop every role of the instance first. Deliveries that still hold a lease are
waited for. Every job, its history and its content is copied and compared at the
target before the source is closed for good and the target opens, so a move that
is interrupted never leaves two queues; run the same command again. A store the
queue has left refuses to start. It can take the queue back by a move the other way.

```text
switchpost-queue move-store [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--from-config string` | configuration whose store holds the queue |
| `--instance string` | instance name, the same in both; needed with several instances |
| `--to-config string` | configuration whose store takes it |
