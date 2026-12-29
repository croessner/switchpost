# Configuration reference

Every field the loader takes, written by `make generate-config-reference` from the schema the programs use. [Configuration](configuration.md) explains the fields, and the [master example](switchpost.full.yaml) shows them together.

`<name>` stands for a name the operator chooses and `[]` for an entry of a list. A change takes effect at the next message, attempt or session, or needs a restart, as the column *Change* says. *Seen by* names the roles whose view holds the field; the others neither read nor log it.

## Top level

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `core.postmaster` | The address of the person responsible for the mail system. It receives alerts, and mail to postmaster where no mailbox of that name exists. | a mail address such as postmaster@example.org (at most 320 octets) |  | next session | receive |
| `core.max_generations` | How many configurations a process may use at once, the active one included. After a reload, running sessions and transactions finish with the configuration they began with. | 2 to 64 | `3` | next session | receive, cleanup, queue, deliver |
| `core.reload_timeout` | How long a reload may take to prepare the new configuration and to wait for an earlier reload to end. When it passes, the active configuration stays. | a duration, 1s to 10m | `30s` | next session | receive, cleanup, queue, deliver |
| `core.drain_timeout` | How long a replaced configuration may go on serving its sessions before they are asked to leave. | a duration, 1s to 24h | `5m` | next session | receive, cleanup, queue, deliver |
| `logging.format` | The form of the operational log: lines of text, or one JSON object per line. | one of text, json | `text` | restart | receive, cleanup, queue, deliver, tlsrpt, lookup, mcp, jmap |
| `logging.level` | The least important messages that are still logged. | one of debug, info, warn, error | `info` | next session | receive, cleanup, queue, deliver, tlsrpt, lookup, mcp, jmap |
| `logging.output` | Where the log goes: stderr, stdout, or the absolute path of a directory in which every role writes a file of its own. | a string | `stderr` | restart | receive, cleanup, queue, deliver, tlsrpt, lookup, mcp, jmap |
| `logging.timing_unit` | The unit of durations in the log. | one of us, ms, s | `us` | restart | receive, cleanup, queue, deliver, tlsrpt, lookup, mcp, jmap |
| `metrics.series_budget` | The most time series a process keeps for Prometheus. Beyond it new label values are counted together as overflow, so that a flood of names cannot exhaust the memory. | 1000 to 1000000 | `10000` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `metrics.buckets_seconds` | The upper bounds, in seconds, of the histograms of short operations. Without it built-in bounds apply. | a list: a positive decimal number of seconds (at most 16 octets) (at most 20 entries) |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `metrics.queue_buckets_seconds` | The upper bounds, in seconds, of the histograms of the time messages spend in the queue. Without it built-in bounds apply. | a list: a positive decimal number of seconds (at most 16 octets) (at most 20 entries) |  | restart | queue |
| `core.condition_sets` | Named lists of networks and strings that rules refer to instead of repeating them. A set of an instance replaces the global set of the same type and name. | a mapping, below |  | next session | receive |
| `routing.routes` | Named ways to deliver a message: protocol, next hop, TLS policy and limits. | a mapping from names to mappings, below |  | next attempt | queue, deliver |
| `routing.defaults` | The routes for recipients whose domain names none. | a mapping, below |  | next transaction | receive, queue |
| `postgresql.profiles` | Named PostgreSQL connections for the queue store, lookups and shared state. | a mapping from names to mappings, below |  | restart | queue, lookup, deliver, tlsrpt, jmap |
| `prometheus.scrape` | What the metrics listeners of all roles have in common. The addresses are in prometheus.listeners of the instance. | a mapping, below |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.service_name` | The service name in everything exported over OTLP. | a string (at most 64 octets) | `switchpost` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.resource` | Further resource attributes for the export, such as the environment. | a mapping from names to: a string (at most 256 octets) (at most 16 entries) |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.metrics` | Exports the metrics to otel.endpoint over OTLP/HTTP, independently of Prometheus. | true or false | `false` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.traces` | Exports traces to otel.traces_endpoint. | true or false | `false` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.logs` | Exports a copy of the operational log to otel.logs_endpoint. The local log stays. | true or false | `false` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.interval` | The time between two exports of the metrics. | a duration, 1s to 1h | `30s` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.endpoint` | The full URL of the collector for metrics, such as https://collector.example.net:4318/v1/metrics. | an https URL without user information or fragment (at most 4096 octets) |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.traces_endpoint` | The full URL of the collector for traces, such as https://collector.example.net:4318/v1/traces. | an https URL without user information or fragment (at most 4096 octets) |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.logs_endpoint` | The full URL of the collector for logs, such as https://collector.example.net:4318/v1/logs. | an https URL without user information or fragment (at most 4096 octets) |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.sampler` | How it is decided which traces are recorded. A trace that was sampled once stays sampled in every process and at every attempt. | one of parentbased_traceidratio | `parentbased_traceidratio` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.sample_rate` | The share of new traces that are recorded, from 0 to 1. | a decimal number from 0 to 1 (at most 16 octets) | `0.01` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.traces_batch` | How spans and log records are collected before they are sent. | a mapping, below |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.tls` | How the certificate of the collector is verified. | a mapping, below |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.credentials` | A bearer token for the collector. The file is read again for every export, so a renewed token needs no reload. | a protected file, `${file:/path}` |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `tls.profiles` | Named TLS settings: certificates, trust and versions. Listeners and clients refer to them. | a mapping from names to mappings, below |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `ldap.profiles` | Named LDAP directories for switchpost-lookup(8). | a mapping from names to mappings, below |  | restart | lookup |
| `mysql.profiles` | Named MySQL and MariaDB connections for switchpost-lookup(8). | a mapping from names to mappings, below |  | restart | lookup |
| `redis.profiles` | Named Redis connections for switchpost-lookup(8). | a mapping from names to mappings, below |  | restart | lookup |
| `dns.profiles` | Named resolvers. They are needed for delivery to mail exchangers, DANE, MTA-STS and the DNS checks of receive. | a mapping from names to mappings, below |  | restart | deliver, tlsrpt, receive |
| `tlsrpt.organizations` | Named organizations that send SMTP TLS reports (RFC 8460). Deliver hands its findings to the reporting service of the organization. | a mapping from names to mappings, below |  | restart | deliver, tlsrpt |
| `tlsrpt.service` | Settings of the reporting service itself, see switchpost-tlsrpt(8). | a mapping, below |  | restart | tlsrpt |
| `mcp.service` | The MCP endpoint, through which AI assistants of authorized people may read the state of the instances, see switchpost-mcp(8). | a mapping, below |  | restart | mcp |
| `jmap.service` | The JMAP submission server, through which JMAP clients send mail, see switchpost-jmap(8). | a mapping, below |  | restart | jmap |
| `lookup.helper` | Settings of the program that queries databases and directories, see switchpost-lookup(8). | a mapping, below |  | restart | lookup |
| `smtp.rate_limits` | Named limits on how many recipients of a domain are attempted from one source address. | a mapping from names to mappings, below |  | restart | deliver |
| `smtpd.rate_limits` | Named quotas for accepted mail. The queue counts them, so they hold for all listeners and processes of an instance together. | a mapping from names to mappings, below |  | restart | queue |
| `dsn.templates` | Named texts for generated reports. | a mapping from names to mappings, below |  | next attempt | queue |
| `nauthilus.profiles` | Named Nauthilus services that check logins. | a mapping from names to mappings, below |  | restart | receive, jmap |
| `core.instances` | The mail systems this configuration describes. An instance has listeners, rules, a queue and limits of its own; every role program serves one instance. A configuration for switchpost-tlsrpt, switchpost-mcp or switchpost-jmap alone, with tlsrpt.service, mcp.service or jmap.service, needs none; any other must have at least one. | a mapping from names to mappings, below |  | restart | receive, cleanup, queue, deliver |
| `admin.roles` | Who may use the admin commands on the management socket. Without a role nobody may. | a mapping from names to mappings, below |  | restart | queue, receive, cleanup, deliver |
| `admin.remote` | Administration from other hosts over mutual TLS, by instance. | a mapping from names to mappings, below |  | restart | queue, receive, cleanup, deliver |
| `admin.manifest` | Accepts only configurations that an operator has signed. | a mapping, below |  | next session | receive, cleanup, queue, deliver |

## `core.condition_sets`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `core.networks` | Named lists of IP networks. | a mapping from names to: a list: an IP prefix such as 10.42.0.0/16 (at most 1000 entries) |  | next session | receive |
| `core.strings` | Named lists of strings, such as domains, addresses, listener names or HELO names. | a mapping from names to: a list: a string (at most 1000 entries) |  | next session | receive |

## `routing.routes → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `routing.transport` | The protocol to the next hop. srsmail hands forwarded mail to the srsmail service, grpc hands it to another SwitchPost instance, and discard drops the message and reports it as delivered. | one of smtp, lmtp, srsmail, discard, grpc | **required** | next attempt | receive, queue, deliver |
| `smtp.next_hop` | Where the route leads: host:port, a Unix socket, or mx for the mail exchangers of the recipient domain. | host:port, unix:/absolute/path or mx |  | next attempt | receive, queue, deliver |
| `routing.allowed_networks` | The only networks in which a fixed next hop may be reached, whatever its name resolves to. | a list: an IP prefix such as 10.42.0.0/16 (at most 32 entries) |  | next attempt | queue, deliver |
| `smtp.final_delivery` | The next hop stores the mail. Without this field the route passes it on to another mail system. | true or false | `false` | next attempt | queue, deliver |
| `smtp.temporary_replies` | Regular expressions for permanent refusals of the next hop that should be treated as temporary. They are matched against the phase, code and text of the reply, such as "final 554 5.5.0 Protocol error". | a list: a string (at most 512 octets) (at most 32 entries) |  | next attempt | queue, deliver |
| `smtp.max_recipients` | The most recipients in one transaction. 0 sets no limit. | 0 to 100000 | `0` | next attempt | queue, deliver |
| `smtp.max_concurrency` | The most deliveries over this route at the same time. 0 takes queue.max_per_next_hop. | 0 to 100000 | `0` | next attempt | queue, deliver |
| `smtp.min_transaction_interval` | The shortest time between the starts of two deliveries over this route. | a duration, at most 1h |  | next attempt | queue, deliver |
| `smtp.chunking` | Sends the content with BDAT when the next hop offers CHUNKING. | true or false | `false` | next attempt | queue, deliver |
| `smtp.connection_reuse` | Whether one connection carries several messages. | a mapping, below |  | next attempt | queue, deliver |
| `smtp.provenance` | Tells an internal next hop where a message came from. Not possible with mail exchangers. | a mapping, below |  | next attempt | queue, deliver |
| `smtp.delivery_headers` | Header fields that are added to or removed from the delivered copy. | a mapping, below |  | next attempt | queue, deliver |
| `smtp.tls_policy` | How the connection is protected: none sends in the clear; may uses TLS when it is offered; encrypt demands it; verify also demands a valid certificate for the name of the next hop; fingerprint a certificate listed in smtp.spki_sha256; dane and dane_only follow TLSA records. The default is may, and none for a Unix socket. With mail exchangers DANE applies under every policy. | one of none, may, encrypt, verify, fingerprint, dane, dane_only |  | next attempt | queue, deliver |
| `smtp.tls_profile_ref` | The TLS profile for the connection: trust, versions and a possible client certificate. | a name in `tls.profiles` |  | next attempt | queue, deliver |
| `smtp.spki_sha256` | SHA-256 digests of the public keys that smtp.tls_policy: fingerprint accepts. | a list: a string (at most 95 octets) (at most 8 entries) |  | next attempt | queue, deliver |
| `smtp.policy_map_ref` | A lookup map that names an entry of smtp.tls_profiles for a next hop or, with mail exchangers, for a recipient domain. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.ehlo_name` | The name to introduce itself with. The setting of a route replaces that of the instance. | a DNS host name |  | next attempt | queue, deliver |
| `smtp.bind_ipv4` | The local IPv4 address for outgoing connections: an address, auto to let the system choose, or disabled to not use IPv4. The setting of a route replaces that of the instance. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.bind_ipv6` | The local IPv6 address for outgoing connections: an address, auto to let the system choose, or disabled to not use IPv6. The setting of a route replaces that of the instance. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.destination_limit_map_ref` | A lookup map that names an entry of smtp.rate_limits for a recipient domain. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.default_destination_limit_ref` | The entry of smtp.rate_limits for domains the map does not name. | a name in `smtp.rate_limits` |  | next attempt | queue, deliver |
| `smtp.auth` | How SwitchPost logs in to the next hop, such as a relay host of a provider. | a mapping, below |  | next attempt | queue, deliver |
| `forwarding.srsmail` | Settings of a route with routing.transport: srsmail. | a mapping, below |  | next attempt | queue, deliver |
| `grpc.endpoint` | The host and port of the gRPC relay listener of the other instance. | host:port |  | next attempt | queue, deliver |
| `grpc.destination_instance` | The name of the instance that must answer there. | a string (at most 128 octets) |  | next attempt | queue, deliver |
| `grpc.tls_profile_ref` | The TLS profile that verifies the relay host. With mtls it carries the client certificate. | a name in `tls.profiles` |  | next attempt | deliver |
| `grpc.auth` | How this instance identifies itself to the relay host. | a mapping, below |  | next attempt | deliver |
| `grpc.rpc_timeout` | How long one call may take. | a duration, 1s to 1h | `30s` | next attempt | deliver |
| `grpc.idle_timeout` | How long an unused connection stays open. | a duration, 1s to 24h | `15m` | next attempt | deliver |
| `grpc.keepalive` | Probes that keep a quiet connection alive. Off until an interval is set. | a mapping, below |  | next attempt | deliver |
| `grpc.window` | The window for grpc.max_rpc_attempts. | a duration, 1s to 1h | `1m` | next attempt | deliver |
| `grpc.max_rpc_attempts` | The most calls a deliver process starts to the host within the window, repeated ones included. | 1 to 1000000 | `300` | next attempt | deliver |

## `routing.routes → <name> → smtp.connection_reuse`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.enabled` | Keeps a connection open for further messages. | true or false | `false` | next attempt | queue, deliver |
| `smtp.max_transactions` | How many messages one connection carries at most. | 1 to 10000 | `50` | next attempt | queue, deliver |
| `smtp.idle_timeout` | How long an open connection waits for the next message. With 0s only a job that is ready at once can use the connection. | a duration, at most 5m |  | next attempt | queue, deliver |

## `routing.routes → <name> → smtp.provenance`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.xclient` | Sends the origin with XCLIENT, so that the next hop treats the message as if the original client had connected. | true or false | `false` | next attempt | queue, deliver |
| `smtp.xforward` | Sends the origin with XFORWARD, for the log of the next hop only. | true or false | `false` | next attempt | queue, deliver |
| `smtp.attributes` | Which facts about the original client are sent. | a list: one of NAME, ADDR, PORT, PROTO, HELO, IDENT, SOURCE (at most 7 entries) |  | next attempt | queue, deliver |
| `smtp.required` | Defers the delivery when the next hop does not take every listed attribute. Otherwise the message is sent and the gap is logged. | true or false | `false` | next attempt | queue, deliver |

## `routing.routes → <name> → smtp.delivery_headers`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.delivered_to` | Adds a Delivered-To field with the final recipient. Every recipient then gets a copy in a transaction of its own. | true or false | `false` | next attempt | queue, deliver |
| `smtp.x_original_to` | Adds an X-Original-To field with the address as it was received. Two received addresses of one mailbox then get a copy each. | true or false | `false` | next attempt | receive, queue, deliver |
| `smtp.return_path` | Adds a Return-Path field with the envelope sender. | true or false | `false` | next attempt | queue, deliver |
| `smtp.remove` | Header fields the delivered copy leaves out, such as those a filter added for internal use. Fields that signatures or tracing need are refused here. | a list: a string (at most 76 octets) (at most 64 entries) |  | next attempt | queue, deliver |

## `routing.routes → <name> → smtp.auth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.mechanism` | The SASL mechanism. The login needs a fixed next hop whose certificate is verified. | one of plain |  | next attempt | queue, deliver |
| `smtp.username` | The user name for the login. | a string (at most 256 octets) |  | next attempt | queue, deliver |
| `smtp.password` | The password for the login. | a protected file, `${file:/path}` |  | next attempt | queue, deliver |

## `routing.routes → <name> → forwarding.srsmail`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `forwarding.mode` | redirect forwards mail that a mailbox server redirects. return hands bounces to srsmail's return addresses back to it. | one of redirect, return | `redirect` | next attempt | receive, queue, deliver |
| `forwarding.token` | The bearer token for the srsmail service. | a protected file, `${file:/path}` |  | next attempt | queue, deliver |
| `forwarding.instance` | The name of this instance at the srsmail service. | a string (at most 64 octets) |  | next attempt | receive, queue, deliver |
| `forwarding.route` | The outgoing route srsmail uses. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `forwarding.signing_domain` | The domain in whose name srsmail signs the copies. | a DNS host name |  | next attempt | queue, deliver |
| `forwarding.require_tls` | Asks srsmail to send over TLS only. A message with REQUIRETLS asks for it in any case. | true or false |  | next attempt | queue, deliver |
| `forwarding.marker_field` | The header field by which the mailbox server marks a redirected message. | a string (at most 64 octets) | `X-Sieve-Redirected-From` | next attempt | receive, queue, deliver |
| `forwarding.unmarked_route_ref` | The route for messages without the marker, such as vacation replies of the same mailbox server. Without it such a message fails. | a name in `routing.routes` |  | next attempt | queue, deliver |
| `forwarding.timeout` | How long one call to the service may take. | a duration, 1s to 10m | `2m` | next attempt | queue, deliver |
| `forwarding.classic_local_route` | The srsmail route for a returned message whose target is in forwarding.local_domains and which carries no DKIM2 fields. Without it forwarding.route is used. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `forwarding.local_domains` | The own domains, for forwarding.classic_local_route. | a list: a DNS host name (at most 1024 entries) |  | next attempt | queue, deliver |
| `forwarding.max_message_bytes` | The largest message that is handed over. | 1024 to 268435456 | `52428800` | next attempt | queue, deliver |
| `forwarding.working_set_bytes` | The memory that all running calls of the route may use together. Further ones wait. | 1048576 to 68719476736 | `1073741824` | next attempt | queue, deliver |

## `routing.routes → <name> → grpc.auth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `grpc.method` | A shared secret that signs each call, a client certificate, or an OAuth 2.0 access token. | one of shared_secret, mtls, oauth2 |  | next attempt | deliver |
| `grpc.service_id` | The name under which the relay host knows this instance. | a string (at most 64 octets) |  | next attempt | deliver |
| `grpc.secret` | The shared secret. | a protected file, `${file:/path}` |  | next attempt | deliver |
| `grpc.tls_profile_ref` | The TLS profile of the connection. A listener needs a certificate in it, and a client CA for mtls. | a name in `tls.profiles` |  | next attempt | deliver |
| `grpc.token_url` | The token endpoint for grpc.method: oauth2. | an https URL without user information or fragment (at most 4096 octets) |  | next attempt | deliver |
| `grpc.token_tls_profile_ref` | The TLS profile that verifies the token endpoint. Without it the system roots apply. | a name in `tls.profiles` |  | next attempt | deliver |
| `grpc.client_id` | The client name at the token endpoint. | a string (at most 256 octets) |  | next attempt | deliver |
| `grpc.client_secret` | The secret that belongs to grpc.client_id. | a protected file, `${file:/path}` |  | next attempt | deliver |
| `grpc.scopes` | The scopes to ask for. | a list: a string (at most 128 octets) (at most 16 entries) |  | next attempt | deliver |

## `routing.routes → <name> → grpc.keepalive`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `grpc.interval` | The time between two probes. | a duration, 10s to 24h |  | next attempt | deliver |
| `grpc.timeout` | How long to wait for the answer to a probe before the connection counts as dead. | a duration, 1s to 5m | `20s` | next attempt | deliver |
| `grpc.permit_without_stream` | Sends probes even when no call is running. | true or false | `false` | next attempt | deliver |

## `routing.defaults`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `routing.relayhost_ref` | The route for all domains that are not served here. null sends that mail to the mail exchangers of the recipient domain. Without the field such recipients are refused. | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.relay_transport_ref` | The route for served domains of smtpd.recipient_class: relay without a route of their own. | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.mailbox_transport_ref` | The route for all other served domains without a route of their own. | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |

## `postgresql.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `postgresql.endpoint` | The server, as the path of its Unix socket such as /run/postgresql/.s.PGSQL.5432, or as host:port. | a string | **required** | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.password` | The password of the database role. Without it the server has to know the role by peer or certificate authentication. | a protected file, `${file:/path}` |  | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.tls_profile_ref` | The TLS profile that verifies the server's certificate for its name. It may also carry a client certificate. | a name in `tls.profiles` |  | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.database` | The name of the database. | a string (at most 63 octets) | **required** | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.username` | The database role to log in with. | a string (at most 63 octets) | **required** | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.connect_timeout` | How long establishing a connection may take. | a duration, 100ms to 1m | `2s` | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.statement_timeout` | How long one statement may take. | a duration, 100ms to 10m | `3s` | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.pool_size` | How many connections a process keeps at most. | 2 to 1000 | `8` | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.reserved_dispatch_connections` | How many connections of the pool are kept from the acceptance of new mail, so that running deliveries can always record their results. 0 reserves a quarter of the pool. | 0 to 999 | `0` | restart | queue, lookup, deliver, tlsrpt, jmap |
| `postgresql.durability` | What a confirmed write survives: a crash of the server with local, also the loss of the server with the remote levels, which need a synchronous standby. | one of local, remote_write, remote_apply | `local` | restart | queue, lookup, deliver, tlsrpt, jmap |

## `prometheus.scrape`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `prometheus.path` | The URL path that serves the metrics. | a clean absolute path (at most 64 octets) | `/metrics` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `prometheus.scrape_timeout` | How long one scrape may take. | a duration, 100ms to 1m | `3s` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `prometheus.tls_profile_ref` | Serves the metrics over HTTPS and demands a verified client certificate. The profile needs tls.client_auth: require_and_verify. | a name in `tls.profiles` |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |

## `otel.traces_batch`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `otel.buffer_spans` | How many finished spans wait for export at most. Further ones are dropped; mail never waits for them. | 16 to 1000000 | `2048` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.batch_spans` | How many spans one request carries at most. | 1 to 10000 | `256` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.interval` | The longest a finished span waits before it is sent. | a duration, 100ms to 1m | `2s` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |
| `otel.timeout` | How long one request to the collector may take. | a duration, 100ms to 30s | `3s` | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |

## `otel.tls`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `otel.tls_profile_ref` | The TLS profile for the connections to the collector. Without it the system roots verify the collector. | a name in `tls.profiles` |  | restart | receive, cleanup, queue, deliver, tlsrpt, mcp, jmap |

## `tls.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tls.min_version` | The oldest TLS version that is accepted. | one of 1.2, 1.3 | `1.2` | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.certificates` | The certificates to present, for example one with an ECDSA and one with an RSA key. A profile that only verifies servers needs none. | a list of mappings, below |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.sni` | Further certificates by the server name a client asks for. Any other name, or none, gets tls.certificates. The name selects a certificate and nothing else. | a mapping from names to mappings, below |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.reload` | How changed certificate files are noticed. | a mapping, below |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.client_auth` | Whether a client has to show a certificate. verify_if_given asks for one and records whether it was valid; only require_and_verify refuses a connection without a valid one. request asks without a CA, for rules that compare fingerprints. | one of none, request, verify_if_given, require_and_verify | `none` | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.client_ca_file` | The CA certificates that client certificates are verified against. | a clean absolute path |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.client_crl_file` | Revocation lists of the client CA. A revoked certificate, or one whose issuer has an expired list here, does not count as verified. The file is read again when it changes. | a clean absolute path |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.ca_file` | The CA certificates that servers are verified against when SwitchPost is the client. Without it the system roots apply. | a clean absolute path |  | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.verify_server` | Must be true. The field exists so that nobody looks for a switch to turn verification off. | true or false | `true` | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |

## `tls.profiles → <name> → tls.certificates[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tls.chain` | The certificate and its intermediates in PEM form, the own certificate first. | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.private_key` | The private key of the certificate in PEM form. | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |

## `tls.profiles → <name> → tls.sni → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tls.certificates` | The certificates to present, for example one with an ECDSA and one with an RSA key. A profile that only verifies servers needs none. | a list of mappings, below | **required** | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |

## `tls.profiles → <name> → tls.sni → <name> → tls.certificates[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tls.chain` | The certificate and its intermediates in PEM form, the own certificate first. | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |
| `tls.private_key` | The private key of the certificate in PEM form. | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |

## `tls.profiles → <name> → tls.reload`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tls.check_interval` | How often the certificate and key files are checked for a change. A new set is used only when all of it is valid, so renewed certificates need no reload. | a duration, 1s to 24h | `5m` | restart | receive, deliver, tlsrpt, queue, lookup, mcp, jmap |

## `ldap.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `ldap.endpoints` | The directory servers, tried in order. | a list: a string (at most 512 octets) (at most 8 entries) | **required** | restart | lookup |
| `ldap.tls_mode` | TLS from the first byte, STARTTLS, or none. none is allowed only on a Unix socket or a loopback address. | one of implicit, starttls, none | `implicit` | restart | lookup |
| `ldap.tls_profile_ref` | The TLS profile that verifies the server. It may also carry a client certificate. | a name in `tls.profiles` |  | restart | lookup |
| `ldap.bind` | How to log in: with a name and password, with the identity of the socket or client certificate, or not at all. | one of simple, external, anonymous | `simple` | restart | lookup |
| `ldap.bind_dn` | The name to log in with. | a string |  | restart | lookup |
| `ldap.bind_password` | The password that belongs to ldap.bind_dn. | a protected file, `${file:/path}` |  | restart | lookup |
| `ldap.connect_timeout` | How long establishing a connection may take. | a duration, 100ms to 1m | `2s` | restart | lookup |
| `ldap.idle_timeout` | How long an unused connection stays open. | a duration, 1s to 1h | `1m` | restart | lookup |
| `ldap.pool_size` | How many connections are kept at most. | 1 to 1000 | `8` | restart | lookup |

## `mysql.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `mysql.endpoint` | The server, as host:port or as the path of its Unix socket. | a string (at most 512 octets) | **required** | restart | lookup |
| `mysql.database` | The name of the database. | a string (at most 64 octets) | **required** | restart | lookup |
| `mysql.username` | The user to log in with. | a string (at most 80 octets) | **required** | restart | lookup |
| `mysql.password` | The password of the user. | a protected file, `${file:/path}` |  | restart | lookup |
| `mysql.tls_profile_ref` | The TLS profile that verifies the server. Only a Unix socket or a loopback address may do without. | a name in `tls.profiles` |  | restart | lookup |
| `mysql.connect_timeout` | How long establishing a connection may take. | a duration, 100ms to 1m | `2s` | restart | lookup |
| `mysql.statement_timeout` | How long one query may take. | a duration, 100ms to 10m | `3s` | restart | lookup |
| `mysql.pool_size` | How many connections are kept at most. | 1 to 1000 | `8` | restart | lookup |

## `redis.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `redis.mode` | The kind of installation. Only a single server is supported. | one of standalone | `standalone` | restart | lookup |
| `redis.addresses` | The server, as host:port or as the path of its Unix socket. | a list: a string (at most 512 octets) (at most 1 entries) | **required** | restart | lookup |
| `redis.username` | The user to log in with. | a string (at most 128 octets) |  | restart | lookup |
| `redis.password` | The password of the user. | a protected file, `${file:/path}` |  | restart | lookup |
| `redis.tls_profile_ref` | The TLS profile that verifies the server. Only a Unix socket or a loopback address may do without. | a name in `tls.profiles` |  | restart | lookup |
| `redis.database` | The number of the database. | 0 to 1000000 | `0` | restart | lookup |
| `redis.connect_timeout` | How long establishing a connection may take. | a duration, 100ms to 1m | `2s` | restart | lookup |
| `redis.idle_timeout` | How long an unused connection stays open. | a duration, 1s to 1h | `1m` | restart | lookup |
| `redis.pool_size` | How many connections are kept at most. | 1 to 1000 | `8` | restart | lookup |

## `dns.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dns.servers` | The addresses of the resolvers. They must validate DNSSEC unless dns.dnssec says otherwise. | a list: an IP address without zone (at most 8 entries) | **required** | restart | deliver, tlsrpt, receive |
| `dns.port` | The port of the resolvers. The default is 853 with TLS and 53 without. | 1 to 65535 |  | restart | deliver, tlsrpt, receive |
| `dns.transport` | How the resolvers are asked. udp and tcp are allowed for loopback addresses only, because nobody else may change the answers on the way. | one of udp, tcp, tls | `tls` | restart | deliver, tlsrpt, receive |
| `dns.server_name` | The name that must be in the certificate of the resolver. Required with TLS. | a DNS host name |  | restart | deliver, tlsrpt, receive |
| `dns.tls_profile_ref` | The TLS profile that verifies the resolver. Required with TLS. | a name in `tls.profiles` |  | restart | deliver, tlsrpt, receive |
| `dns.dnssec` | Who validates DNSSEC: the resolver, whose AD bit is then trusted, or this process itself, from the trust anchors of the root down. | one of trusted_validator, local_validator | `trusted_validator` | restart | deliver, tlsrpt, receive |
| `dns.trust_anchor_file` | Trust anchors for local_validator as DS records in zone file form. Without it the built-in anchors of the root apply. | a clean absolute path |  | restart | deliver, tlsrpt, receive |
| `dns.attempts` | How often a question is asked in total, over all servers. | 1 to 8 | `2` | restart | deliver, tlsrpt, receive |
| `dns.timeout` | The time for everything one domain needs, mail exchangers and addresses together. | a duration, 100ms to 30s | `5s` | restart | deliver, tlsrpt, receive |
| `dns.cache_entries` | How many answers each role keeps in memory. 0 keeps none. | 0 to 10000000 | `10000` | restart | deliver, tlsrpt, receive |
| `dns.cache_max_ttl` | The longest an answer is kept, even if its record allows more. | a duration, 1s to 24h | `1h` | restart | deliver, tlsrpt, receive |

## `tlsrpt.organizations → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tlsrpt.endpoint` | The host and port of the reporting service, reached over HTTPS. | host:port | **required** | restart | deliver, tlsrpt |
| `tlsrpt.tls_profile_ref` | The TLS profile for this connection. Its client certificate tells the service who is reporting. | a name in `tls.profiles` | **required** | restart | deliver, tlsrpt |
| `tlsrpt.batch_interval` | How often deliver sends its collected findings to the service. | a duration, 1s to 1h | `1m` | restart | deliver, tlsrpt |
| `tlsrpt.max_batch_bytes` | The largest batch of findings in one request. | 4096 to 16777216 | `1048576` | restart | deliver, tlsrpt |
| `tlsrpt.max_entries` | The most separate findings one batch holds. | 1 to 100000 | `1000` | restart | deliver, tlsrpt |
| `tlsrpt.max_pending_bytes` | The memory deliver uses for findings the service has not taken yet. When it is full, findings are lost; mail never waits for them. | 65536 to 1073741824 | `67108864` | restart | deliver, tlsrpt |
| `tlsrpt.timeout` | How long handing over one batch may take. | a duration, 100ms to 1m | `5s` | restart | deliver, tlsrpt |
| `tlsrpt.sender` | The contact address in the reports. Its domain is named as the organization that submits them. | a mail address such as postmaster@example.org (at most 320 octets) |  | restart | deliver, tlsrpt |
| `tlsrpt.sources` | The names in client certificates that may report for this organization. | a list: a string (at most 255 octets) (at most 1024 entries) |  | restart | deliver, tlsrpt |
| `tlsrpt.storage` | Where the service keeps findings: in tlsrpt.directory, which has one owner, or in PostgreSQL, which several services can share. | one of local, postgresql | `local` | restart | deliver, tlsrpt |
| `tlsrpt.storage_profile_ref` | The PostgreSQL connection for tlsrpt.storage: postgresql. | a name in `postgresql.profiles` |  | restart | deliver, tlsrpt |
| `tlsrpt.directory` | The directory for tlsrpt.storage: local. | a clean absolute path |  | restart | deliver, tlsrpt |
| `tlsrpt.retention` | How long findings and reports are kept. It must be long enough for the last retry of a report. | a duration, 48h to 8760h | `168h` | restart | deliver, tlsrpt |
| `tlsrpt.retry_window` | How long the service tries to deliver a report. | a duration, 1h to 72h | `24h` | restart | deliver, tlsrpt |
| `tlsrpt.transports` | The kinds of report addresses that are served. Without it only https. mailto needs a DKIM key and tlsrpt.submission. | a list: one of https, mailto (at most 2 entries) |  | restart | deliver, tlsrpt |
| `tlsrpt.dkim_selector` | The DKIM selector for reports sent by mail. | a DNS host name (at most 63 octets) |  | restart | deliver, tlsrpt |
| `tlsrpt.dkim_key` | The private DKIM key for reports sent by mail. | a protected file, `${file:/path}` |  | restart | deliver, tlsrpt |
| `tlsrpt.receive_reports` | Takes the reports that others send over HTTPS about tlsrpt.receive_domains. | true or false | `false` | restart | deliver, tlsrpt |
| `tlsrpt.receive_domains` | The own domains about which reports are accepted. | a list: a DNS host name (at most 253 octets) (at most 10000 entries) |  | restart | deliver, tlsrpt |
| `tlsrpt.receive_directory` | The directory in which received reports are kept for tlsrpt.retention. | a clean absolute path |  | restart | deliver, tlsrpt |
| `tlsrpt.receive_max_bytes` | The space received reports may take. | 1048576 to 1099511627776 | `268435456` | restart | deliver, tlsrpt |

## `tlsrpt.service`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `tlsrpt.listen` | The address on which the service takes findings from deliver. Without it there is no service. | host:port |  | restart | tlsrpt |
| `tlsrpt.metrics_listen` | The address on which the service serves its metrics. | host:port |  | restart | tlsrpt |
| `tlsrpt.tls_profile_ref` | The TLS profile for this connection. Its client certificate tells the service who is reporting. | a name in `tls.profiles` |  | restart | tlsrpt |
| `tlsrpt.dns_profile_ref` | The resolver with which the service finds where reports go. | a name in `dns.profiles` |  | restart | tlsrpt |
| `tlsrpt.follow_up` | How long after the end of a day (UTC) the service waits for late findings before it fixes the reports of that day. | a duration, 1s to 12h | `1h` | restart | tlsrpt |
| `tlsrpt.submission` | The mail server that takes reports for mailto addresses. | host:port |  | restart | tlsrpt |
| `tlsrpt.submission_tls_profile_ref` | The TLS profile that verifies this mail server. Required except on loopback. | a name in `tls.profiles` |  | restart | tlsrpt |
| `tlsrpt.receive_listen` | The address on which reports of others are taken. Unlike tlsrpt.listen it faces the Internet. | host:port |  | restart | tlsrpt |
| `tlsrpt.receive_tls_profile_ref` | The TLS profile with the certificate for tlsrpt.receive_listen. | a name in `tls.profiles` |  | restart | tlsrpt |

## `mcp.service`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `mcp.listen` | The address on which the endpoint takes requests. Without it there is no service. | host:port |  | restart | mcp |
| `mcp.metrics_listen` | The address on which the endpoint serves its metrics. | host:port |  | restart | mcp |
| `mcp.tls_profile_ref` | The TLS profile with the certificate of the listener. Without it the listener speaks plain HTTP and serves only mcp.trusted_proxies. | a name in `tls.profiles` |  | restart | mcp |
| `mcp.trusted_proxies` | The networks of the reverse proxies in front of the endpoint. Their X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host fields are believed, so they must replace what a client sent. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | restart | mcp |
| `mcp.allowed_hosts` | The host names under which the endpoint may be reached. Without it that is the host of mcp.resource. | a list: a string (at most 255 octets) (at most 16 entries) |  | restart | mcp |
| `mcp.allowed_origins` | The web origins whose pages may send requests. Without it any request with an Origin field is refused. The endpoint sends no CORS fields, so a page of another host also needs a proxy that adds them. | a list: an https URL without user information or fragment (at most 16 entries) |  | restart | mcp |
| `mcp.oauth` | Whose access tokens the endpoint accepts and how it checks them. | a mapping, below |  | restart | mcp |
| `mcp.principals` | The people and groups who may use the endpoint. A person whom several entries name may see the instances of all of them. | a list of mappings, below |  | restart | mcp |
| `mcp.limits` | Bounds on the use of the endpoint. | a mapping, below |  | restart | mcp |
| `mcp.instances` | The instances the endpoint asks, by their name in core.instances of their own configuration. They may come from different configuration files. | a mapping from names to mappings, below |  | restart | mcp |

## `mcp.service → mcp.oauth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `mcp.resource` | The public URL of the endpoint. Tokens must be issued for exactly this URL, and its path is the path of the endpoint. | an https URL without user information or fragment |  | restart | mcp |
| `mcp.issuer` | The issuer a token must name. Clients learn from the endpoint that they get their tokens there. | an https URL without user information or fragment |  | restart | mcp |
| `mcp.scopes` | The scopes of which a token must have one. Without it that is switchpost:inspect. | a list: a string (at most 128 octets) (at most 16 entries) |  | restart | mcp |
| `mcp.clients` | The OAuth clients whose users may use the endpoint. | a list: a string (at most 255 octets) (at most 64 entries) |  | restart | mcp |
| `mcp.introspection_url` | The endpoint of the issuer that says whether a token is valid (RFC 7662). | an https URL without user information or fragment |  | restart | mcp |
| `mcp.tls_profile_ref` | The TLS profile that verifies the introspection endpoint. Without it the certificate authorities of the system count. | a name in `tls.profiles` |  | restart | mcp |
| `mcp.client_id` | The client as which the endpoint asks the issuer about tokens. | a string (at most 255 octets) |  | restart | mcp |
| `mcp.client_secret` | The secret that belongs to mcp.client_id. | a protected file, `${file:/path}` |  | restart | mcp |
| `mcp.timeout` | How long one question to the issuer may take. | a duration, 100ms to 30s | `5s` | restart | mcp |
| `mcp.principal_claim` | The claim that mcp.identity is compared with. | a string (at most 64 octets) | `sub` | restart | mcp |
| `mcp.groups_claim` | The claim that mcp.group is compared with. | a string (at most 64 octets) | `groups` | restart | mcp |

## `mcp.service → mcp.principals[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `mcp.identity` | One person, as the claim mcp.principal_claim names them. | a string (at most 255 octets) |  | restart | mcp |
| `mcp.group` | Everybody in this group. An entry has either a person or a group. | a string (at most 255 octets) |  | restart | mcp |
| `mcp.instances` | The instances these people may see. Without it all. | a list: a string (at most 255 octets) (at most 64 entries) |  | restart | mcp |

## `mcp.service → mcp.limits`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `mcp.timeout` | How long one tool call may take. | a duration, 100ms to 1m | `15s` | restart | mcp |
| `mcp.max_concurrent` | How many requests the endpoint works on at once. | 1 to 64 | `8` | restart | mcp |
| `mcp.max_concurrent_per_principal` | How many of them may come from one person. | 1 to 64 | `2` | restart | mcp |
| `mcp.max_request_bytes` | The largest request. | 1024 to 1048576 | `65536` | restart | mcp |
| `mcp.max_response_bytes` | The largest result of a tool, counted with the text copy that MCP asks for. A larger one is refused with a hint to ask for less. | 4096 to 16777216 | `1048576` | restart | mcp |
| `mcp.failed_auth_per_minute` | How many invalid tokens one client address may send in a minute before it has to wait. | 1 to 10000 | `30` | restart | mcp |

## `mcp.service → mcp.instances → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `mcp.runtime_directory` | The core.runtime_directory of the instance, where the management sockets are. | a clean absolute path | **required** | restart | mcp |
| `mcp.receive_uid` | The user ID that must serve the management socket of receive; the endpoint refuses to talk to another. -1 stands for its own user. | -1 to 4294967295 | `-1` | restart | mcp |
| `mcp.cleanup_uid` | The same for cleanup. | -1 to 4294967295 | `-1` | restart | mcp |
| `mcp.queue_uid` | The same for the queue manager. | -1 to 4294967295 | `-1` | restart | mcp |
| `mcp.deliver_uid` | The same for deliver. | -1 to 4294967295 | `-1` | restart | mcp |

## `jmap.service`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.listen` | The address of the listener. | host:port |  | restart | jmap |
| `jmap.metrics_listen` | The address on which the server serves its metrics. | host:port |  | restart | jmap |
| `jmap.tls_profile_ref` | The TLS profile with the certificate of the listener. | a name in `tls.profiles` |  | restart | jmap |
| `jmap.trusted_proxies` | The networks of the proxies in front of the server. A connection from there must start with a PROXY protocol version 2 header, which names the client. Connections from elsewhere must have none. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | restart | jmap |
| `jmap.public_url` | The public origin of the JMAP service, which the session names in its URLs. Behind a front end that joins several products it is the front end's. | an https URL without user information or fragment (at most 512 octets) |  | restart | jmap |
| `jmap.authentication` | How the server checks who is asking. | a mapping, below |  | restart | jmap |
| `jmap.storage_profile_ref` | The PostgreSQL profile of the database that keeps identities and submissions. Several servers may share it. | a name in `postgresql.profiles` |  | restart | jmap |
| `jmap.mail_store` | The JMAP server that keeps the users' mail, from which the server reads the messages to send. | a mapping, below |  | restart | jmap |
| `jmap.handoff` | The instance that sends the mail, through its jmap.submit. | a mapping, below |  | restart | jmap |
| `jmap.max_delayed_send` | The longest delay a client may ask for when it sends a message. 0s offers no delayed sending. | a duration, 0s to 744h | `168h` | restart | jmap |
| `jmap.retention` | How long a submission stays visible after its end. | a duration, 1h to 8760h | `168h` | restart | jmap |
| `jmap.limits` | Bounds on the use of the server. | a mapping, below |  | restart | jmap |

## `jmap.service → jmap.authentication`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.nauthilus_profile_ref` | The Nauthilus profile that checks passwords and tokens and knows the addresses of the users. It needs nauthilus.password, and nauthilus.oauth for access tokens. | a name in `nauthilus.profiles` |  | restart | jmap |
| `jmap.timeout` | How long one question to Nauthilus may take. | a duration, 100ms to 1m | `5s` | restart | jmap |
| `jmap.address_attributes` | The attributes of a user at Nauthilus that hold the addresses the user may send from. Without it that is mail. | a list: a string (at most 128 octets) (at most 16 entries) |  | restart | jmap |

## `jmap.service → jmap.mail_store`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.session_url` | The JMAP session resource of the mail store. The user's credentials go to this origin and nowhere else. | an https URL without user information or fragment (at most 512 octets) |  | restart | jmap |
| `jmap.tls_profile_ref` | The TLS profile that verifies the mail store. Without it the certificate authorities of the system count. | a name in `tls.profiles` |  | restart | jmap |
| `jmap.timeout` | How long one request to the mail store may take. | a duration, 1s to 5m | `30s` | restart | jmap |

## `jmap.service → jmap.handoff`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.endpoint` | The address and port of jmap.submit. Its host must stand in the certificate there. | host:port |  | restart | jmap |
| `jmap.instance` | The name of the instance as its own configuration has it. | a string (at most 255 octets) |  | restart | jmap |
| `jmap.tls_profile_ref` | The TLS profile with the client certificate that jmap.submit expects. | a name in `tls.profiles` |  | restart | jmap |
| `jmap.timeout` | How long one handoff of a message may take. | a duration, 1s to 5m | `1m` | restart | jmap |

## `jmap.service → jmap.limits`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.max_recipients` | The most recipients of one submission. | 1 to 1000 | `100` | restart | jmap |
| `jmap.max_message_bytes` | The largest message. | 1024 to 1073741824 | `52428800` | restart | jmap |
| `jmap.max_concurrent` | How many requests the server works on at once. | 1 to 1024 | `32` | restart | jmap |
| `jmap.max_concurrent_per_account` | How many of them may come from one account. | 1 to 64 | `4` | restart | jmap |
| `jmap.max_event_streams` | How many clients may wait for changes at once. | 1 to 65536 | `1024` | restart | jmap |
| `jmap.max_pending_per_account` | How many submissions of an account may wait for their time or for the instance. | 1 to 10000 | `100` | restart | jmap |
| `jmap.max_pending_bytes_per_account` | How much their messages may take altogether. | 1048576 to 1099511627776 | `268435456` | restart | jmap |
| `jmap.max_pending_bytes` | How much the waiting messages of all accounts may take. Submissions at the same moment can exceed it by their own size. | 1048576 to 1099511627776 | `4294967296` | restart | jmap |

## `lookup.helper`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.socket` | The Unix socket on which the program answers. | a clean absolute path |  | restart | lookup |
| `lookup.peer_uids` | The user IDs that may ask. Without it only the user of the program itself. | a list: a 64-bit integer (at most 64 entries) |  | restart | lookup |
| `lookup.max_query_bytes` | The longest question. | 16 to 1048576 | `10000` | restart | lookup |
| `lookup.max_reply_bytes` | The longest answer. | 16 to 1048576 | `100000` | restart | lookup |
| `lookup.max_length_digits` | How many digits the length of a request may have, which bounds what is read before it is checked. | 1 to 10 | `10` | restart | lookup |
| `lookup.idle_timeout` | How long an unused connection stays open. | a duration, 1s to 1h | `1m` | restart | lookup |
| `lookup.max_connections` | The most connections at the same time. | 1 to 10000 | `64` | restart | lookup |
| `lookup.providers` | The maps the program offers, by the name clients ask for. | a mapping from names to mappings, below |  | restart | lookup |

## `lookup.helper → lookup.providers → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.type` | The kind of database. | one of postgresql, ldap, mysql, mariadb, redis | **required** | restart | lookup |
| `lookup.profile_ref` | The connection to use, an entry of the profiles of that kind. | a string (at most 64 octets) | **required** | restart | lookup |
| `lookup.base_dn` | Where the LDAP search begins. | a string |  | restart | lookup |
| `lookup.scope` | How deep the LDAP search goes. | one of sub, one, base |  | restart | lookup |
| `lookup.attributes` | The LDAP attributes whose values are the answer. | a list: a string (at most 128 octets) (at most 16 entries) |  | restart | lookup |
| `lookup.query` | The query. The key is passed as data, never as part of the text of the query. | a string (at most 4096 octets) | **required** | restart | lookup |
| `lookup.timeout` | How long one query may take. | a duration, 10ms to 1m | `3s` | restart | lookup |
| `lookup.max_rows` | The most rows of an answer. More of them are an error. | 1 to 10000 | `100` | restart | lookup |

## `smtp.rate_limits → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.windows` | Sliding windows that all have to hold, such as one per minute and one per day. | a list of mappings, below | **required** | restart | deliver |

## `smtp.rate_limits → <name> → smtp.windows[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.window` | The length of the window. | a duration, 1s to 24h | **required** | restart | deliver |
| `smtp.max_recipient_attempts` | The most recipients attempted within the window. | 1 to 100000000 | **required** | restart | deliver |

## `smtpd.rate_limits → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.key` | Whom the quota counts: the account after a login, or the address of the client. | one of authenticated_account, client_ip | **required** | restart | queue |
| `smtpd.windows` | Sliding windows that all have to hold, such as one per hour and one per day. | a list of mappings, below | **required** | restart | queue |

## `smtpd.rate_limits → <name> → smtpd.windows[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.window` | The length of the window. All limits of the entry count within it. | a duration, 1s to 744h | **required** | restart | queue |
| `smtpd.max_messages` | The most messages within the window. | 1 to 100000000 |  | restart | queue |
| `smtpd.max_accepted_recipients` | The most accepted RCPT commands within the window. | 1 to 1000000000 |  | restart | queue |
| `smtpd.max_final_recipients` | The most recipients within the window, counted after aliases are expanded. | 1 to 1000000000 |  | restart | queue |

## `dsn.templates → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dsn.failure` | The text of failure reports. | a mapping, below |  | next attempt | queue |
| `dsn.delay` | The text of delay notices. | a mapping, below |  | next attempt | queue |

## `dsn.templates → <name> → dsn.failure`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dsn.subject` | The subject of the report. | a string (at most 150 octets) |  | next attempt | queue |
| `dsn.body` | The explanation at the beginning of the report. The machine-readable part is not affected. | a text (at most 4000 octets) |  | next attempt | queue |

## `dsn.templates → <name> → dsn.delay`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dsn.subject` | The subject of the report. | a string (at most 150 octets) |  | next attempt | queue |
| `dsn.body` | The explanation at the beginning of the report. The machine-readable part is not affected. | a text (at most 4000 octets) |  | next attempt | queue |

## `nauthilus.profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.password` | How user names and passwords are checked (PLAIN and LOGIN). | a mapping, below |  | restart | receive, jmap |
| `nauthilus.oauth` | How access tokens are checked (OAUTHBEARER and XOAUTH2). | a mapping, below |  | restart | receive, jmap |

## `nauthilus.profiles → <name> → nauthilus.password`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.tenant` | The Nauthilus tenant for checks and lookups. Without it the service uses the default of its listener. | a string (at most 63 octets) |  | restart | receive, jmap |
| `nauthilus.protocol` | The protocol spoken with the service. | one of grpc | `grpc` | restart | receive, jmap |
| `nauthilus.endpoint` | The host and port of the service. | host:port |  | restart | receive, jmap |
| `nauthilus.server_name` | The name that must be in the certificate of the service, if it is not the host of the endpoint. | a DNS host name |  | restart | receive, jmap |
| `nauthilus.tls_profile_ref` | The TLS profile that verifies the service. | a name in `tls.profiles` |  | restart | receive, jmap |
| `nauthilus.service_auth` | How SwitchPost itself logs in to the service. These credentials have nothing to do with those of users. | a mapping, below |  | restart | receive, jmap |
| `nauthilus.account_id_source` | Which field of the answer holds the stable account ID. The name the user typed is never used as the account. | one of account_field, unique_user_id_field | `account_field` | restart | receive, jmap |

## `nauthilus.profiles → <name> → nauthilus.password → nauthilus.service_auth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.method` | A user name and password, a fixed token, or tokens obtained with client credentials. | one of basic, bearer, client_credentials |  | restart | receive, jmap |
| `nauthilus.username` | The user name for nauthilus.method: basic. | a protected file, `${file:/path}` |  | restart | receive, jmap |
| `nauthilus.password` | The password for nauthilus.method: basic. | a protected file, `${file:/path}` |  | restart | receive, jmap |
| `nauthilus.token` | The token for nauthilus.method: bearer. | a protected file, `${file:/path}` |  | restart | receive, jmap |
| `nauthilus.token_url` | The token endpoint for nauthilus.method: client_credentials. | an https URL without user information or fragment |  | restart | receive, jmap |
| `nauthilus.client_id` | The client name at the token or introspection endpoint. | a protected file, `${file:/path}` |  | restart | receive, jmap |
| `nauthilus.client_secret` | The secret that belongs to nauthilus.client_id. | a protected file, `${file:/path}` |  | restart | receive, jmap |
| `nauthilus.client_auth` | Whether the client secret is sent in the Authorization header or in the body of the request. | one of client_secret_basic, client_secret_post |  | restart | receive, jmap |
| `nauthilus.scopes` | The scopes to ask for. | a list: a string (at most 128 octets) (at most 16 entries) |  | restart | receive, jmap |

## `nauthilus.profiles → <name> → nauthilus.oauth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.introspection_url` | The endpoint that says whether a token is valid (RFC 7662). | an https URL without user information or fragment |  | restart | receive, jmap |
| `nauthilus.tls_profile_ref` | The TLS profile that verifies the service. | a name in `tls.profiles` |  | restart | receive, jmap |
| `nauthilus.service_auth` | How SwitchPost itself logs in to the service. These credentials have nothing to do with those of users. | a mapping, below |  | restart | receive, jmap |
| `nauthilus.account_claim` | The claim that holds the stable account ID. | a string (at most 64 octets) |  | restart | receive, jmap |
| `nauthilus.issuer` | The issuer a token must name. | a string (at most 512 octets) |  | restart | receive, jmap |
| `nauthilus.audience` | The audience a token must name. | a string (at most 512 octets) |  | restart | receive, jmap |
| `nauthilus.scope` | The scope a token must have before it may be used to send mail. | a string (at most 128 octets) |  | restart | receive, jmap |

## `nauthilus.profiles → <name> → nauthilus.oauth → nauthilus.service_auth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.method` | A user name and password, a fixed token, or tokens obtained with client credentials. | one of client_secret_basic | `client_secret_basic` | restart | receive, jmap |
| `nauthilus.client_id` | The client name at the token or introspection endpoint. | a protected file, `${file:/path}` |  | restart | receive, jmap |
| `nauthilus.client_secret` | The secret that belongs to nauthilus.client_id. | a protected file, `${file:/path}` |  | restart | receive, jmap |

## `core.instances → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `core.hostname` | The full DNS name of the instance. It appears in the greeting, in Received fields and in reports. | a DNS host name | **required** | restart | receive, cleanup, queue, deliver |
| `core.postmaster` | The address of the person responsible for the mail system. It receives alerts, and mail to postmaster where no mailbox of that name exists. | a mail address such as postmaster@example.org (at most 320 octets) |  | next session | receive, queue |
| `core.condition_sets` | Named lists of networks and strings that rules refer to instead of repeating them. A set of an instance replaces the global set of the same type and name. | a mapping, below |  | next session | receive |
| `core.soft_bounce` | For tests and migrations: policy refusals that would be permanent are answered as temporary, and permanent delivery failures are retried within the lifetime of the message instead of being returned. | true or false | `false` | next transaction | receive, queue |
| `dsn.double_bounce_recipient` | The address told about a report that could itself not be delivered. Without it core.postmaster. | a mail address such as postmaster@example.org (at most 320 octets) |  | next attempt | queue |
| `dsn.delay_notice` | Whether and when a sender learns that a message is delayed. | a mapping, below |  | next attempt | queue |
| `dsn.failure_report` | What a failure report returns of the original message. | a mapping, below |  | next attempt | queue |
| `dsn.template_ref` | The entry of dsn.templates to use. Without it the built-in English texts apply. | a name in `dsn.templates` |  | next attempt | queue |
| `smtpd.max_connections` | The most client connections at the same time, for the instance and for one listener. A listener without a value takes that of the instance. | 1 to 1000000 | `100` | next session | receive |
| `smtpd.max_tls_handshakes` | The most TLS handshakes at the same time. A further STARTTLS gets a temporary refusal, a further connection with implicit TLS is closed. | 1 to 1000000 | `1000` | next session | receive |
| `smtpd.postmaster_target` | Who gets mail to postmaster where no mailbox of that name exists. Without it core.postmaster. | a mail address such as postmaster@example.org (at most 320 octets) |  | next transaction | receive |
| `smtpd.extensions` | The SMTP extensions that may be offered. Without it all but CHUNKING, which is offered only when it is listed. A listener offers an extension only where it makes sense. | a list: one of SIZE, 8BITMIME, PIPELINING, ENHANCEDSTATUSCODES, SMTPUTF8, DSN, STARTTLS, REQUIRETLS, LIMITS, AUTH, CHUNKING (at most 16 entries) |  | next session | receive |
| `smtpd.listeners` | The addresses on which mail is accepted. The name of a listener appears in logs, metrics and rules. | a mapping from names to mappings, below |  | next session | receive |
| `smtpd.limits` | Limits on sessions and messages. | a mapping, below |  | next session | receive |
| `smtpd.admission` | What a client may try, counted over all of its sessions and before any work is done. | a mapping, below |  | next session | receive |
| `smtpd.timeouts` | How long the steps of a session may take. | a mapping, below |  | next session | receive |
| `smtpd.inbound_domains` | The domains this instance accepts mail for. An entry with a fixed name comes before one with a map. | a list of mappings, below |  | next transaction | receive, cleanup, queue |
| `smtpd.relay_default` | What happens to a recipient no relay rule decides. | one of reject, permit | `reject` | next transaction | receive |
| `smtpd.relay_rules` | Who may send to whom. The first matching rule decides, before any other check of the recipient. Without rules the served domains are open to everyone and nothing else is. | a list of mappings, below |  | next transaction | receive |
| `smtpd.mail_from_default` | What happens to a sender no rule decides. | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.mail_from_rules` | Checks of the envelope sender, in order. | a list of mappings, below |  | next transaction | receive |
| `smtpd.rcpt_default` | What happens to a recipient no rule decides. | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.reject_policy` | Whether a refusal for a certain reason is permanent or temporary. | a list of mappings, below |  | next transaction | receive |
| `smtpd.unknown_recipient_reply` | How much a refusal of an unknown recipient reveals: a general text, the reason, or also the address. | one of generic, reason, address | `generic` | next transaction | receive |
| `smtpd.reject_footers` | Texts added to refusals, such as where to find help. | a list of mappings, below |  | next transaction | receive |
| `smtpd.rcpt_rules` | Checks of each recipient, in order. They run after the relay rules and the recipient map and cannot permit what those refused. | a list of mappings, below |  | next transaction | receive |
| `smtpd.restriction_classes` | Names for actions. An access map whose answer is exactly such a name has the effect of the action. | a mapping from names to: a string (at most 320 octets) (at most 32 entries) |  | next transaction | receive |
| `smtpd.connect_default` | What happens to a connection no rule decides. | one of permit, reject | `permit` | next session | receive |
| `smtpd.connect_rules` | Checks of a new connection, in order. | a list of mappings, below |  | next session | receive |
| `smtpd.helo_default` | What happens to a HELO or EHLO no rule decides. | one of permit, reject | `permit` | next session | receive |
| `smtpd.helo_rules` | Checks of the HELO or EHLO command, in order. | a list of mappings, below |  | next session | receive |
| `smtpd.before_data_default` | What happens before the content if no rule decides. | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.before_data_rules` | Checks after the last recipient and before the content, in order. | a list of mappings, below |  | next transaction | receive |
| `smtpd.end_of_message_default` | What happens after the content if no rule decides. | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.end_of_message_rules` | Checks of the complete message, in order. Content filters usually run here. | a list of mappings, below |  | next transaction | receive |
| `smtpd.end_of_headers_default` | What happens after the header section if no rule decides. | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.end_of_headers_rules` | Checks of the header section, in order, such as whether the account may use the visible sender. | a list of mappings, below |  | next transaction | receive |
| `lookup.maps` | Named tables that rules, domains, aliases and routes refer to. | a mapping from names to mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.connections` | Named connections to lookup services. | a mapping from names to mappings, below |  | next transaction | receive, deliver |
| `policy.services` | Named policy services with the Postfix SMTP access policy protocol, asked by rules with smtpd.policy_service_ref. | a mapping from names to mappings, below |  | next transaction | receive |
| `nauthilus.policies` | Named policies of the Nauthilus Generic Policy API that rules ask with smtpd.nauthilus_ref. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.filters` | Named Milter filters, run by rules with smtpd.milter_ref. | a mapping from names to mappings, below |  | next transaction | receive |
| `hooks.registrations` | Named scanners with the MTA Hooks interface (draft-03). Rules ask them with smtpd.mta_hook_ref, deliver with smtp.outbound_hooks. | a mapping from names to mappings, below |  | next transaction | receive, deliver |
| `lua.root` | The directory with the Lua scripts. Only the administrator may be able to write to it. | a clean absolute path (at most 4096 octets) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.platform` | Technical limits of the workers that run the scripts. | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.worker` | The processes that run the scripts, separate from the mail process. | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.budget` | What one call may use. A binding may set limits of its own. | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.bindings` | Named scripts with what they may see and do. Rules run them with smtpd.lua_ref, smtp.lua_ref or cleanup.lua_ref. | a mapping from names to mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.calls` | Scripts that run at stages without a rule list, in order. | a list of mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `smtpd.finding_sources` | The filters whose results for SPF, DKIM, DMARC and ARC rules may use. | a list of mappings, below |  | next transaction | receive |
| `smtpd.authserv_id` | The name under which the filters write Authentication-Results. Without it dkim2.authserv_id or core.hostname. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.hold_sources` | The filters that may have a message held. It is accepted and waits in the queue until an operator releases it. | a list of mappings, below |  | next transaction | receive |
| `smtpd.discard_sources` | The filters that may drop a message. The client is told that it was accepted. | a list of mappings, below |  | next transaction | receive |
| `lookup.max_parallel` | The most external lookups of the instance at the same time. | 1 to 10000 | `64` | next transaction | receive, deliver |
| `lookup.max_waiting` | How many further lookups may wait for their turn. | 0 to 10000 | `32` | next transaction | receive, deliver |
| `lookup.wait_timeout` | How long a lookup waits for its turn before it counts as failed. | a duration, 1ms to 10s | `200ms` | next transaction | receive, deliver |
| `lookup.alias_map_ref` | The lookup map with aliases for addresses in served domains. A target may be an alias itself. | a string (at most 255 octets) |  | next transaction | receive |
| `lookup.alias_limits` | Limits on the expansion of aliases, so that a mistake in the data cannot run wild. | a mapping, below |  | next transaction | receive |
| `lookup.alias_forward_domains` | Foreign domains to which aliases may forward. A target elsewhere is treated as an error in the data. | a list: a DNS host name (at most 1024 entries) |  | next transaction | receive |
| `lookup.alias_forward_any` | Lets aliases forward to any foreign domain. | true or false | `false` | next transaction | receive |
| `lookup.alias_forward_return` | The local part of the sender address under which forwarded copies leave, in the domain of the received address. Failures behind the forward then come back to you, and the original sender never sees the target. | a string (at most 64 octets) |  | restart | queue |
| `lookup.alias_self_target` | What an alias means that names itself among its targets: an error, or delivery to the mailbox of that name as well. | one of loop, mailbox | `loop` | next transaction | receive |
| `lookup.recipient_delimiter` | The characters that begin an address extension, such as + in user+tag@example.org. When the full address is unknown, it is looked up without the extension. | a string (at most 8 octets) |  | next transaction | receive, deliver |
| `canonical.classes` | The addresses that are rewritten: envelope sender, envelope recipient, and the sender and recipient fields of the header section. | a list: one of envelope_sender, envelope_recipient, header_sender, header_recipient (at most 4 entries) |  | next transaction | receive |
| `canonical.sender_map_ref` | The lookup map for sender addresses. | a string (at most 255 octets) |  | next transaction | receive |
| `canonical.recipient_map_ref` | The lookup map for recipient addresses. | a string (at most 255 octets) |  | next transaction | receive |
| `canonical.map_ref` | The lookup map for all classes, asked after the special one. | a string (at most 255 octets) |  | next transaction | receive |
| `bcc.rules` | Adds hidden copies of messages automatically, such as for an archive. | a list of mappings, below |  | next transaction | receive |
| `routing.defaults` | The routes for recipients whose domain names none. | a mapping, below |  | next transaction | receive, queue |
| `smtpd.authentication` | How logins are checked. | a mapping, below |  | next session | receive |
| `smtpd.auth_capabilities_default_mechanisms` | The login mechanisms offered when no capability rule matches. Without it those of the listener. | a list: one of OAUTHBEARER, XOAUTH2, PLAIN, LOGIN (at most 4 entries) |  | next session | receive |
| `smtpd.auth_capabilities_rules` | Offers certain clients fewer login mechanisms. The first matching rule applies. | a list of mappings, below |  | next session | receive |
| `cleanup.staging` | Where a message is kept while it is received and checked, before it is in the queue. | a mapping, below | **required** | restart | cleanup |
| `cleanup.max_parallel` | The most messages processed at the same time. | 1 to 10000 | `16` | restart | cleanup |
| `cleanup.max_waiting` | How many further messages may wait for their turn. | 0 to 10000 | `8` | restart | cleanup |
| `cleanup.wait_timeout` | How long a message waits for its turn before the client is asked to come back later. | a duration, 10ms to 1m | `500ms` | next session | receive, cleanup |
| `cleanup.max_final_recipients` | The most recipients of a message after aliases and automatic copies. | 1 to 100000 | `1000` | next transaction | receive, cleanup |
| `cleanup.before_queue_default` | What happens to a message no rule decides. | one of permit, reject, defer | `permit` | next transaction | cleanup |
| `cleanup.before_queue_rules` | Checks of the complete message just before it enters the queue, in order. | a list of mappings, below |  | next transaction | cleanup |
| `cleanup.signing` | Signs outgoing mail with DKIM and seals forwarded mail with ARC. | a mapping, below |  | next transaction | cleanup |
| `queue.store` | Where accepted mail is kept until it is delivered. | a mapping, below | **required** | restart | queue |
| `queue.reserve_bytes` | The free space the file system of a file queue has to keep for the queue's own records. Below it new mail is refused for now. | 0 to 1125899906842624 |  | restart | queue |
| `queue.lease` | How long a deliver process may keep a job. Set the same for queue and deliver, and restart both after a change. | a mapping, below |  | restart | queue, deliver |
| `queue.overload` | Slows down and then refuses new mail before the queue is full. | a mapping, below |  | next transaction | queue |
| `queue.handoff_timeout` | How long the acceptance of a message may take between the end of its content and the reply. | a duration, 1s to 10m | `10s` | next transaction | receive, cleanup, queue |
| `queue.retry` | When failed deliveries are tried again. | a mapping, below |  | next attempt | queue |
| `queue.concurrency` | How many deliveries run at the same time. | a mapping, below |  | next attempt | queue |
| `queue.hold` | Limits for held messages and warnings about them. | a mapping, below |  | restart | queue |
| `queue.hold_notify_by_mail_enabled` | Also tells core.postmaster by mail. The mail contains counts only. | true or false | `false` | restart | queue |
| `grpc.relay` | The listener on which other SwitchPost instances hand over mail. | a mapping, below |  | next session | receive |
| `jmap.submit` | The interface through which a JMAP mail server submits the mail of its users. | a mapping, below |  | next session | receive |
| `grpc.max_active_transfers` | The most transfers at the same time. | 1 to 10000 | `32` | restart | receive, deliver |
| `grpc.max_active_per_egress` | The most transfers to one relay host at the same time. | 1 to 10000 | `8` | restart | deliver |
| `grpc.max_waiting` | How many further transfers may wait for their turn. | 0 to 10000 | `0` | restart | deliver |
| `grpc.wait_timeout` | How long a transfer waits for its turn. | a duration, 1ms to 1m | `200ms` | restart | deliver |
| `grpc.keepalive_policy` | Which probes of clients the listener puts up with. | a mapping, below |  | restart | receive |
| `routing.per_service` | Quotas for services that hand over mail with gRPC. | a mapping, below |  | restart | receive, queue |
| `queue.classes` | Named delivery classes with a limit of their own. A Lua binding puts jobs into them. | a mapping from names to mappings, below |  | next attempt | queue |
| `queue.retry_profiles` | Named retry times that a Lua binding may choose for a job. | a mapping from names to mappings, below |  | next attempt | queue |
| `queue.max_pace_duration` | The longest a Lua binding may slow down deliveries from a source address to a domain. | a duration, 1s to 24h | `10m` | next attempt | queue |
| `smtp.ehlo_name` | The name to introduce itself with. The setting of a route replaces that of the instance. | a DNS host name |  | next attempt | queue, deliver |
| `smtp.source_ip_limits` | Limits by local source address: how many recipients are attempted from it in total. | a mapping from names to mappings, below |  | restart | deliver |
| `smtp.rate_state_directory` | The directory in which deliver keeps the counters of these limits over a restart. Only one process may use it. | a clean absolute path |  | restart | deliver |
| `smtpd.rate_limits_ref` | The quotas of this instance, at most one for accounts and one for client addresses. | a list: a string (at most 64 octets) (at most 2 entries) |  | restart | queue |
| `smtpd.on_rate_limit_exceeded` | What happens to a message over the quota: the client is asked to come back later. | one of defer | `defer` | restart | queue |
| `smtp.bind_ipv4` | The local IPv4 address for outgoing connections: an address, auto to let the system choose, or disabled to not use IPv4. The setting of a route replaces that of the instance. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.bind_ipv6` | The local IPv6 address for outgoing connections: an address, auto to let the system choose, or disabled to not use IPv6. The setting of a route replaces that of the instance. | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.max_parallel` | How many deliveries one deliver process runs at the same time. | 1 to 10000 | `32` | next attempt | deliver |
| `smtp.timeouts` | How long the steps of a delivery may take. Values below those of RFC 5321 cause needless repetitions with slow servers. | a mapping, below |  | next attempt | deliver |
| `smtp.outbound_hooks` | The entries of hooks.registrations that are asked while sending, in this order. | a list: a string (at most 255 octets) (at most 16 entries) |  | next attempt | deliver |
| `dkim2.daemon` | The connection to the daemon that signs and verifies DKIM2 for this instance. | a mapping, below |  | restart | receive, deliver, queue |
| `smtp.route_selection` | Chooses the route of a recipient before its first attempt. The first entry that names a route decides, and the choice stays. | a list of mappings, below |  | next attempt | deliver |
| `smtp.tls_profiles` | Named TLS policies that smtp.policy_map_ref can choose. | a mapping from names to mappings, below |  | next attempt | deliver |
| `smtp.route_groups` | Named groups of routes among which mail is spread, such as several source addresses. | a mapping from names to mappings, below |  | next attempt | deliver |
| `smtp.sender_routes` | Chooses the route for foreign recipients by the sender, in order, when smtp.route_selection has not decided. | a list of mappings, below |  | next attempt | deliver |
| `dns.profile_ref` | The resolver for deliveries to mail exchangers. | a name in `dns.profiles` |  | restart | deliver |
| `smtpd.dns_profile_ref` | The resolver for the DNS checks of rules. | a name in `dns.profiles` |  | next transaction | receive |
| `smtp.sts_state_directory` | The directory in which MTA-STS policies are kept over a restart. Required when a resolver is configured, unless smtp.sts_state_profile_ref is. | a clean absolute path |  | restart | deliver |
| `smtp.sts_state_profile_ref` | Keeps the MTA-STS policies in PostgreSQL instead, for deliver processes on several hosts. | a name in `postgresql.profiles` |  | restart | deliver |
| `tlsrpt.organization_ref` | The organization that gets the TLS findings of this instance. Without it none are recorded. | a name in `tlsrpt.organizations` |  | restart | deliver |
| `smtp.self_endpoints` | Further names and addresses under which this instance is reachable, as host:port. Deliver never connects to them, so that mail does not loop. | a list: host:port (at most 64 entries) |  | next attempt | deliver |
| `smtp.mx_limits` | How many mail exchangers one attempt tries. | a mapping, below |  | next attempt | deliver |
| `smtp.target_outage` | Leaves an unreachable next hop alone for a while, without using up the attempts of its messages. | a mapping, below |  | restart | queue, deliver |
| `core.runtime_directory` | The directory for the Unix sockets over which the roles of the instance talk to each other. Only these roles may have access to it. | a clean absolute path |  | restart | receive, cleanup, queue, deliver |
| `core.ipc` | Which user IDs the roles accept on these sockets. Needed when the roles run as different users. | a mapping, below |  | restart | receive, cleanup, queue, deliver |
| `prometheus.textfile` | A file into which the queue role writes its metrics for the textfile collector of the Prometheus node exporter, as an alternative to a listener. | a clean absolute path |  | restart | queue |
| `prometheus.listeners` | The address on which each role serves its metrics. A role without an address serves none. | a mapping, below |  | restart | receive, cleanup, queue, deliver |

## `core.instances → <name> → core.condition_sets`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `core.networks` | Named lists of IP networks. | a mapping from names to: a list: an IP prefix such as 10.42.0.0/16 (at most 1000 entries) |  | next session | receive |
| `core.strings` | Named lists of strings, such as domains, addresses, listener names or HELO names. | a mapping from names to: a list: a string (at most 1000 entries) |  | next session | receive |

## `core.instances → <name> → dsn.delay_notice`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dsn.enabled` | Sends delay notices. | true or false | `true` | next attempt | queue |
| `dsn.after` | How long a message has to wait before its sender is told. | a duration, 1s to 744h | `4h` | next attempt | queue |

## `core.instances → <name> → dsn.failure_report`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dsn.default_return` | Whether the report contains the header section or the full message, unless the sender asked for one of them. | one of headers, full | `headers` | next attempt | queue |
| `dsn.max_full_message_bytes` | The largest message that is returned in full. Of a larger one the report contains the header section only. | 1 to 16777216 | `1048576` | next attempt | queue |

## `core.instances → <name> → smtpd.listeners → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.protocol` | smtp for mail from other servers, submission for mail of own users, lmtp for local programs that hand over mail. | one of smtp, submission, lmtp | **required** | next session | receive |
| `smtpd.addresses` | The IP addresses to listen on. | a list: an IP address without zone (at most 16 entries) | **required** | next session | receive, deliver |
| `smtpd.port` | The port to listen on. | 1 to 65535 | **required** | next session | receive, deliver |
| `smtpd.max_connections` | The most client connections at the same time, for the instance and for one listener. A listener without a value takes that of the instance. | 1 to 1000000 |  | next session | receive |
| `smtpd.tls_profile_ref` | The TLS profile with the certificate of the listener. | a name in `tls.profiles` |  | next session | receive |
| `smtpd.tls_mode` | No TLS; STARTTLS offered; STARTTLS demanded before mail or a login; or TLS from the first byte. | one of none, starttls, starttls_required, implicit | `none` | next session | receive |
| `smtpd.identity_map_ref` | A lookup map from the SHA-256 digest of a client certificate's public key to the name of a partner. Rules compare the name with smtpd.partner. The map alone permits nothing. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.trace_client` | hide leaves the address and HELO name of the client out of the Received field, for the privacy of users who submit mail. | one of show, hide | `show` | next session | receive |
| `smtpd.greeting_delay` | Waits before the greeting and refuses a client that talks first, as many spam programs do. | a duration, at most 30s |  | next session | receive |
| `smtpd.reject_unauth_pipelining` | Closes a session that sends commands ahead where the protocol does not allow it. | true or false |  | next session | receive |
| `smtpd.client_workarounds` | Protocol errors of mail programs that a submission listener tolerates. Empty by default, which keeps to the RFC. whitespace-before-path accepts spaces between MAIL FROM: or RCPT TO: and the address, as some versions of Outlook send them. | a list: one of whitespace-before-path (at most 16 entries) |  | next session | receive |
| `smtpd.auth_mechanisms` | The login mechanisms the listener offers, in this order, and only after TLS. | a list: one of OAUTHBEARER, XOAUTH2, PLAIN, LOGIN (at most 4 entries) |  | next session | receive |
| `smtpd.milter_service` | The name Milter filters see as daemon_name. Without it core.hostname. | a string (at most 64 octets) |  | next session | receive |
| `smtpd.remove_bcc` | Removes Bcc fields from submitted messages. | true or false |  | next session | receive |
| `smtpd.add_missing_headers` | Adds a Date and a Message-ID field to messages without them. | true or false |  | next session | receive |
| `smtpd.prepared` | For copies a forwarding service has already prepared: address rewriting, aliases, automatic copies, content rules and DKIM2 verification are skipped. | true or false |  | next session | receive |
| `smtpd.offer_requiretls` | Offers REQUIRETLS (RFC 8689) within TLS. Turn it off where the final hop cannot meet the demand, so that senders learn it at once. | true or false | `true` | next session | receive |
| `smtpd.prepared_client_ip_in` | The networks of the forwarding service. Any other client of a listener with smtpd.prepared is refused at once. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.prepared_grant_key` | The key, at least 32 octets, with which the forwarding service signs each copy it hands over. With it a copy without a valid signature is refused, and a repeated one is not queued twice. | a protected file, `${file:/path}` |  | next session | receive |
| `smtpd.redirect_accounts` | Accounts of mailbox servers whose redirected mail may take an srsmail route. The marker field of any other client is ignored. | a list: a string (at most 256 octets) (at most 16 entries) |  | next session | receive |
| `smtpd.auth_proxy_accounts` | Accounts of services that may submit mail in the name of a user, such as a webmail server. | a list: a string (at most 256 octets) (at most 16 entries) |  | next session | receive |
| `smtpd.auth_proxy_domains` | The domains of the users such a service may name. Required with smtpd.auth_proxy_accounts. | a list: a DNS host name (at most 64 entries) |  | next session | receive |
| `smtpd.proxy_protocol` | Takes the address of the client from a proxy in front of the listener. | a mapping, below |  | next session | receive |
| `smtpd.xclient` | Lets trusted intermediaries name the real client with XCLIENT. Rules then see that client. A login cannot be passed on. | a mapping, below |  | next session | receive |
| `smtpd.xforward` | Lets trusted internal servers name the origin of a message with XFORWARD, for tracing only. | a mapping, below |  | next session | receive |

## `core.instances → <name> → smtpd.listeners → <name> → smtpd.proxy_protocol`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.version` | The version of the PROXY protocol to expect. none expects no header. | one of none, v1, v2 | `none` | next session | receive |
| `smtpd.trusted_peers` | The networks of the proxies. A connection from elsewhere is refused. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.header_timeout` | How long to wait for the header of the proxy. | a duration, 100ms to 30s | `3s` | next session | receive |

## `core.instances → <name> → smtpd.listeners → <name> → smtpd.xclient`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.trusted_peers` | The networks of the clients that may use XCLIENT. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.attributes` | The facts that are accepted from these clients. | a list: one of NAME, ADDR, PORT, PROTO, HELO (at most 5 entries) |  | next session | receive |

## `core.instances → <name> → smtpd.listeners → <name> → smtpd.xforward`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.trusted_peers` | The networks of the clients that may use XFORWARD. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.attributes` | The facts that are accepted from these clients. | a list: one of NAME, ADDR, PORT, PROTO, HELO, IDENT, SOURCE (at most 7 entries) |  | next session | receive |

## `core.instances → <name> → smtpd.limits`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.max_message_bytes` | The largest message. It is announced with SIZE. | 1024 to 1099511627776 | `52428800` | next session | receive |
| `smtpd.max_accepted_recipients` | The most recipients in one transaction. The client is told to send the rest in another one. | 1 to 100000 | `100` | next session | receive |
| `smtpd.max_received_headers` | The most Received fields. A message with more is refused as a loop. | 1 to 1000 | `100` | next transaction | receive |
| `smtpd.max_header_bytes` | The largest header section. | 1024 to 1048576 | `1048576` | next transaction | receive |
| `smtpd.max_header_fields` | The most header fields. | 10 to 100000 | `5000` | next transaction | receive |
| `smtpd.max_mime_depth` | How deep MIME parts may be nested. | 1 to 100 | `100` | next transaction | receive |
| `smtpd.max_mime_parts` | The most MIME parts. | 1 to 1000000 | `10000` | next transaction | receive |
| `smtpd.max_mime_boundary_bytes` | The longest MIME boundary. | 70 to 4096 | `2048` | next transaction | receive |
| `smtpd.max_address_tokens_per_header` | How many pieces of a From or Sender field the check of the visible sender reads. A longer field counts as unreadable. | 10 to 1000000 | `10000` | next transaction | receive |
| `smtpd.max_recipients_per_domain` | The most recipients of one domain in a transaction. The client is told to send the rest in another one. | 1 to 100000 | `100000` | next transaction | receive |
| `smtpd.max_data_line_bytes` | The longest line of a message. | 1000 to 65536 | `1000` | next session | receive |
| `smtpd.max_session_messages` | The most messages in one session. | 1 to 10000 | `50` | next session | receive |
| `smtpd.decision_history` | How many sessions are remembered for switchpost-receive admin decisions, which explains why a message was accepted or refused. | 0 to 100000 | `1000` | restart | receive |
| `smtpd.max_command_buffer_bytes` | How much a client may send ahead in commands. | 512 to 1048576 | `16384` | next session | receive |
| `smtpd.max_pipelined_commands` | How many commands a client may send ahead. | 1 to 1000 | `32` | next session | receive |

## `core.instances → <name> → smtpd.admission`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.window` | The length of the window. All admission limits count within it. | a duration, 1s to 1h | `1m` | next session | receive |
| `smtpd.max_connections_per_ip` | The most open connections of one client. | 1 to 1000000 | `50` | next session | receive |
| `smtpd.max_connection_starts` | The most new connections of one client within the window. | 1 to 10000000 | `600` | next session | receive |
| `smtpd.max_tls_starts` | The most TLS handshakes of one client within the window. | 1 to 10000000 | `600` | next session | receive |
| `smtpd.max_auth_attempts` | The most logins one client may try within the window, successful ones included. | 1 to 10000000 | `120` | next session | receive |
| `smtpd.max_rcpt_attempts` | The most RCPT commands of one client within the window, refused ones included. | 1 to 10000000 | `3000` | next session | receive |
| `smtpd.max_rcpt_rejections` | The most refused recipients of one client within the window. This stops clients that guess addresses. | 1 to 10000000 | `30` | next session | receive |
| `smtpd.rcpt_exempt_client_ip_in` | Clients whose recipients are not counted, such as a backup server that cannot check them. The other limits still apply. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries) |  | next session | receive |
| `smtpd.max_client_entries` | How many clients are tracked at the same time. When all entries are in use, new clients are deferred. | 100 to 10000000 | `50000` | next session | receive |
| `smtpd.max_session_errors` | The most failed commands in a session before it is closed. An accepted message starts the count again. | 1 to 1000 | `10` | next session | receive |
| `smtpd.error_delay` | Delays every reply once a client has made smtpd.error_delay_after errors. | a duration, at most 1m |  | next session | receive |
| `smtpd.error_delay_after` | The number of errors after which smtpd.error_delay applies. | 1 to 1000 | `10` | next session | receive |
| `smtpd.min_data_bytes_per_second` | The lowest average rate at which the content must arrive. Slower clients are cut off. | 1 to 1000000000 | `100` | next session | receive |
| `smtpd.progress_grace` | The time a client has before smtpd.min_data_bytes_per_second is demanded. | a duration, 1s to 2h | `30s` | next session | receive |
| `smtpd.max_nonprogress_commands` | The most commands without an accepted message before the session is closed. | 1 to 10000 | `20` | next session | receive |

## `core.instances → <name> → smtpd.timeouts`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.command` | How long to wait for the next command. | a duration, 10s to 1h | `5m` | next session | receive |
| `smtpd.data` | How long to wait for the next piece of the content. | a duration, 10s to 2h | `10m` | next session | receive |
| `smtpd.session` | The longest a session may last. | a duration, 1m to 6h | `1h` | next session | receive |
| `smtpd.tls_handshake` | How long a TLS handshake may take. | a duration, 1s to 2m | `30s` | next session | receive |
| `smtpd.stage` | The time for all external checks of one rule list. | a duration, 1s to 5m | `30s` | next transaction | receive |
| `smtpd.end_of_message` | The time for all external checks after the content. | a duration, 1s to 10m | `30s` | next transaction | receive |
| `smtpd.before_queue` | The time for the rules of cleanup. It never gets more than half of queue.handoff_timeout. | a duration, 100ms to 5m | `5m` | next transaction | cleanup |

## `core.instances → <name> → smtpd.inbound_domains[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.domain` | The served domain. | a DNS host name |  | next transaction | receive, cleanup, queue |
| `smtpd.domain_map_ref` | A lookup map that says whether a domain is served, instead of one smtpd.domain. | a string (at most 255 octets) |  | next transaction | receive, cleanup, queue |
| `smtpd.recipient_service_ref` | A lookup service that answers everything about an address at once: whether it is served and exists, its route and its aliases. | a string (at most 255 octets) |  | next transaction | receive, cleanup, queue |
| `smtpd.route_allowlist_ref` | The routes this service may choose. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue |
| `smtpd.route_ref` | The route for the domain. Without it routing.defaults decide. | a name in `routing.routes` |  | next transaction | receive, cleanup, queue |
| `smtpd.recipients_map_ref` | A lookup map with the recipients of the domain. An address it does not know is refused; when the map fails, the recipient is deferred. Without a map every address is accepted. | a string (at most 255 octets) |  | next transaction | receive, cleanup, queue |
| `smtpd.recipient_class` | The kind of domain: mailboxes of system users, a domain passed on to another server, a domain with aliases only, or virtual mailboxes. It selects the reason for refusals and the default route. | one of local, relay, virtual_alias, virtual_mailbox | `local` | next transaction | receive, cleanup, queue |

## `core.instances → <name> → smtpd.relay_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next transaction | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer |  | next transaction | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce | `enforce` | next transaction | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.relay_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next transaction | receive |
| `smtpd.destination_in` | Applies to recipients in served domains (final) or in domains of smtpd.recipient_class: relay. Any other recipient matches only rules without this condition. | a list: one of final, relay (at most 2 entries) |  | next transaction | receive |
| `smtpd.tls_client_cert_verified` | Applies when the client showed a valid certificate. That proves an identity but does not say whose, so do not permit relaying by this alone. | true or false | `false` | next transaction | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.tls_client_fingerprint_in` | Applies to clients with one of these certificates, named by their SHA-256 fingerprint. | a list: a SHA-256 fingerprint: 64 hex digits, optionally in colon-separated pairs (at most 1000 entries) |  | next transaction | receive |
| `smtpd.partner` | Applies to the partner that smtpd.identity_map_ref found for the client certificate. | a string (at most 64 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.mail_from_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next transaction | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.use` | A built-in check. sender_login: the account may use the sender address. header_sender_login: the account may use the visible sender. access_map: a lookup map decides. account_access: a lookup map decides about the account. unlisted_sender: a sender in a served domain that does not exist. unknown_sender_domain, unknown_recipient_domain, unknown_helo_hostname and unknown_reverse_client_hostname: the DNS does not know the domain, the name or the address. dnsbl: the client is on a block list. | one of sender_login, access_map, unknown_sender_domain, unlisted_sender |  | next transaction | receive |
| `smtpd.map_ref` | The lookup map for smtpd.use. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | The entry of hooks.registrations to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.policy_service_ref` | The entry of policy.services to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | The entry of nauthilus.policies to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | What each answer of the service leads to, where it should differ from its usual meaning. | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | What happens when the service cannot be asked: defer the client, or continue without an answer. | one of defer, continue |  | next transaction | receive |

## `core.instances → <name> → smtpd.mail_from_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.ingress_in` | Applies to these ways in: smtp, submission, lmtp, or jmap for mail submitted natively. | a list: one of smtp, submission, lmtp, jmap (at most 4 entries) |  | next transaction | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_not_null` | Applies to all but the empty sender. | true or false | `false` | next transaction | receive |
| `smtpd.sender_address_in` | Applies to these sender addresses. | a list: a mail address such as postmaster@example.org (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.sender_address_not_in` | Does not apply to these sender addresses. | a list: a mail address such as postmaster@example.org (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.sender_domain_in` | Applies to senders in these domains. | a list: a DNS host name (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next transaction | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |

## `core.instances → <name> → smtpd.mail_from_rules[] → smtpd.overrides`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.ok` | Instead of the usual effect of OK. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | Instead of the usual effect of DUNNO. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | Instead of the usual effect of REJECT. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | Instead of the usual effect of DEFER. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | Instead of the usual effect of DEFER_IF_PERMIT. | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | Instead of the usual effect of DEFER_IF_REJECT. | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | What happens at an answer with PREPEND where the field cannot be added. Without it the client is deferred. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | Instead of the usual effect of PERMIT from Nauthilus, which is to continue. | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | Instead of the usual effect of DENY from Nauthilus, which is to reject. | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | Instead of the usual effect of NOT_APPLICABLE from Nauthilus, which is to continue. | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.reject_policy[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.reply_key` | The reason for the refusal. | one of rcpt.unknown, rcpt.relay_denied, connect.unknown_client, helo.unknown_domain, mail.unknown_domain, rcpt.unknown_domain, rcpt.unknown_relay_recipient, rcpt.unknown_virtual_alias, rcpt.unknown_virtual_mailbox, connect.dnsbl_listed | **required** | next transaction | receive |
| `smtpd.disposition` | temporary lets the sender try again, permanent does not. | one of temporary, permanent | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.reject_footers[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.reply_key` | The reason for the refusal. | one of *, connect.denied, connect.deferred, hello.denied, hello.deferred, mail.sender_denied, mail.sender_deferred, rcpt.unknown, rcpt.unknown_relay_recipient, rcpt.unknown_virtual_alias, rcpt.unknown_virtual_mailbox, connect.dnsbl_listed, rcpt.relay_denied, rcpt.relay_deferred, rcpt.denied, rcpt.deferred, rcpt.lookup_unavailable, rcpt.no_route, rcpt.unknown_domain, helo.unknown_domain, connect.unknown_client, mail.unknown_domain, data.denied, data.deferred, message.denied, message.deferred, header.denied, header.deferred | **required** | next transaction | receive |
| `smtpd.text` | The text to add. | a string (at most 400 octets) | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.rcpt_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next transaction | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.use` | A built-in check. sender_login: the account may use the sender address. header_sender_login: the account may use the visible sender. access_map: a lookup map decides. account_access: a lookup map decides about the account. unlisted_sender: a sender in a served domain that does not exist. unknown_sender_domain, unknown_recipient_domain, unknown_helo_hostname and unknown_reverse_client_hostname: the DNS does not know the domain, the name or the address. dnsbl: the client is on a block list. | one of access_map, account_access, unknown_recipient_domain, unknown_helo_hostname, unknown_reverse_client_hostname, dnsbl |  | next transaction | receive |
| `smtpd.map_ref` | The lookup map for smtpd.use. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.policy_service_ref` | The entry of policy.services to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | The entry of nauthilus.policies to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | The entry of hooks.registrations to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | What each answer of the service leads to, where it should differ from its usual meaning. | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | What happens when the service cannot be asked: defer the client, or continue without an answer. | one of defer, continue |  | next transaction | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.dnsbl_zones` | The block lists to ask. | a list: a DNS host name (at most 16 entries) |  | next transaction | receive |
| `smtpd.dnsbl_codes` | The answers of a block list that count. Without it every listing counts. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next transaction | receive |

## `core.instances → <name> → smtpd.rcpt_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.ingress_in` | Applies to these ways in: smtp, submission, lmtp, or jmap for mail submitted natively. | a list: one of smtp, submission, lmtp, jmap (at most 4 entries) |  | next transaction | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next transaction | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.recipient_domain_in` | Applies to recipients in these domains. | a list: a DNS host name (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_not_null` | Applies to all but the empty sender. | true or false | `false` | next transaction | receive |
| `smtpd.tls_client_fingerprint_in` | Applies to clients with one of these certificates, named by their SHA-256 fingerprint. | a list: a SHA-256 fingerprint: 64 hex digits, optionally in colon-separated pairs (at most 1000 entries) |  | next transaction | receive |

## `core.instances → <name> → smtpd.rcpt_rules[] → smtpd.overrides`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.ok` | Instead of the usual effect of OK. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | Instead of the usual effect of DUNNO. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | Instead of the usual effect of REJECT. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | Instead of the usual effect of DEFER. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | Instead of the usual effect of DEFER_IF_PERMIT. | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | Instead of the usual effect of DEFER_IF_REJECT. | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | What happens at an answer with PREPEND where the field cannot be added. Without it the client is deferred. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | Instead of the usual effect of PERMIT from Nauthilus, which is to continue. | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | Instead of the usual effect of DENY from Nauthilus, which is to reject. | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | Instead of the usual effect of NOT_APPLICABLE from Nauthilus, which is to continue. | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.connect_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next session | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next session | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next session | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next session | receive |
| `smtpd.policy_service_ref` | The entry of policy.services to ask. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.nauthilus_ref` | The entry of nauthilus.policies to ask. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.mta_hook_ref` | The entry of hooks.registrations to ask. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.overrides` | What each answer of the service leads to, where it should differ from its usual meaning. | a mapping, below |  | next session | receive |
| `smtpd.on_error` | What happens when the service cannot be asked: defer the client, or continue without an answer. | one of defer, continue |  | next session | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next session | receive |

## `core.instances → <name> → smtpd.connect_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next session | receive |
| `smtpd.peer_ip_in` | Applies to connections from these networks. This is the address of the connection itself. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.helo_name_kind` | Applies to HELO names of this kind: a name without a dot, or an address in brackets. | one of single_label, address_literal |  | next session | receive |
| `smtpd.helo_name_in` | Applies to these HELO names. | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next session | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next session | receive |
| `smtpd.accepted_rcpt_count_gt` | Applies when more recipients than this were accepted. -1 turns the condition off. | -1 to 100000 | `-1` | next session | receive |
| `smtpd.origin_in` | Applies to mail from outside or to mail SwitchPost generates itself. | a list: one of external, system (at most 2 entries) |  | next session | receive |
| `smtpd.message_kind_in` | Applies to ordinary messages or to delivery reports. The kind is what the message says about itself and proves nothing. | a list: one of message, dsn (at most 2 entries) |  | next session | receive |
| `smtpd.findings` | Applies when the results of SPF, DKIM, DMARC or ARC are as given. They come from smtpd.finding_sources, and all entries must match. | a list of mappings, below |  | next session | receive |

## `core.instances → <name> → smtpd.connect_rules[] → smtpd.when → smtpd.findings[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.check` | The method. | one of spf, dkim, dmarc, arc | **required** | next session | receive |
| `smtpd.result_in` | The results that match. | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next session | receive |

## `core.instances → <name> → smtpd.connect_rules[] → smtpd.overrides`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.ok` | Instead of the usual effect of OK. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.dunno` | Instead of the usual effect of DUNNO. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.reject` | Instead of the usual effect of REJECT. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer` | Instead of the usual effect of DEFER. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer_if_permit` | Instead of the usual effect of DEFER_IF_PERMIT. | one of continue, defer |  | next session | receive |
| `smtpd.defer_if_reject` | Instead of the usual effect of DEFER_IF_REJECT. | one of continue, defer |  | next session | receive |
| `smtpd.prepend` | What happens at an answer with PREPEND where the field cannot be added. Without it the client is deferred. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.permit` | Instead of the usual effect of PERMIT from Nauthilus, which is to continue. | one of permit, continue |  | next session | receive |
| `smtpd.deny` | Instead of the usual effect of DENY from Nauthilus, which is to reject. | one of reject, defer |  | next session | receive |
| `smtpd.not_applicable` | Instead of the usual effect of NOT_APPLICABLE from Nauthilus, which is to continue. | one of permit, continue, reject, defer |  | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next session | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next session | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next session | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next session | receive |
| `smtpd.policy_service_ref` | The entry of policy.services to ask. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.nauthilus_ref` | The entry of nauthilus.policies to ask. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.mta_hook_ref` | The entry of hooks.registrations to ask. | a string (at most 255 octets) |  | next session | receive |
| `smtpd.overrides` | What each answer of the service leads to, where it should differ from its usual meaning. | a mapping, below |  | next session | receive |
| `smtpd.on_error` | What happens when the service cannot be asked: defer the client, or continue without an answer. | one of defer, continue |  | next session | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next session | receive |
| `smtpd.peer_ip_in` | Applies to connections from these networks. This is the address of the connection itself. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.helo_name_kind` | Applies to HELO names of this kind: a name without a dot, or an address in brackets. | one of single_label, address_literal |  | next session | receive |
| `smtpd.helo_name_in` | Applies to these HELO names. | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next session | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next session | receive |
| `smtpd.accepted_rcpt_count_gt` | Applies when more recipients than this were accepted. -1 turns the condition off. | -1 to 100000 | `-1` | next session | receive |
| `smtpd.origin_in` | Applies to mail from outside or to mail SwitchPost generates itself. | a list: one of external, system (at most 2 entries) |  | next session | receive |
| `smtpd.message_kind_in` | Applies to ordinary messages or to delivery reports. The kind is what the message says about itself and proves nothing. | a list: one of message, dsn (at most 2 entries) |  | next session | receive |
| `smtpd.findings` | Applies when the results of SPF, DKIM, DMARC or ARC are as given. They come from smtpd.finding_sources, and all entries must match. | a list of mappings, below |  | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[] → smtpd.when → smtpd.findings[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.check` | The method. | one of spf, dkim, dmarc, arc | **required** | next session | receive |
| `smtpd.result_in` | The results that match. | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[] → smtpd.overrides`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.ok` | Instead of the usual effect of OK. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.dunno` | Instead of the usual effect of DUNNO. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.reject` | Instead of the usual effect of REJECT. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer` | Instead of the usual effect of DEFER. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer_if_permit` | Instead of the usual effect of DEFER_IF_PERMIT. | one of continue, defer |  | next session | receive |
| `smtpd.defer_if_reject` | Instead of the usual effect of DEFER_IF_REJECT. | one of continue, defer |  | next session | receive |
| `smtpd.prepend` | What happens at an answer with PREPEND where the field cannot be added. Without it the client is deferred. | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.permit` | Instead of the usual effect of PERMIT from Nauthilus, which is to continue. | one of permit, continue |  | next session | receive |
| `smtpd.deny` | Instead of the usual effect of DENY from Nauthilus, which is to reject. | one of reject, defer |  | next session | receive |
| `smtpd.not_applicable` | Instead of the usual effect of NOT_APPLICABLE from Nauthilus, which is to continue. | one of permit, continue, reject, defer |  | next session | receive |

## `core.instances → <name> → smtpd.before_data_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next transaction | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.policy_service_ref` | The entry of policy.services to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | The entry of nauthilus.policies to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | The entry of hooks.registrations to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | What each answer of the service leads to, where it should differ from its usual meaning. | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | What happens when the service cannot be asked: defer the client, or continue without an answer. | one of defer, continue |  | next transaction | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.before_data_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.peer_ip_in` | Applies to connections from these networks. This is the address of the connection itself. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.helo_name_kind` | Applies to HELO names of this kind: a name without a dot, or an address in brackets. | one of single_label, address_literal |  | next transaction | receive |
| `smtpd.helo_name_in` | Applies to these HELO names. | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next transaction | receive |
| `smtpd.accepted_rcpt_count_gt` | Applies when more recipients than this were accepted. -1 turns the condition off. | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.origin_in` | Applies to mail from outside or to mail SwitchPost generates itself. | a list: one of external, system (at most 2 entries) |  | next transaction | receive |
| `smtpd.message_kind_in` | Applies to ordinary messages or to delivery reports. The kind is what the message says about itself and proves nothing. | a list: one of message, dsn (at most 2 entries) |  | next transaction | receive |
| `smtpd.findings` | Applies when the results of SPF, DKIM, DMARC or ARC are as given. They come from smtpd.finding_sources, and all entries must match. | a list of mappings, below |  | next transaction | receive |

## `core.instances → <name> → smtpd.before_data_rules[] → smtpd.when → smtpd.findings[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.check` | The method. | one of spf, dkim, dmarc, arc | **required** | next transaction | receive |
| `smtpd.result_in` | The results that match. | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.before_data_rules[] → smtpd.overrides`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.ok` | Instead of the usual effect of OK. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | Instead of the usual effect of DUNNO. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | Instead of the usual effect of REJECT. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | Instead of the usual effect of DEFER. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | Instead of the usual effect of DEFER_IF_PERMIT. | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | Instead of the usual effect of DEFER_IF_REJECT. | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | What happens at an answer with PREPEND where the field cannot be added. Without it the client is deferred. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | Instead of the usual effect of PERMIT from Nauthilus, which is to continue. | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | Instead of the usual effect of DENY from Nauthilus, which is to reject. | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | Instead of the usual effect of NOT_APPLICABLE from Nauthilus, which is to continue. | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next transaction | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.policy_service_ref` | The entry of policy.services to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | The entry of nauthilus.policies to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | The entry of hooks.registrations to ask. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | What each answer of the service leads to, where it should differ from its usual meaning. | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | What happens when the service cannot be asked: defer the client, or continue without an answer. | one of defer, continue |  | next transaction | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.peer_ip_in` | Applies to connections from these networks. This is the address of the connection itself. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.helo_name_kind` | Applies to HELO names of this kind: a name without a dot, or an address in brackets. | one of single_label, address_literal |  | next transaction | receive |
| `smtpd.helo_name_in` | Applies to these HELO names. | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next transaction | receive |
| `smtpd.accepted_rcpt_count_gt` | Applies when more recipients than this were accepted. -1 turns the condition off. | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.origin_in` | Applies to mail from outside or to mail SwitchPost generates itself. | a list: one of external, system (at most 2 entries) |  | next transaction | receive |
| `smtpd.message_kind_in` | Applies to ordinary messages or to delivery reports. The kind is what the message says about itself and proves nothing. | a list: one of message, dsn (at most 2 entries) |  | next transaction | receive |
| `smtpd.findings` | Applies when the results of SPF, DKIM, DMARC or ARC are as given. They come from smtpd.finding_sources, and all entries must match. | a list of mappings, below |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[] → smtpd.when → smtpd.findings[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.check` | The method. | one of spf, dkim, dmarc, arc | **required** | next transaction | receive |
| `smtpd.result_in` | The results that match. | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[] → smtpd.overrides`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.ok` | Instead of the usual effect of OK. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | Instead of the usual effect of DUNNO. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | Instead of the usual effect of REJECT. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | Instead of the usual effect of DEFER. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | Instead of the usual effect of DEFER_IF_PERMIT. | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | Instead of the usual effect of DEFER_IF_REJECT. | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | What happens at an answer with PREPEND where the field cannot be added. Without it the client is deferred. | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | Instead of the usual effect of PERMIT from Nauthilus, which is to continue. | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | Instead of the usual effect of DENY from Nauthilus, which is to reject. | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | Instead of the usual effect of NOT_APPLICABLE from Nauthilus, which is to continue. | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.id` | A name for the rule. It appears in logs and metrics. | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | enforce applies the result. observe only logs what would have happened, to try a rule out. | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below |  | next transaction | receive |
| `smtpd.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now, and hold accepts the message but keeps it in the queue until an operator releases it. | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.use` | A built-in check. sender_login: the account may use the sender address. header_sender_login: the account may use the visible sender. access_map: a lookup map decides. account_access: a lookup map decides about the account. unlisted_sender: a sender in a served domain that does not exist. unknown_sender_domain, unknown_recipient_domain, unknown_helo_hostname and unknown_reverse_client_hostname: the DNS does not know the domain, the name or the address. dnsbl: the client is on a block list. | one of header_sender_login, access_map |  | next transaction | receive |
| `smtpd.map_ref` | The lookup map for smtpd.use. | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.key` | What an access map is asked with. | one of header.from.address, header.sender.address |  | next transaction | receive |
| `smtpd.fields` | The visible sender fields to check. Without it both. | a list: one of from, sender (at most 2 entries) |  | next transaction | receive |
| `smtpd.lua_ref` | The Lua binding that decides here instead of an action. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | Does not apply to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | Applies after a login only. | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_null` | Applies to the empty sender of reports. | true or false | `false` | next transaction | receive |
| `smtpd.header_matches` | Applies when a header field fits a pattern. | a mapping, below |  | next transaction | receive |
| `smtpd.header_count` | Applies when a header field occurs a certain number of times. | a mapping, below |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[] → smtpd.when → smtpd.header_matches`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.name` | The name of the header field. | a string (at most 76 octets) |  | next transaction | receive |
| `smtpd.view` | The form the pattern is compared with: as received, with folded lines joined, or also decoded. | one of raw, unfolded, decoded | `decoded` | next transaction | receive |
| `smtpd.pattern` | The regular expression (RE2) that has to match. | a string |  | next transaction | receive |
| `smtpd.unless_pattern` | A regular expression for exceptions. A field that matches it does not count. | a string |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[] → smtpd.when → smtpd.header_count`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.name` | The name of the header field. | a string (at most 76 octets) |  | next transaction | receive |
| `smtpd.equal` | Exactly this number. -1 turns the comparison off. | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.not_equal` | Any other number. -1 turns the comparison off. | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.greater_than` | More than this number. -1 turns the comparison off. | -1 to 100000 | `-1` | next transaction | receive |

## `core.instances → <name> → lookup.maps → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.type` | The kind of map: entries written here, regular expressions, a list of other maps, a local file, or a map behind a connection. | one of static, regexp, list, lmdb, cdb | `static` | next transaction | receive, cleanup, queue, deliver |
| `lookup.maps_ref` | The maps of a list, asked in this order. The first that knows the key answers; an error ends the search. | a list: a string (at most 64 octets) (at most 8 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.connection_ref` | The entry of lookup.connections that is asked. | a string (at most 64 octets) |  | restart | receive, cleanup, queue, deliver |
| `lookup.name` | The name of the map on the other side. | a string (at most 256 octets) |  | restart | receive, cleanup, queue, deliver |
| `lookup.path` | The file of a local map, built with switchpost-map(8). A new file takes effect at the next reload. | a clean absolute path (at most 4096 octets) |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.service` | The service of a gRPC connection: plain maps, access decisions, senders of an account, or everything about a recipient. | one of map, access, sender, recipient | `map` | restart | receive, cleanup, queue, deliver |
| `lookup.entries` | The keys with their values. | a mapping from names to: a list: a string (at most 320 octets) (at most 100000 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.patterns` | Regular expressions with their values, tried in order. The first match answers. | a list of mappings, below |  | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lookup.maps → <name> → lookup.patterns[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.pattern` | The regular expression (RE2). | a string | **required** | next transaction | receive, cleanup, queue, deliver |
| `lookup.values` | The answer. $1 or ${name} stands for a part of the match. | a list: a template (at most 320 octets) (at most 100 entries) | **required** | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lookup.connections → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.type` | The protocol: Postfix socketmap, gRPC, or the interface of srsmail for its return addresses. | one of socketmap, grpc, srsmail | **required** | next transaction | receive, deliver |
| `lookup.endpoint` | Where the service listens: unix:/path or host:port. | a string (at most 4096 octets) | **required** | next transaction | receive, deliver |
| `lookup.network` | Where a TCP endpoint without TLS may be: on this host only, or also in a private network. | one of loopback, private | `loopback` | next transaction | receive, deliver |
| `lookup.max_query_bytes` | The longest question. | 16 to 1048576 | `10000` | next transaction | receive, deliver |
| `lookup.max_reply_bytes` | The longest answer. | 16 to 1048576 | `100000` | next transaction | receive, deliver |
| `lookup.max_length_digits` | How many digits the length of a request may have, which bounds what is read before it is checked. | 1 to 10 | `10` | next transaction | receive, deliver |
| `lookup.connect_timeout` | How long establishing a connection may take. | a duration, 10ms to 1m | `1s` | next transaction | receive, deliver |
| `lookup.write_timeout` | How long sending the question may take. | a duration, 10ms to 1m | `1s` | next transaction | receive, deliver |
| `lookup.read_timeout` | How long waiting for the answer may take. | a duration, 10ms to 1m | `5s` | next transaction | receive, deliver |
| `lookup.lookup_timeout` | The time for a whole lookup, a repeated attempt included. | a duration, 10ms to 1m | `6s` | next transaction | receive, deliver |
| `lookup.idle_timeout` | How long an unused connection stays open. | a duration, 1s to 1h | `10s` | next transaction | receive, deliver |
| `lookup.max_connection_age` | How long a connection is used before a new one replaces it. | a duration, 1s to 24h | `100s` | next transaction | receive, deliver |
| `lookup.mtls` | How both sides of a gRPC connection prove who they are. | a mapping, below |  | next transaction | receive, deliver |
| `lookup.token` | The bearer token for srsmail. | a protected file, `${file:/path}` |  | next transaction | receive, deliver |

## `core.instances → <name> → lookup.connections → <name> → lookup.mtls`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.server_name` | The name that must be in the certificate of the service. | a DNS host name |  | next transaction | receive, deliver |
| `lookup.ca_file` | The CA certificates that verify the service. | a clean absolute path |  | next transaction | receive, deliver |
| `lookup.chain` | The client certificate and its intermediates. | a protected file, `${file:/path}` |  | next transaction | receive, deliver |
| `lookup.private_key` | The private key of the client certificate. | a protected file, `${file:/path}` |  | next transaction | receive, deliver |

## `core.instances → <name> → policy.services → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `policy.endpoint` | Where the service listens: unix:/path or host:port. | a string (at most 4096 octets) | **required** | next transaction | receive |
| `policy.network` | Where a TCP endpoint may be: on this host only, or also in a private network. The protocol does not prove who answers. | one of loopback, private | `loopback` | next transaction | receive |
| `policy.timeout` | How long one question may take. | a duration, 10ms to 30s | `2s` | next transaction | receive |
| `policy.connect_timeout` | How long establishing a connection may take. | a duration, 10ms to 30s | `1s` | next transaction | receive |
| `policy.idle_timeout` | How long an unused connection stays open. | a duration, 1s to 1h | `10s` | next transaction | receive |
| `policy.max_connection_age` | How long a connection is used before a new one replaces it. | a duration, 1s to 24h | `100s` | next transaction | receive |
| `policy.max_reply_bytes` | The longest answer. | 64 to 65536 | `4096` | next transaction | receive |
| `policy.context` | A text sent as policy_context, so that one service can tell its callers apart. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → nauthilus.policies → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.protocol` | The protocol spoken with the service. | one of grpc, https | `grpc` | next transaction | receive |
| `nauthilus.endpoint` | The host and port of the service. | a string (at most 4096 octets) | **required** | next transaction | receive |
| `nauthilus.tls_profile_ref` | The TLS profile that verifies the service. | a name in `tls.profiles` | **required** | next transaction | receive |
| `nauthilus.service_auth` | How SwitchPost itself logs in to the service. These credentials have nothing to do with those of users. | a mapping, below |  | next transaction | receive |
| `nauthilus.namespace` | The namespace of the policy. | a string (at most 128 octets) | **required** | next transaction | receive |
| `nauthilus.action` | The action the policy is asked about. | a string (at most 128 octets) | **required** | next transaction | receive |
| `nauthilus.timeout` | How long one question may take. | a duration, 10ms to 30s | `2s` | next transaction | receive |
| `nauthilus.attributes` | What the policy learns about the message. Only what is listed is sent. | a list: one of stage, listener, client_ip, helo_name, sender, recipient, recipient_count, authenticated, account, tls_version, size (at most 11 entries) |  | next transaction | receive |

## `core.instances → <name> → nauthilus.policies → <name> → nauthilus.service_auth`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `nauthilus.method` | A user name and password, a fixed token, or tokens obtained with client credentials. | one of basic, bearer, client_credentials |  | next transaction | receive |
| `nauthilus.username` | The user name for nauthilus.method: basic. | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.password` | The password for nauthilus.method: basic. | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.token` | The token for nauthilus.method: bearer. | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.token_url` | The token endpoint for nauthilus.method: client_credentials. | an https URL without user information or fragment |  | next transaction | receive |
| `nauthilus.client_id` | The client name at the token or introspection endpoint. | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.client_secret` | The secret that belongs to nauthilus.client_id. | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.client_auth` | Whether the client secret is sent in the Authorization header or in the body of the request. | one of client_secret_basic, client_secret_post |  | next transaction | receive |
| `nauthilus.scopes` | The scopes to ask for. | a list: a string (at most 128 octets) (at most 16 entries) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.endpoint` | Where the filter listens: unix:/path or host:port. | a string (at most 4096 octets) | **required** | next transaction | receive |
| `milter.network` | Where a TCP endpoint may be: on this host only, or also in a private network. The address is checked at every connection. | one of loopback, private | `loopback` | next transaction | receive |
| `milter.protocol` | The version of the Milter protocol. | 6 to 6 | `6` | next transaction | receive |
| `milter.macros` | Macros sent to the filter in addition to the usual ones, by event. | a mapping, below |  | next transaction | receive |
| `milter.permissions` | What the filter may change. A change that is not listed makes the filter call fail. | a mapping, below |  | next transaction | receive |
| `milter.timeouts` | How long the filter may take. | a mapping, below |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.connect` | Macros sent with a new connection. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.helo` | Macros sent with HELO or EHLO. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.mail` | Macros sent with the sender. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.rcpt` | Macros sent with each recipient. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.data` | Macros sent before the content. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.end_of_headers` | Macros sent after the header section. | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.end_of_message` | Macros sent at the end of the message. | a mapping from names to mappings, below |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.connect → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.helo → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.mail → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.rcpt → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.data → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.end_of_headers → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.end_of_message → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.from` | The fact about the session or message that the macro contains. | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | A fixed text for the macro, instead of milter.from. | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.permissions`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.add_headers` | The filter may add header fields. | true or false |  | next transaction | receive |
| `milter.change_headers` | The filter may change and remove header fields. | true or false |  | next transaction | receive |
| `milter.change_body` | The filter may replace the body. | true or false |  | next transaction | receive |
| `milter.change_sender` | The filter may change the envelope sender. | true or false |  | next transaction | receive |
| `milter.change_recipients` | The filter may add and remove recipients. | true or false |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.timeouts`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `milter.connect` | How long establishing a connection may take. | a duration, 10ms to 30s | `2s` | next transaction | receive |
| `milter.command` | How long one answer may take. | a duration, 10ms to 30s | `5s` | next transaction | receive |
| `milter.end_of_message` | How long the answer at the end of the message may take. | a duration, 10ms to 30s | `30s` | next transaction | receive |

## `core.instances → <name> → hooks.registrations → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.label` | The name under which SwitchPost registers. | a string (at most 64 octets) |  | next transaction | receive, deliver |
| `hooks.registration_url` | The URL at which SwitchPost registers. | a string (at most 4096 octets) |  | next transaction | receive, deliver |
| `hooks.discovery_url` | The URL of the discovery document that names everything else, instead of hooks.registration_url. | a string (at most 4096 octets) |  | next transaction | receive, deliver |
| `hooks.origins` | The only servers, as https URLs, to which the scanner may direct SwitchPost. | a list: an https URL without user information or fragment (at most 16 entries) |  | next transaction | receive, deliver |
| `hooks.tls_profile_ref` | The TLS profile that verifies the scanner. | a name in `tls.profiles` |  | next transaction | receive, deliver |
| `hooks.bearer` | The bearer token for the scanner. | a protected file, `${file:/path}` |  | next transaction | receive, deliver |
| `hooks.loopback_plaintext` | Allows http without TLS to a loopback address. | true or false | `false` | next transaction | receive, deliver |
| `hooks.timeout` | How long one call may take. | a duration, 100ms to 30s | `3s` | next transaction | receive, deliver |
| `hooks.registration_ttl` | How long a registration is valid. | a duration, 1m to 720h | `1h` | next transaction | receive, deliver |
| `hooks.renew_before` | How long before its end a registration is renewed. | a duration, 1s to 24h | `5m` | next transaction | receive, deliver |
| `hooks.max_reply_bytes` | The longest answer. | 1024 to 16777216 | `65536` | next transaction | receive, deliver |
| `hooks.max_retries` | How often a failed call is repeated. | 0 to 5 | `1` | next transaction | receive, deliver |
| `hooks.retry_interval` | The time before a call is repeated. | a duration, 10ms to 10s | `200ms` | next transaction | receive, deliver |
| `hooks.serialization` | The format of calls and answers. auto takes CBOR where the scanner offers it. | one of json, cbor, auto | `json` | next transaction | receive, deliver |
| `hooks.http3` | Speaks HTTP/3 only, instead of HTTP/2 or HTTP/1.1. | true or false | `false` | next transaction | receive, deliver |
| `hooks.max_message_bytes` | The largest message whose content the scanner gets. For a larger one the call counts as failed. | 1024 to 1073741824 | `26214400` | next transaction | receive, deliver |
| `hooks.working_set_bytes` | The memory that all running calls with message content may use together. | 1048576 to 1099511627776 | `536870912` | next transaction | receive, deliver |
| `hooks.max_failures` | After so many failed calls in a row the scanner is left alone for hooks.failure_pause. 0 never pauses it. | 0 to 1000 | `5` | next transaction | receive, deliver |
| `hooks.failure_pause` | How long a failing scanner is not asked. hooks.on_failure applies meanwhile. | a duration, 1s to 1h | `30s` | next transaction | receive, deliver |
| `hooks.subscriptions` | What the scanner is asked about, and what it may do. | a list of mappings, below | **required** | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.stages` | The moments at which the scanner is called: connect, ehlo, mail, rcpt and data while receiving; route, transmit, delivery and dsn while sending. | a list: one of connect, ehlo, mail, rcpt, data, route, transmit, delivery, dsn (at most 9 entries) | **required** | next transaction | receive, deliver |
| `hooks.filter` | Calls the scanner only for messages that match. All conditions given must hold. | a mapping, below |  | next transaction | receive, deliver |
| `hooks.properties` | What the scanner learns, as paths such as /envelope or /message. Only what is listed is sent. | a list: a string (at most 255 octets) (at most 32 entries) |  | next transaction | receive, deliver |
| `hooks.grants` | What the scanner may change. Any other change makes the call fail. | a list of mappings, below |  | next transaction | receive, deliver |
| `hooks.on_failure` | What happens when the call fails: go on without the scanner, or refuse for now. | one of continue, tempfail | `tempfail` | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.envelope_from` | A pattern for the envelope sender. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | A pattern for an envelope recipient. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | The network of the client. | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | The port the client connected to. 0 stands for any. | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | Whether the session must or must not use TLS. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | Whether the session must or must not have a login. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | A pattern for the account. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | The smallest size of the message. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | The largest size of the message. 0 sets no limit. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | Whether the message must or must not have an attachment. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | Text that occurs anywhere in the message. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | Text in the From field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | Text in the To field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | Text in the Cc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | Text in the Bcc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | Text in the subject. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | Text in the body. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | The name of a header field that must exist and, optionally, text it must contain. | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |
| `hooks.operator` | Combines hooks.conditions: all of them, at least one, or none. | one of and, or, not |  | next transaction | receive, deliver |
| `hooks.conditions` | The conditions to combine. | a list of mappings, below |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter → hooks.conditions[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.envelope_from` | A pattern for the envelope sender. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | A pattern for an envelope recipient. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | The network of the client. | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | The port the client connected to. 0 stands for any. | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | Whether the session must or must not use TLS. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | Whether the session must or must not have a login. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | A pattern for the account. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | The smallest size of the message. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | The largest size of the message. 0 sets no limit. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | Whether the message must or must not have an attachment. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | Text that occurs anywhere in the message. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | Text in the From field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | Text in the To field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | Text in the Cc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | Text in the Bcc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | Text in the subject. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | Text in the body. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | The name of a header field that must exist and, optionally, text it must contain. | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |
| `hooks.operator` | Combines hooks.conditions: all of them, at least one, or none. | one of and, or, not |  | next transaction | receive, deliver |
| `hooks.conditions` | The conditions to combine. | a list of mappings, below |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter → hooks.conditions[] → hooks.conditions[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.envelope_from` | A pattern for the envelope sender. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | A pattern for an envelope recipient. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | The network of the client. | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | The port the client connected to. 0 stands for any. | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | Whether the session must or must not use TLS. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | Whether the session must or must not have a login. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | A pattern for the account. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | The smallest size of the message. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | The largest size of the message. 0 sets no limit. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | Whether the message must or must not have an attachment. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | Text that occurs anywhere in the message. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | Text in the From field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | Text in the To field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | Text in the Cc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | Text in the Bcc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | Text in the subject. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | Text in the body. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | The name of a header field that must exist and, optionally, text it must contain. | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |
| `hooks.operator` | Combines hooks.conditions: all of them, at least one, or none. | one of and, or, not |  | next transaction | receive, deliver |
| `hooks.conditions` | The conditions to combine. | a list of mappings, below |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter → hooks.conditions[] → hooks.conditions[] → hooks.conditions[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.envelope_from` | A pattern for the envelope sender. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | A pattern for an envelope recipient. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | The network of the client. | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | The port the client connected to. 0 stands for any. | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | Whether the session must or must not use TLS. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | Whether the session must or must not have a login. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | A pattern for the account. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | The smallest size of the message. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | The largest size of the message. 0 sets no limit. | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | Whether the message must or must not have an attachment. | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | Text that occurs anywhere in the message. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | Text in the From field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | Text in the To field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | Text in the Cc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | Text in the Bcc field. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | Text in the subject. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | Text in the body. | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | The name of a header field that must exist and, optionally, text it must contain. | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.grants[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `hooks.path` | The path the scanner may change, such as /action or /message/headers. | a string (at most 255 octets) | **required** | next transaction | receive, deliver |
| `hooks.values` | The only values it may set there. | a list: a string (at most 255 octets) (at most 64 entries) |  | next transaction | receive, deliver |
| `hooks.max` | The largest number it may set there. -1 sets no limit. | -1 to 1073741824 | `-1` | next transaction | receive, deliver |
| `hooks.relax` | Lets the scanner loosen a decision made before, such as lifting a hold. Give this only to a scanner that may overrule the operator's rules. | true or false | `false` | next transaction | receive, deliver |

## `core.instances → <name> → lua.platform`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.jit` | Compiles scripts to machine code, on supported platforms only. | true or false | `false` | next transaction | receive, cleanup, queue, deliver |
| `lua.worker_grace` | How long a worker may overrun its time before it is killed. | a duration, 1ms to 5s | `50ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_message_calls` | The most calls for one message. | 1 to 100000 | `256` | next transaction | receive, cleanup, queue, deliver |
| `lua.stack_frames` | How deep functions may call each other. | 16 to 4096 | `128` | next transaction | receive, cleanup, queue, deliver |
| `lua.registers` | How many Lua registers a call may use. | 256 to 1048576 | `4096` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_code_bytes` | The most memory compiled code may take. | 4096 to 67108864 | `1048576` | next transaction | receive, cleanup, queue, deliver |
| `lua.cpu_timeout` | The CPU time of one call. | a duration, 1ms to 30s | `20ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_message_cpu` | The CPU time of all calls for one message. | a duration, 1ms to 5m | `500ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_ipc_bytes` | The largest request or answer between a role and its worker. | 4096 to 16777216 | `131072` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.worker`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.processes` | The number of workers. | 1 to 64 | `2` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_waiting` | How many calls may wait for a free worker. | 0 to 4096 | `16` | next transaction | receive, cleanup, queue, deliver |
| `lua.memory_bytes` | The memory of one worker. | 16777216 to 17179869184 | `134217728` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_source_bytes` | The largest script. | 1024 to 4194304 | `262144` | next transaction | receive, cleanup, queue, deliver |
| `lua.compile_timeout` | How long compiling a script may take. | a duration, 100ms to 30s | `1s` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_restarts` | How often workers may be restarted within lua.restart_window before calls fail at once. | 1 to 1000 | `3` | next transaction | receive, cleanup, queue, deliver |
| `lua.restart_window` | The window for lua.max_restarts. | a duration, 1s to 24h | `1m` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.budget`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.timeout` | The time of one call, its lookups included. | a duration, 1ms to 30s | `25ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_input_bytes` | The most data a call gets. | 1024 to 16777216 | `65536` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_output_bytes` | The most data a call returns. | 256 to 1048576 | `8192` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_depth` | How deep its answer may be nested. | 1 to 64 | `8` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_lookups` | The most lookups of one call. | 0 to 256 | `8` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.bindings → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.api_version` | The version of the interface the script is written for. | 1 to 1 | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.language` | The language of the script. | one of lua51 | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.file` | The script, relative to lua.root. | a string | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.sha256` | The SHA-256 digest the script must have. Any other content is refused. | a string (at most 64 octets) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.stage` | The moment at which the script runs, such as inbound.rcpt. | a string (at most 64 octets) | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.mode` | enforce applies the answer. observe only logs it, to try a script out. | one of observe, enforce | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.on_error` | What a failed call leads to. | one of continue, defer, disable_auth, block_activation, unavailable | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.read` | The facts the script sees. Anything else is not there for it. | a list: a string (at most 64 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.required` | The facts without which the script is not run and the call fails. | a list: a string (at most 64 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.actions` | What the script may do beyond going on. | a list: a string (at most 64 octets) (at most 16 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.reply_keys` | The replies the script may choose. | a list: a string (at most 64 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.reason_keys` | The reasons the script may give. They appear in logs and metrics. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.operations` | The changes to the message the script may make. | a list: a string (at most 32 octets) (at most 6 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.read_header_names` | The header fields the script sees. Without it, a script that may read the header section sees all fields. | a list: a string (at most 998 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.header_names` | The header fields the script may add or change. | a list: a string (at most 998 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.map_allowlist_ref` | The lookup maps the script may ask. | a list: a string (at most 255 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.route_allowlist_ref` | The routes the script may choose. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.class_allowlist_ref` | The entries of queue.classes the script may choose. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.retry_profile_allowlist_ref` | The entries of queue.retry_profiles the script may choose. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.categories` | The categories the script may give a failure. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.findings` | The findings the script may report. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.explanations` | The explanations the script may give an operator. | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.param_schema` | The parameters the script takes, with type and limits. | a mapping from names to mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.params` | The values of the parameters. | a mapping from names to: a list: a string (at most 4096 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.budget` | What one call may use. A binding may set limits of its own. | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.bindings → <name> → lua.param_schema → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.type` | The type of the parameter. | one of string, integer, boolean, strings, integers, booleans | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.required` | The parameter must be given. | true or false | `false` | next transaction | receive, cleanup, queue, deliver |
| `lua.min` | The smallest value, or the shortest text or list. | -9007199254740991 to 9007199254740991 | `-9007199254740991` | next transaction | receive, cleanup, queue, deliver |
| `lua.max` | The largest value, or the longest text or list. | -9007199254740991 to 9007199254740991 | `9007199254740991` | next transaction | receive, cleanup, queue, deliver |
| `lua.allowed` | The only values the parameter may have. | a list: a string (at most 4096 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.bindings → <name> → lua.budget`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.timeout` | The time of one call, its lookups included. | a duration, at most 30s |  | next transaction | receive, cleanup, queue, deliver |
| `lua.max_input_bytes` | The most data a call gets. | 0 to 16777216 | `0` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_output_bytes` | The most data a call returns. | 0 to 1048576 | `0` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_depth` | How deep its answer may be nested. | 0 to 64 | `0` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_lookups` | The most lookups of one call. | -1 to 256 | `-1` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.calls[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lua.stage` | The moment at which the script runs, such as inbound.rcpt. | a string (at most 64 octets) | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.binding_ref` | The entry of lua.bindings to run. | a string (at most 255 octets) | **required** | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → smtpd.finding_sources[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) | **required** | next transaction | receive |
| `smtpd.checks` | The methods taken from this filter. Without it all four. | a list: one of spf, dkim, dmarc, arc (at most 4 entries) |  | next transaction | receive |

## `core.instances → <name> → smtpd.hold_sources[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) | **required** | next transaction | receive |
| `smtpd.stage` | The rule list at which the filter may do this. | one of inbound.end_of_message | `inbound.end_of_message` | next transaction | receive |

## `core.instances → <name> → smtpd.discard_sources[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.milter_ref` | The entry of milter.filters to use. | a string (at most 255 octets) | **required** | next transaction | receive |
| `smtpd.stage` | The rule list at which the filter may do this. | one of inbound.end_of_message | `inbound.end_of_message` | next transaction | receive |

## `core.instances → <name> → lookup.alias_limits`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `lookup.max_depth` | How deep aliases may refer to aliases. | 1 to 16 | `12` | next transaction | receive |
| `lookup.max_direct_targets` | The most targets of one alias. | 1 to 10000 | `100` | next transaction | receive |
| `lookup.max_references` | The most targets that are followed for one recipient. | 1 to 100000 | `4096` | next transaction | receive |
| `lookup.max_calls` | The most lookups for one recipient. | 1 to 10000 | `512` | next transaction | receive |
| `lookup.timeout` | The time for the whole expansion of one recipient. | a duration, 10ms to 1m | `5s` | next transaction | receive |

## `core.instances → <name> → bcc.rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `bcc.id` | A name for the rule. It appears in logs. | a string (at most 64 octets) | **required** | next transaction | receive |
| `bcc.source` | Whether every message gets the copy, or whether the sender or the recipient decides. | one of always, sender, recipient | **required** | next transaction | receive |
| `bcc.key` | The form of the address the rule is asked with: after rewriting, or as received. | one of canonical, original | `canonical` | next transaction | receive |
| `bcc.target` | The address that receives the copy. | a string (at most 256 octets) |  | next transaction | receive |
| `bcc.map_ref` | A lookup map that names the receiving address, instead of a fixed bcc.target. | a string (at most 255 octets) |  | next transaction | receive |
| `bcc.allowed_domains` | The only domains such a copy may go to. | a list: a DNS host name (at most 256 entries) | **required** | next transaction | receive |
| `bcc.route_ref` | The route for the copies. | a name in `routing.routes` | **required** | next transaction | receive |
| `bcc.archive` | Marks the copy as one for an archive. Its route then serves archive copies only. | true or false |  | next transaction | receive |

## `core.instances → <name> → routing.defaults`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `routing.relayhost_ref` | The route for all domains that are not served here. null sends that mail to the mail exchangers of the recipient domain. Without the field such recipients are refused. | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.relay_transport_ref` | The route for served domains of smtpd.recipient_class: relay without a route of their own. | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.mailbox_transport_ref` | The route for all other served domains without a route of their own. | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |

## `core.instances → <name> → smtpd.authentication`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.provider` | The service that checks logins. | one of nauthilus | `nauthilus` | next session | receive |
| `smtpd.auth_profile_ref` | The entry of nauthilus.profiles to use. | a name in `nauthilus.profiles` |  | next session | receive |
| `smtpd.timeout` | How long one check may take. | a duration, 100ms to 1m | `5s` | next session | receive |
| `smtpd.max_attempts_per_session` | The most logins one session may try. The next one closes it. | 1 to 20 | `3` | next session | receive |

## `core.instances → <name> → smtpd.auth_capabilities_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.when` | When the rule applies. All conditions given must hold; without conditions the rule always applies. | a mapping, below | **required** | next session | receive |
| `smtpd.allow_mechanisms` | The mechanisms such a client is offered, as far as the listener has them. | a list: one of OAUTHBEARER, XOAUTH2, PLAIN, LOGIN (at most 4 entries) | **required** | next session | receive |

## `core.instances → <name> → smtpd.auth_capabilities_rules[] → smtpd.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtpd.listener_in_ref` | Applies to these listeners. | a list: a string (at most 64 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_in` | Applies to clients in these networks. | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.tls_client_cert_verified` | Applies when the client showed a valid certificate. That proves an identity but does not say whose, so do not permit relaying by this alone. | true or false | `false` | next session | receive |

## `core.instances → <name> → cleanup.staging`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `cleanup.directory` | The directory for these files. It belongs to the user of cleanup. | a clean absolute path | **required** | restart | cleanup |
| `cleanup.max_bytes` | The space all messages there may take together. | 1048576 to 1125899906842624 | `10737418240` | next transaction | cleanup |
| `cleanup.max_concurrent_messages` | The most messages there at the same time. | 1 to 100000 | `100` | next transaction | cleanup |
| `cleanup.min_free_bytes` | The free space the file system has to keep. Below it new messages are refused for now, before their content is sent. 0 checks nothing. | 0 to 1125899906842624 |  | restart | cleanup |

## `core.instances → <name> → cleanup.before_queue_rules[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `cleanup.id` | A name for the rule. It appears in logs. | a string (at most 64 octets) |  | next transaction | cleanup |
| `cleanup.mode` | enforce applies the result. observe only logs what would have happened. | one of enforce, observe | `enforce` | next transaction | cleanup |
| `cleanup.when` | When the rule applies. All conditions given must hold. | a mapping, below |  | next transaction | cleanup |
| `cleanup.action` | What the rule does: permit ends the list, reject refuses for good, defer refuses for now. | one of permit, reject, defer |  | next transaction | cleanup |
| `cleanup.lua_ref` | The Lua binding that decides here. | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.mime_header_map_ref` | A map of regular expressions for the Content- fields of the message and of all its parts, such as for forbidden types of attachments. REJECT and DEFER refuse the message, INFO logs, OK and DUNNO go on. | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.header_map_ref` | A map of regular expressions for every field of the header section, with the same answers. | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.body_map_ref` | A map of regular expressions for every line of the body, with the same answers. | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.hook_ref` | Reserved for a local hook. Not implemented. | a string (at most 255 octets) |  | next transaction | cleanup |

## `core.instances → <name> → cleanup.before_queue_rules[] → cleanup.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `cleanup.origin_in` | Applies to mail from outside or to mail SwitchPost generates itself. | a list: one of external, system (at most 2 entries) |  | next transaction | cleanup |
| `cleanup.message_kind_in` | Applies to ordinary messages or to delivery reports. | a list: one of message, dsn (at most 2 entries) |  | next transaction | cleanup |
| `cleanup.ingress_in` | Applies to these ways in. | a list: one of smtp, submission, lmtp, jmap (at most 4 entries) |  | next transaction | cleanup |

## `core.instances → <name> → cleanup.signing`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `cleanup.domains` | The domains to sign for. The domain of the From field selects the entry. | a mapping from names to mappings, below |  | next transaction | cleanup |
| `cleanup.client_ip_in` | Hosts whose mail is signed without a login. Otherwise only mail of accounts is signed. | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next transaction | cleanup |
| `cleanup.arc_domain` | The entry of cleanup.domains whose first key seals with ARC. Without it nothing is sealed. | a DNS host name |  | next transaction | cleanup |

## `core.instances → <name> → cleanup.signing → cleanup.domains → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `cleanup.keys` | The keys of the domain. Every key adds a signature, for example one RSA and one Ed25519 key. | a list of mappings, below | **required** | next transaction | cleanup |

## `core.instances → <name> → cleanup.signing → cleanup.domains → <name> → cleanup.keys[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `cleanup.dkim_selector` | The DKIM selector, under which the public key is in the DNS. | a DNS host name (at most 63 octets) | **required** | next transaction | cleanup |
| `cleanup.private_key` | The private key in PEM form. | a protected file, `${file:/path}` | **required** | next transaction | cleanup |

## `core.instances → <name> → queue.store`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.type` | Files in a directory of this host, or a PostgreSQL database. | one of file, postgresql | **required** | restart | queue |
| `queue.directory` | The directory for queue.type: file. Only one queue process may use it. | a clean absolute path |  | restart | queue |
| `queue.profile_ref` | The PostgreSQL connection for queue.type: postgresql. | a name in `postgresql.profiles` |  | restart | queue |
| `queue.namespace` | The name of the queue in the database. Several queues can share a database under different names. | a string (at most 63 octets) |  | restart | queue |
| `queue.max_bytes` | The space the queue may take. Beyond it new mail is refused for now. | 1048576 to 1125899906842624 | `107374182400` | restart | queue |
| `queue.max_messages` | The most messages in the queue. Beyond it new mail is refused for now. | 1 to 100000000 | `100000` | restart | queue |
| `queue.shared` | Lets several queue processes serve the same PostgreSQL queue. All of them need this setting. | true or false | `false` | restart | queue |
| `queue.accept_timeline` | After a database was restored or a standby took over, confirmed writes may be missing, and the queue stays closed. Set this to the timeline named in the log once you have checked the consequences. | 0 to 4294967295 | `0` | restart | queue |
| `queue.max_staged_bytes` | How much of queue.max_bytes messages may take that are not accepted yet. 0 sets no limit of its own. | 0 to 1125899906842624 | `10737418240` | restart | queue |
| `queue.orphan_grace` | How long the record of an interrupted acceptance is kept, to answer a late question about it. | a duration, 1m to 168h | `1h` | restart | queue |
| `queue.chunk_bytes` | The size of the pieces in which PostgreSQL stores content. | 65536 to 4194304 |  | restart | queue |
| `queue.reclaim_batch_bytes` | How much finished content one transaction deletes from PostgreSQL. | 65536 to 1073741824 |  | restart | queue |
| `queue.reclaim_interval` | How often finished content is deleted from PostgreSQL. | a duration, 1s to 1h |  | restart | queue |

## `core.instances → <name> → queue.lease`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.duration` | How long a job belongs to a deliver process without a renewal. After a crash the job is free again when this has passed. | a duration, 15s to 10m | `60s` | restart | queue, deliver |
| `queue.renew_interval` | How often a running delivery renews its claim. At most a third of queue.duration. | a duration, 5s to 5m | `20s` | restart | queue, deliver |
| `queue.max_duration` | The longest one attempt may take, whatever it renews. | a duration, 2m to 6h | `30m` | restart | queue, deliver |

## `core.instances → <name> → queue.overload`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.throttle_percent` | How full the queue is when new transactions have to wait. 0 turns this off. | 0 to 100 | `80` | next transaction | queue |
| `queue.refuse_percent` | How full the queue is when new transactions are refused for now. 0 turns this off. | 0 to 100 | `95` | next transaction | queue |
| `queue.release_percent` | How far the queue must empty before this ends. | 1 to 100 | `70` | next transaction | queue |
| `queue.throttle_delay` | How long a new transaction waits. | a duration, 10ms to 1m | `1s` | next transaction | queue |

## `core.instances → <name> → queue.retry`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.initial_interval` | The time before the second attempt. It doubles with each further one. | a duration, 1s to 24h | `5m` | next attempt | queue |
| `queue.max_interval` | The longest time between two attempts. | a duration, 1m to 168h | `4h` | next attempt | queue |
| `queue.jitter_percent` | How much the time varies at random, so that not all jobs return at once. | 0 to 100 | `10` | next attempt | queue |
| `queue.max_attempts` | After so many attempts the message is returned. | 1 to 10000 | `64` | next attempt | queue |
| `queue.max_age` | After so long in the queue the message is returned. | a duration, 1h to 720h | `120h` | next attempt | queue |
| `queue.dsn_max_age` | The same for reports SwitchPost generates. Without it queue.max_age. | a duration, 1h to 720h |  | next attempt | queue |

## `core.instances → <name> → queue.concurrency`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.max_active_deliveries` | The most deliveries at the same time. | 1 to 100000 | `200` | next attempt | queue |
| `queue.max_per_recipient_domain` | The most deliveries to one recipient domain at the same time. | 1 to 100000 | `10` | next attempt | queue |
| `queue.max_per_next_hop` | The most deliveries to one next hop at the same time. | 1 to 100000 | `25` | next attempt | queue |

## `core.instances → <name> → queue.hold`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.max_messages` | The most held messages. A message that a rule wants to hold beyond it is refused for now. 0 sets no limit. | 0 to 1000000000 | `10000` | restart | queue |
| `queue.max_bytes` | The space of held messages. A message that a rule wants to hold beyond it is refused for now. 0 sets no limit. | 0 to 1125899906842624 | `10737418240` | restart | queue |
| `queue.warning_percent` | How full the hold area is when a warning is logged. | 1 to 100 | `80` | restart | queue |
| `queue.critical_percent` | How full the hold area is when the warning becomes critical. | 1 to 100 | `95` | restart | queue |
| `queue.warning_age` | How old a held message is when a warning is logged. | a duration, 1m to 8760h | `24h` | restart | queue |
| `queue.repeat_interval` | How often a warning is repeated. | a duration, 1m to 168h | `1h` | restart | queue |
| `queue.notify_interval` | The shortest time between two mails about held messages. | a duration, 10m to 168h | `1h` | restart | queue |

## `core.instances → <name> → grpc.relay`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `grpc.listen` | The address of the listener. | host:port |  | restart | receive, deliver |
| `grpc.tls_profile_ref` | The TLS profile of the connection. A listener needs a certificate in it, and a client CA for mtls. | a name in `tls.profiles` |  | restart | receive |
| `grpc.allowed_methods` | How services may identify themselves. | a list: one of shared_secret, mtls, oauth2 (at most 3 entries) |  | next session | receive |
| `grpc.services` | The services that may connect, with their credentials. | a mapping from names to mappings, below |  | next session | receive |

## `core.instances → <name> → grpc.relay → grpc.services → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `grpc.allowed_methods` | How services may identify themselves. | a list: one of shared_secret, mtls, oauth2 (at most 3 entries) | **required** | next session | receive |
| `grpc.permissions` | Whether the service may hand over mail or only ask whether the listener is healthy. | a list: one of submit, health (at most 2 entries) | **required** | next session | receive |
| `grpc.secret` | The shared secret. | a protected file, `${file:/path}` |  | next session | receive |
| `grpc.previous_secret` | The former secret, accepted while the services change over. | a protected file, `${file:/path}` |  | next session | receive |
| `grpc.previous_secret_valid_until` | When the former secret expires, as a UTC time such as 2027-01-15T12:00:00Z. | a string (at most 32 octets) |  | next session | receive |
| `grpc.dns_sans` | The DNS names in the client certificate of the service. | a list: a DNS host name (at most 16 entries) |  | next session | receive |
| `grpc.ip_sans` | The IP addresses in the client certificate of the service. | a list: an IP address without zone (at most 16 entries) |  | next session | receive |
| `grpc.issuer` | The issuer of the service's access tokens. | an https URL without user information or fragment (at most 4096 octets) |  | next session | receive |
| `grpc.issuer_tls_profile_ref` | The TLS profile that verifies the issuer. Without it the system roots apply. | a name in `tls.profiles` |  | next session | receive |
| `grpc.audience` | The audience the tokens must name. | a string (at most 256 octets) |  | next session | receive |
| `grpc.subject` | The subject the tokens must name. | a string (at most 256 octets) |  | next session | receive |
| `grpc.scope` | The scope the tokens must have. | a string (at most 128 octets) |  | next session | receive |
| `grpc.source_instances` | The instances for which the service may hand over mail. | a list: a string (at most 128 octets) (at most 64 entries) |  | next session | receive |
| `grpc.recipient_domains` | The only recipient domains the service may send to. Without it the usual rules decide alone. | a list: a DNS host name (at most 1000 entries) |  | next session | receive |
| `grpc.smtp_accounts` | Accounts with which the same service submits over SMTP. Both ways then count against one quota. | a list: a string (at most 255 octets) (at most 16 entries) |  | restart | receive |

## `core.instances → <name> → jmap.submit`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.enabled` | Turns the interface on. | true or false | `false` | restart | receive |
| `jmap.listen` | The address of the listener. | host:port |  | restart | receive |
| `jmap.tls_profile_ref` | The TLS profile of the listener. It must demand a verified client certificate. | a name in `tls.profiles` |  | next session | receive |
| `jmap.service_id` | The name of the service in jobs and logs. | a string (at most 64 octets) |  | next session | receive |
| `jmap.authorized_san` | The DNS name the client certificate of the service must have. | a DNS host name |  | next session | receive |
| `jmap.account_domains` | The domains of the users the service may submit for. | a list: a DNS host name (at most 1000 entries) |  | next session | receive |
| `jmap.further_services` | Other services that may submit beside this one, by name. Each has a certificate and account domains of its own. | a mapping from names to mappings, below |  | next session | receive |
| `jmap.replay_window` | How long a finished job stays known, so that a repeated submission does not send the mail twice. | a duration, 168h to 744h | `168h` | next session | receive |
| `jmap.timeout` | How long to wait for the next piece of a message. | a duration, 1s to 10m | `10s` | next session | receive |
| `jmap.max_active` | The most submissions at the same time. | 1 to 1000 | `20` | restart | receive |

## `core.instances → <name> → jmap.submit → jmap.further_services → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `jmap.authorized_san` | The DNS name the client certificate of the service must have. | a DNS host name | **required** | next session | receive |
| `jmap.account_domains` | The domains of the users the service may submit for. | a list: a DNS host name (at most 1000 entries) | **required** | next session | receive |

## `core.instances → <name> → grpc.keepalive_policy`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `grpc.min_interval` | The shortest time between two probes of a client. | a duration, 10s to 24h | `5m` | restart | receive |
| `grpc.permit_without_stream` | Allows probes while no call is running. | true or false | `false` | restart | receive |

## `core.instances → <name> → routing.per_service`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `routing.window` | The length of the window. | a duration, 1s to 744h | `1m` | restart | receive, queue |
| `routing.max_messages` | The most messages of a service within the window. | 1 to 100000000 |  | restart | receive, queue |
| `routing.max_recipients` | The most recipients of a service within the window. | 1 to 1000000000 |  | restart | receive, queue |
| `routing.max_bytes` | The most content of a service within the window. | 1 to 1125899906842624 |  | restart | receive, queue |

## `core.instances → <name> → queue.classes → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.max_active_deliveries` | The most deliveries at the same time. | 1 to 100000 | **required** | next attempt | queue |

## `core.instances → <name> → queue.retry_profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `queue.initial_interval` | The time before the second attempt. It doubles with each further one. | a duration, 1s to 24h | **required** | next attempt | queue |
| `queue.max_interval` | The longest time between two attempts. | a duration, 1m to 168h | **required** | next attempt | queue |
| `queue.jitter_percent` | How much the time varies at random, so that not all jobs return at once. | 0 to 100 | `10` | next attempt | queue |

## `core.instances → <name> → smtp.source_ip_limits → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.window` | The length of the window. | a duration, 1s to 24h | **required** | restart | deliver |
| `smtp.max_recipient_attempts` | The most recipients attempted within the window. | 1 to 100000000 | **required** | restart | deliver |

## `core.instances → <name> → smtp.timeouts`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.connect` | Establishing the connection. | a duration, 1s to 10m | `30s` | next attempt | deliver |
| `smtp.greeting` | Waiting for the greeting. | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.ehlo` | Waiting for the reply to EHLO. | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.tls_handshake` | The TLS handshake. | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.auth` | The login at the next hop. | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.mail` | Waiting for the reply to MAIL. | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.rcpt` | Waiting for the reply to RCPT. | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.data_start` | Waiting for the reply to DATA. | a duration, 1s to 30m | `2m` | next attempt | deliver |
| `smtp.data_block` | Sending one piece of the content. | a duration, 1s to 30m | `3m` | next attempt | deliver |
| `smtp.data_final` | Waiting for the final reply after the content. | a duration, 1m to 30m | `10m` | next attempt | deliver |
| `smtp.lmtp_final` | Waiting for each final reply with LMTP. | a duration, 1m to 30m | `10m` | next attempt | deliver |
| `smtp.reset` | Waiting for the reply to RSET before a connection is used again. | a duration, 1s to 30m | `30s` | next attempt | deliver |
| `smtp.quit` | Waiting for the reply to QUIT. | a duration, 1s to 1m | `10s` | next attempt | deliver |
| `smtp.attempt` | A whole attempt, until the content is sent completely. Without it there is no limit beyond queue.max_duration. | a duration, at most 2h |  | next attempt | deliver |

## `core.instances → <name> → dkim2.daemon`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `dkim2.enabled` | Uses the daemon. | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.endpoint` | The URL of the daemon: http on a loopback address, https in a private network. | a string (at most 64 octets) |  | restart | receive, deliver, queue |
| `dkim2.tls_profile_ref` | The TLS profile that verifies the daemon with https. | a name in `tls.profiles` |  | restart | receive, deliver, queue |
| `dkim2.server_name` | The name that must be in the certificate of the daemon. | a DNS host name (at most 253 octets) |  | restart | receive, deliver, queue |
| `dkim2.timeout` | How long one call may take. | a duration, 100ms to 30s | `3s` | restart | receive, deliver, queue |
| `dkim2.message_bytes` | The largest message that is signed. Set it to the limit of the daemon. A larger message that must be signed fails. | 1 to 134217728 | `33554432` | restart | receive, deliver, queue |
| `dkim2.working_set_bytes` | The memory deliver uses for signing at the same time. Further deliveries wait. | 1048576 to 68719476736 | `536870912` | restart | receive, deliver, queue |
| `dkim2.tenant` | The tenant name for all calls to the daemon. | a string (at most 128 octets) |  | restart | receive, deliver, queue |
| `dkim2.sign` | Signs the mail of own users. | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.sign_capability` | The secret, 32 random octets, that allows signing. | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.null_sender_accounts` | Accounts whose mail with an empty sender is signed for the domain of its From field, such as automatic replies of a mailbox server. They may write in any name. | a list: a string (at most 320 octets) (at most 64 entries) |  | restart | receive, deliver, queue |
| `dkim2.verify` | Verifies incoming mail before anything changes it. | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.process_capability` | The secret that allows verifying. | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.authserv_id` | The name in the Authentication-Results field. Without it core.hostname. | a DNS host name (at most 253 octets) |  | restart | receive, deliver, queue |
| `dkim2.sign_reports` | Signs the reports SwitchPost generates. | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.dsn_capability` | The secret that allows signing reports. | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.forward` | Continues the DKIM2 chain of mail that an alias forwards to one foreign address. | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.revise_capability` | The secret that allows this for a single copy. | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.forward_return` | The local part of the sender address of such copies, in the domain of the received address. | a string (at most 64 octets) |  | restart | receive, deliver, queue |
| `dkim2.batch_revise_capability` | The secret that allows this for several copies of one message. Without it such copies leave without a continued chain. | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |

## `core.instances → <name> → smtp.route_selection[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.use` | A lookup map as in Postfix transport(5): full address, address without its extension, then the domain. | one of transport_map |  | next attempt | deliver |
| `smtp.map_ref` | The lookup map for smtp.use. | a string (at most 64 octets) |  | next attempt | deliver |
| `smtp.lookup_key` | Whether the map is asked with the recipient or with the sender. | one of recipient, sender |  | next attempt | deliver |
| `smtp.route_allowlist_ref` | The routes that a map behind a connection may name. Another answer defers the recipient. | a list: a string (at most 64 octets) (at most 256 entries) |  | next attempt | deliver |
| `smtp.when` | When the entry applies. All conditions given must hold. | a mapping, below |  | next attempt | deliver |
| `smtp.route_ref` | The route to take. | a name in `routing.routes` |  | next attempt | deliver |
| `smtp.mta_hook_ref` | The entry of hooks.registrations that chooses the route. | a string (at most 255 octets) |  | next attempt | deliver |
| `smtp.lua_ref` | The Lua binding that chooses the route. | a string (at most 255 octets) |  | next attempt | deliver |
| `smtp.final_recipients` | Applies the entry also to recipients whose mail is stored here. It can move them only to another route of that kind. | true or false |  | next attempt | deliver |

## `core.instances → <name> → smtp.route_selection[] → smtp.when`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.envelope_sender` | Applies to this sender. | a string (at most 320 octets) |  | next attempt | deliver |
| `smtp.recipient_domain` | Applies to this recipient domain. | a DNS host name |  | next attempt | deliver |

## `core.instances → <name> → smtp.tls_profiles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.tls_policy` | How the connection is protected: none sends in the clear; may uses TLS when it is offered; encrypt demands it; verify also demands a valid certificate for the name of the next hop; fingerprint a certificate listed in smtp.spki_sha256; dane and dane_only follow TLSA records. The default is may, and none for a Unix socket. With mail exchangers DANE applies under every policy. | one of may, encrypt, verify, fingerprint, dane, dane_only | **required** | next attempt | deliver |
| `smtp.tls_profile_ref` | The TLS profile for the connection: trust, versions and a possible client certificate. | a name in `tls.profiles` |  | next attempt | deliver |
| `smtp.spki_sha256` | SHA-256 digests of the public keys that smtp.tls_policy: fingerprint accepts. | a list: a string (at most 95 octets) (at most 8 entries) |  | next attempt | deliver |

## `core.instances → <name> → smtp.route_groups → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.members` | The routes of the group. | a list of mappings, below | **required** | next attempt | deliver |

## `core.instances → <name> → smtp.route_groups → <name> → smtp.members[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.route_ref` | The route to take. | a name in `routing.routes` | **required** | next attempt | deliver |
| `smtp.weight` | The share of the route. Twice the weight gets about twice the recipients. | 1 to 1000000 | **required** | next attempt | deliver |

## `core.instances → <name> → smtp.sender_routes[]`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.empty_envelope_sender` | Applies to reports, which have an empty sender. | true or false |  | next attempt | deliver |
| `smtp.sender_domain` | Applies to senders in this domain. | a DNS host name |  | next attempt | deliver |
| `smtp.sender_map_ref` | A lookup map that names a route for the sender address, then for its domain. | a string (at most 64 octets) |  | next attempt | deliver |
| `smtp.route_allowlist_ref` | The routes that a map behind a connection may name. Another answer defers the recipient. | a list: a string (at most 64 octets) (at most 256 entries) |  | next attempt | deliver |
| `smtp.route_ref` | The route to take. | a name in `routing.routes` |  | next attempt | deliver |
| `smtp.route_group_ref` | The entry of smtp.route_groups to take. | a string (at most 64 octets) |  | next attempt | deliver |

## `core.instances → <name> → smtp.mx_limits`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.max_addresses` | The most addresses one attempt tries. | 2 to 100 | `10` | next attempt | deliver |
| `smtp.max_sessions` | The most connections one attempt opens. | 2 to 100 | `5` | next attempt | deliver |

## `core.instances → <name> → smtp.target_outage`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `smtp.failure_threshold` | After so many failed connections in a row the target is paused. | 1 to 1000 | `3` | restart | queue, deliver |
| `smtp.pause` | How long the target is paused. | a duration, 1s to 24h | `1m` | restart | queue, deliver |
| `smtp.max_probes` | How many deliveries try the target when the pause is over. If they fail, it is paused again. | 1 to 100 | `1` | restart | queue, deliver |
| `smtp.max_targets` | How many targets are tracked. | 1 to 1000000 | `10000` | restart | queue, deliver |

## `core.instances → <name> → core.ipc`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `core.cleanup_peer_uids` | The user IDs that may hand messages to cleanup, that is the user of receive. | a list: a 64-bit integer (at most 64 entries) |  | restart | cleanup, queue |
| `core.queue_ingest_peer_uids` | The user IDs that may publish messages in the queue, that is the user of cleanup. | a list: a 64-bit integer (at most 64 entries) |  | restart | queue |
| `core.queue_deliver_peer_uids` | The user IDs that may take delivery jobs from the queue, that is the user of deliver. | a list: a 64-bit integer (at most 64 entries) |  | restart | queue |
| `core.cleanup_uid` | The user ID that must serve the cleanup socket; a client refuses to talk to another. -1 stands for the user of the client itself. | -1 to 4294967295 | `-1` | restart | receive, queue |
| `core.queue_uid` | The user ID that must serve the queue sockets; a client refuses to talk to another. -1 stands for the user of the client itself. | -1 to 4294967295 | `-1` | restart | cleanup, queue, deliver, receive |

## `core.instances → <name> → prometheus.listeners`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `prometheus.receive` | The metrics address of the receive role. | host:port |  | restart | receive |
| `prometheus.cleanup` | The metrics address of the cleanup role. | host:port |  | restart | cleanup |
| `prometheus.queue` | The metrics address of the queue role. | host:port |  | restart | queue |
| `prometheus.deliver` | The metrics address of the deliver role. | host:port |  | restart | deliver |

## `admin.roles → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `admin.permissions` | The rights: inspect reads state, simulate plans a configuration, activate puts it in force, queue_mutate holds, releases, retries and moves recipients, and queue_cancel ends them. For a remote listener the list is an upper limit, and without it only inspect is allowed. | a list: one of inspect, queue_mutate, queue_cancel, simulate, activate (at most 5 entries) | **required** | restart | queue, receive, cleanup, deliver |
| `admin.users` | Local users, by name or number. They are recognized by the user ID of the connection. | a list: a string (at most 32 octets) (at most 64 entries) |  | restart | queue, receive, cleanup, deliver |
| `admin.principals` | Names in client certificates of remote operators. | a list: a string (at most 253 octets) (at most 64 entries) |  | restart | queue, receive, cleanup, deliver |
| `admin.instances` | The instances for which the role is valid. Without it all. | a list: a string (at most 64 octets) (at most 64 entries) |  | restart | queue, receive, cleanup, deliver |

## `admin.remote → <name>`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `admin.listen` | The address of the remote listener. | host:port | **required** | restart | queue, receive, cleanup, deliver |
| `admin.tls_profile_ref` | The TLS profile of the remote listener. It must demand a verified client certificate. | a name in `tls.profiles` | **required** | restart | queue, receive, cleanup, deliver |
| `admin.permissions` | The rights: inspect reads state, simulate plans a configuration, activate puts it in force, queue_mutate holds, releases, retries and moves recipients, and queue_cancel ends them. For a remote listener the list is an upper limit, and without it only inspect is allowed. | a list: one of inspect, queue_mutate, queue_cancel, simulate, activate (at most 5 entries) |  | restart | queue, receive, cleanup, deliver |

## `admin.manifest`

| Field | Meaning | Value | Default | Change | Seen by |
|---|---|---|---|---|---|
| `admin.manifest_file` | The manifest that switchpost-rollout(8) writes, relative to the main configuration file. | a string (at most 4096 octets) |  | next session | receive, cleanup, queue, deliver |
| `admin.manifest_keys` | The public Ed25519 keys, in base64, whose signature counts. The settings and Lua scripts must match the manifest exactly, or the configuration is refused. | a list: a string (at most 64 octets) (at most 8 entries) |  | next session | receive, cleanup, queue, deliver |
