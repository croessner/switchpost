# Configuration reference

Every field the loader takes, written by `make generate-config-reference` from the schema the programs use. [Configuration](configuration.md) explains the fields, and the [master example](switchpost.full.yaml) shows them together.

`<name>` stands for a name the operator chooses and `[]` for an entry of a list. A change takes effect at the next message, attempt or session, or needs a restart, as the column *Change* says. *Seen by* names the roles whose view holds the field; the others neither read nor log it.

## Top level

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `core.postmaster` | a mail address such as postmaster@example.org (at most 320 octets) |  | next session | receive |
| `core.max_generations` | 2 to 64 | `3` | next session | receive, cleanup, queue, deliver |
| `core.reload_timeout` | a duration, 1s to 10m | `30s` | next session | receive, cleanup, queue, deliver |
| `core.drain_timeout` | a duration, 1s to 24h | `5m` | next session | receive, cleanup, queue, deliver |
| `logging.format` | one of text, json | `text` | restart | receive, cleanup, queue, deliver, tlsrpt, lookup |
| `logging.level` | one of debug, info, warn, error | `info` | next session | receive, cleanup, queue, deliver, tlsrpt, lookup |
| `logging.output` | a string | `stderr` | restart | receive, cleanup, queue, deliver, tlsrpt, lookup |
| `logging.timing_unit` | one of us, ms, s | `us` | restart | receive, cleanup, queue, deliver, tlsrpt, lookup |
| `metrics.series_budget` | 1000 to 1000000 | `10000` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `metrics.buckets_seconds` | a list: a positive decimal number of seconds (at most 16 octets) (at most 20 entries) |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `metrics.queue_buckets_seconds` | a list: a positive decimal number of seconds (at most 16 octets) (at most 20 entries) |  | restart | queue |
| `core.condition_sets` | a mapping, below |  | next session | receive |
| `routing.routes` | a mapping from names to mappings, below |  | next attempt | queue, deliver |
| `routing.defaults` | a mapping, below |  | next transaction | receive, queue |
| `postgresql.profiles` | a mapping from names to mappings, below |  | restart | queue, lookup, deliver, tlsrpt |
| `prometheus.scrape` | a mapping, below |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.service_name` | a string (at most 64 octets) | `switchpost` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.resource` | a mapping from names to: a string (at most 256 octets) (at most 16 entries) |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.metrics` | true or false | `false` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.traces` | true or false | `false` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.logs` | true or false | `false` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.interval` | a duration, 1s to 1h | `30s` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.endpoint` | an https URL without user information or fragment (at most 4096 octets) |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.traces_endpoint` | an https URL without user information or fragment (at most 4096 octets) |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.logs_endpoint` | an https URL without user information or fragment (at most 4096 octets) |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.sampler` | one of parentbased_traceidratio | `parentbased_traceidratio` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.sample_rate` | a decimal number from 0 to 1 (at most 16 octets) | `0.01` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.traces_batch` | a mapping, below |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.tls` | a mapping, below |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.credentials` | a protected file, `${file:/path}` |  | restart | receive, cleanup, queue, deliver, tlsrpt |
| `tls.profiles` | a mapping from names to mappings, below |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `ldap.profiles` | a mapping from names to mappings, below |  | restart | lookup |
| `mysql.profiles` | a mapping from names to mappings, below |  | restart | lookup |
| `redis.profiles` | a mapping from names to mappings, below |  | restart | lookup |
| `dns.profiles` | a mapping from names to mappings, below |  | restart | deliver, tlsrpt, receive |
| `tlsrpt.organizations` | a mapping from names to mappings, below |  | restart | deliver, tlsrpt |
| `tlsrpt.service` | a mapping, below |  | restart | tlsrpt |
| `lookup.helper` | a mapping, below |  | restart | lookup |
| `smtp.rate_limits` | a mapping from names to mappings, below |  | restart | deliver |
| `smtpd.rate_limits` | a mapping from names to mappings, below |  | restart | queue |
| `dsn.templates` | a mapping from names to mappings, below |  | next attempt | queue |
| `nauthilus.profiles` | a mapping from names to mappings, below |  | restart | receive |
| `core.instances` | a mapping from names to mappings, below | **required** | restart | receive, cleanup, queue, deliver |
| `admin.roles` | a mapping from names to mappings, below |  | restart | queue, receive, cleanup, deliver |
| `admin.remote` | a mapping from names to mappings, below |  | restart | queue, receive, cleanup, deliver |
| `admin.manifest` | a mapping, below |  | next session | receive, cleanup, queue, deliver |

## `core.condition_sets`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `core.networks` | a mapping from names to: a list: an IP prefix such as 10.42.0.0/16 (at most 1000 entries) |  | next session | receive |
| `core.strings` | a mapping from names to: a list: a string (at most 1000 entries) |  | next session | receive |

## `routing.routes → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `routing.transport` | one of smtp, lmtp, srsmail, discard, grpc | **required** | next attempt | receive, queue, deliver |
| `smtp.next_hop` | host:port, unix:/absolute/path or mx |  | next attempt | receive, queue, deliver |
| `routing.allowed_networks` | a list: an IP prefix such as 10.42.0.0/16 (at most 32 entries) |  | next attempt | queue, deliver |
| `smtp.final_delivery` | true or false | `false` | next attempt | queue, deliver |
| `smtp.temporary_replies` | a list: a string (at most 512 octets) (at most 32 entries) |  | next attempt | queue, deliver |
| `smtp.max_recipients` | 0 to 100000 | `0` | next attempt | queue, deliver |
| `smtp.max_concurrency` | 0 to 100000 | `0` | next attempt | queue, deliver |
| `smtp.min_transaction_interval` | a duration, at most 1h |  | next attempt | queue, deliver |
| `smtp.chunking` | true or false | `false` | next attempt | queue, deliver |
| `smtp.connection_reuse` | a mapping, below |  | next attempt | queue, deliver |
| `smtp.provenance` | a mapping, below |  | next attempt | queue, deliver |
| `smtp.delivery_headers` | a mapping, below |  | next attempt | queue, deliver |
| `smtp.tls_policy` | one of none, may, encrypt, verify, fingerprint, dane, dane_only |  | next attempt | queue, deliver |
| `smtp.tls_profile_ref` | a name in `tls.profiles` |  | next attempt | queue, deliver |
| `smtp.spki_sha256` | a list: a string (at most 95 octets) (at most 8 entries) |  | next attempt | queue, deliver |
| `smtp.policy_map_ref` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.ehlo_name` | a DNS host name |  | next attempt | queue, deliver |
| `smtp.bind_ipv4` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.bind_ipv6` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.destination_limit_map_ref` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.default_destination_limit_ref` | a name in `smtp.rate_limits` |  | next attempt | queue, deliver |
| `smtp.auth` | a mapping, below |  | next attempt | queue, deliver |
| `forwarding.srsmail` | a mapping, below |  | next attempt | queue, deliver |
| `grpc.endpoint` | host:port |  | next attempt | queue, deliver |
| `grpc.destination_instance` | a string (at most 128 octets) |  | next attempt | queue, deliver |
| `grpc.tls_profile_ref` | a name in `tls.profiles` |  | next attempt | deliver |
| `grpc.auth` | a mapping, below |  | next attempt | deliver |
| `grpc.rpc_timeout` | a duration, 1s to 1h | `30s` | next attempt | deliver |
| `grpc.idle_timeout` | a duration, 1s to 24h | `15m` | next attempt | deliver |
| `grpc.keepalive` | a mapping, below |  | next attempt | deliver |
| `grpc.window` | a duration, 1s to 1h | `1m` | next attempt | deliver |
| `grpc.max_rpc_attempts` | 1 to 1000000 | `300` | next attempt | deliver |

## `routing.routes → <name> → smtp.connection_reuse`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.enabled` | true or false | `false` | next attempt | queue, deliver |
| `smtp.max_transactions` | 1 to 10000 | `50` | next attempt | queue, deliver |
| `smtp.idle_timeout` | a duration, at most 5m |  | next attempt | queue, deliver |

## `routing.routes → <name> → smtp.provenance`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.xclient` | true or false | `false` | next attempt | queue, deliver |
| `smtp.xforward` | true or false | `false` | next attempt | queue, deliver |
| `smtp.attributes` | a list: one of NAME, ADDR, PORT, PROTO, HELO, IDENT, SOURCE (at most 7 entries) |  | next attempt | queue, deliver |
| `smtp.required` | true or false | `false` | next attempt | queue, deliver |

## `routing.routes → <name> → smtp.delivery_headers`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.delivered_to` | true or false | `false` | next attempt | queue, deliver |
| `smtp.x_original_to` | true or false | `false` | next attempt | receive, queue, deliver |
| `smtp.return_path` | true or false | `false` | next attempt | queue, deliver |
| `smtp.remove` | a list: a string (at most 76 octets) (at most 64 entries) |  | next attempt | queue, deliver |

## `routing.routes → <name> → smtp.auth`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.mechanism` | one of plain |  | next attempt | queue, deliver |
| `smtp.username` | a string (at most 256 octets) |  | next attempt | queue, deliver |
| `smtp.password` | a protected file, `${file:/path}` |  | next attempt | queue, deliver |

## `routing.routes → <name> → forwarding.srsmail`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `forwarding.mode` | one of redirect, return | `redirect` | next attempt | receive, queue, deliver |
| `forwarding.token` | a protected file, `${file:/path}` |  | next attempt | queue, deliver |
| `forwarding.instance` | a string (at most 64 octets) |  | next attempt | receive, queue, deliver |
| `forwarding.route` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `forwarding.signing_domain` | a DNS host name |  | next attempt | queue, deliver |
| `forwarding.require_tls` | true or false |  | next attempt | queue, deliver |
| `forwarding.marker_field` | a string (at most 64 octets) | `X-Sieve-Redirected-From` | next attempt | receive, queue, deliver |
| `forwarding.unmarked_route_ref` | a name in `routing.routes` |  | next attempt | queue, deliver |
| `forwarding.timeout` | a duration, 1s to 10m | `2m` | next attempt | queue, deliver |
| `forwarding.classic_local_route` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `forwarding.local_domains` | a list: a DNS host name (at most 1024 entries) |  | next attempt | queue, deliver |
| `forwarding.max_message_bytes` | 1024 to 268435456 | `52428800` | next attempt | queue, deliver |
| `forwarding.working_set_bytes` | 1048576 to 68719476736 | `1073741824` | next attempt | queue, deliver |

## `routing.routes → <name> → grpc.auth`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `grpc.method` | one of shared_secret, mtls, oauth2 |  | next attempt | deliver |
| `grpc.service_id` | a string (at most 64 octets) |  | next attempt | deliver |
| `grpc.secret` | a protected file, `${file:/path}` |  | next attempt | deliver |
| `grpc.tls_profile_ref` | a name in `tls.profiles` |  | next attempt | deliver |
| `grpc.token_url` | an https URL without user information or fragment (at most 4096 octets) |  | next attempt | deliver |
| `grpc.token_tls_profile_ref` | a name in `tls.profiles` |  | next attempt | deliver |
| `grpc.client_id` | a string (at most 256 octets) |  | next attempt | deliver |
| `grpc.client_secret` | a protected file, `${file:/path}` |  | next attempt | deliver |
| `grpc.scopes` | a list: a string (at most 128 octets) (at most 16 entries) |  | next attempt | deliver |

## `routing.routes → <name> → grpc.keepalive`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `grpc.interval` | a duration, 10s to 24h |  | next attempt | deliver |
| `grpc.timeout` | a duration, 1s to 5m | `20s` | next attempt | deliver |
| `grpc.permit_without_stream` | true or false | `false` | next attempt | deliver |

## `routing.defaults`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `routing.relayhost_ref` | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.relay_transport_ref` | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.mailbox_transport_ref` | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |

## `postgresql.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `postgresql.endpoint` | a string | **required** | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.password` | a protected file, `${file:/path}` |  | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.tls_profile_ref` | a name in `tls.profiles` |  | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.database` | a string (at most 63 octets) | **required** | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.username` | a string (at most 63 octets) | **required** | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.connect_timeout` | a duration, 100ms to 1m | `2s` | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.statement_timeout` | a duration, 100ms to 10m | `3s` | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.pool_size` | 2 to 1000 | `8` | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.reserved_dispatch_connections` | 0 to 999 | `0` | restart | queue, lookup, deliver, tlsrpt |
| `postgresql.durability` | one of local, remote_write, remote_apply | `local` | restart | queue, lookup, deliver, tlsrpt |

## `prometheus.scrape`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `prometheus.path` | a clean absolute path (at most 64 octets) | `/metrics` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `prometheus.scrape_timeout` | a duration, 100ms to 1m | `3s` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `prometheus.tls_profile_ref` | a name in `tls.profiles` |  | restart | receive, cleanup, queue, deliver, tlsrpt |

## `otel.traces_batch`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `otel.buffer_spans` | 16 to 1000000 | `2048` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.batch_spans` | 1 to 10000 | `256` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.interval` | a duration, 100ms to 1m | `2s` | restart | receive, cleanup, queue, deliver, tlsrpt |
| `otel.timeout` | a duration, 100ms to 30s | `3s` | restart | receive, cleanup, queue, deliver, tlsrpt |

## `otel.tls`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `otel.tls_profile_ref` | a name in `tls.profiles` |  | restart | receive, cleanup, queue, deliver, tlsrpt |

## `tls.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tls.min_version` | one of 1.2, 1.3 | `1.2` | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.certificates` | a list of mappings, below |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.sni` | a mapping from names to mappings, below |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.reload` | a mapping, below |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.client_auth` | one of none, request, verify_if_given, require_and_verify | `none` | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.client_ca_file` | a clean absolute path |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.client_crl_file` | a clean absolute path |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.ca_file` | a clean absolute path |  | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.verify_server` | true or false | `true` | restart | receive, deliver, tlsrpt, queue, lookup |

## `tls.profiles → <name> → tls.certificates[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tls.chain` | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.private_key` | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup |

## `tls.profiles → <name> → tls.sni → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tls.certificates` | a list of mappings, below | **required** | restart | receive, deliver, tlsrpt, queue, lookup |

## `tls.profiles → <name> → tls.sni → <name> → tls.certificates[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tls.chain` | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup |
| `tls.private_key` | a protected file, `${file:/path}` | **required** | restart | receive, deliver, tlsrpt, queue, lookup |

## `tls.profiles → <name> → tls.reload`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tls.check_interval` | a duration, 1s to 24h | `5m` | restart | receive, deliver, tlsrpt, queue, lookup |

## `ldap.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `ldap.endpoints` | a list: a string (at most 512 octets) (at most 8 entries) | **required** | restart | lookup |
| `ldap.tls_mode` | one of implicit, starttls, none | `implicit` | restart | lookup |
| `ldap.tls_profile_ref` | a name in `tls.profiles` |  | restart | lookup |
| `ldap.bind` | one of simple, external, anonymous | `simple` | restart | lookup |
| `ldap.bind_dn` | a string |  | restart | lookup |
| `ldap.bind_password` | a protected file, `${file:/path}` |  | restart | lookup |
| `ldap.connect_timeout` | a duration, 100ms to 1m | `2s` | restart | lookup |
| `ldap.idle_timeout` | a duration, 1s to 1h | `1m` | restart | lookup |
| `ldap.pool_size` | 1 to 1000 | `8` | restart | lookup |

## `mysql.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `mysql.endpoint` | a string (at most 512 octets) | **required** | restart | lookup |
| `mysql.database` | a string (at most 64 octets) | **required** | restart | lookup |
| `mysql.username` | a string (at most 80 octets) | **required** | restart | lookup |
| `mysql.password` | a protected file, `${file:/path}` |  | restart | lookup |
| `mysql.tls_profile_ref` | a name in `tls.profiles` |  | restart | lookup |
| `mysql.connect_timeout` | a duration, 100ms to 1m | `2s` | restart | lookup |
| `mysql.statement_timeout` | a duration, 100ms to 10m | `3s` | restart | lookup |
| `mysql.pool_size` | 1 to 1000 | `8` | restart | lookup |

## `redis.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `redis.mode` | one of standalone | `standalone` | restart | lookup |
| `redis.addresses` | a list: a string (at most 512 octets) (at most 1 entries) | **required** | restart | lookup |
| `redis.username` | a string (at most 128 octets) |  | restart | lookup |
| `redis.password` | a protected file, `${file:/path}` |  | restart | lookup |
| `redis.tls_profile_ref` | a name in `tls.profiles` |  | restart | lookup |
| `redis.database` | 0 to 1000000 | `0` | restart | lookup |
| `redis.connect_timeout` | a duration, 100ms to 1m | `2s` | restart | lookup |
| `redis.idle_timeout` | a duration, 1s to 1h | `1m` | restart | lookup |
| `redis.pool_size` | 1 to 1000 | `8` | restart | lookup |

## `dns.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dns.servers` | a list: an IP address without zone (at most 8 entries) | **required** | restart | deliver, tlsrpt, receive |
| `dns.port` | 1 to 65535 |  | restart | deliver, tlsrpt, receive |
| `dns.transport` | one of udp, tcp, tls | `tls` | restart | deliver, tlsrpt, receive |
| `dns.server_name` | a DNS host name |  | restart | deliver, tlsrpt, receive |
| `dns.tls_profile_ref` | a name in `tls.profiles` |  | restart | deliver, tlsrpt, receive |
| `dns.dnssec` | one of trusted_validator, local_validator | `trusted_validator` | restart | deliver, tlsrpt, receive |
| `dns.trust_anchor_file` | a clean absolute path |  | restart | deliver, tlsrpt, receive |
| `dns.attempts` | 1 to 8 | `2` | restart | deliver, tlsrpt, receive |
| `dns.timeout` | a duration, 100ms to 30s | `5s` | restart | deliver, tlsrpt, receive |
| `dns.cache_entries` | 0 to 10000000 | `10000` | restart | deliver, tlsrpt, receive |
| `dns.cache_max_ttl` | a duration, 1s to 24h | `1h` | restart | deliver, tlsrpt, receive |

## `tlsrpt.organizations → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tlsrpt.endpoint` | host:port | **required** | restart | deliver, tlsrpt |
| `tlsrpt.tls_profile_ref` | a name in `tls.profiles` | **required** | restart | deliver, tlsrpt |
| `tlsrpt.batch_interval` | a duration, 1s to 1h | `1m` | restart | deliver, tlsrpt |
| `tlsrpt.max_batch_bytes` | 4096 to 16777216 | `1048576` | restart | deliver, tlsrpt |
| `tlsrpt.max_entries` | 1 to 100000 | `1000` | restart | deliver, tlsrpt |
| `tlsrpt.max_pending_bytes` | 65536 to 1073741824 | `67108864` | restart | deliver, tlsrpt |
| `tlsrpt.timeout` | a duration, 100ms to 1m | `5s` | restart | deliver, tlsrpt |
| `tlsrpt.sender` | a mail address such as postmaster@example.org (at most 320 octets) |  | restart | deliver, tlsrpt |
| `tlsrpt.sources` | a list: a string (at most 255 octets) (at most 1024 entries) |  | restart | deliver, tlsrpt |
| `tlsrpt.storage` | one of local, postgresql | `local` | restart | deliver, tlsrpt |
| `tlsrpt.storage_profile_ref` | a name in `postgresql.profiles` |  | restart | deliver, tlsrpt |
| `tlsrpt.directory` | a clean absolute path |  | restart | deliver, tlsrpt |
| `tlsrpt.retention` | a duration, 48h to 8760h | `168h` | restart | deliver, tlsrpt |
| `tlsrpt.retry_window` | a duration, 1h to 72h | `24h` | restart | deliver, tlsrpt |
| `tlsrpt.transports` | a list: one of https, mailto (at most 2 entries) |  | restart | deliver, tlsrpt |
| `tlsrpt.dkim_selector` | a DNS host name (at most 63 octets) |  | restart | deliver, tlsrpt |
| `tlsrpt.dkim_key` | a protected file, `${file:/path}` |  | restart | deliver, tlsrpt |
| `tlsrpt.receive_reports` | true or false | `false` | restart | deliver, tlsrpt |
| `tlsrpt.receive_domains` | a list: a DNS host name (at most 253 octets) (at most 10000 entries) |  | restart | deliver, tlsrpt |
| `tlsrpt.receive_directory` | a clean absolute path |  | restart | deliver, tlsrpt |
| `tlsrpt.receive_max_bytes` | 1048576 to 1099511627776 | `268435456` | restart | deliver, tlsrpt |

## `tlsrpt.service`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `tlsrpt.listen` | host:port |  | restart | tlsrpt |
| `tlsrpt.metrics_listen` | host:port |  | restart | tlsrpt |
| `tlsrpt.tls_profile_ref` | a name in `tls.profiles` |  | restart | tlsrpt |
| `tlsrpt.dns_profile_ref` | a name in `dns.profiles` |  | restart | tlsrpt |
| `tlsrpt.follow_up` | a duration, 1s to 12h | `1h` | restart | tlsrpt |
| `tlsrpt.submission` | host:port |  | restart | tlsrpt |
| `tlsrpt.submission_tls_profile_ref` | a name in `tls.profiles` |  | restart | tlsrpt |
| `tlsrpt.receive_listen` | host:port |  | restart | tlsrpt |
| `tlsrpt.receive_tls_profile_ref` | a name in `tls.profiles` |  | restart | tlsrpt |

## `lookup.helper`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.socket` | a clean absolute path |  | restart | lookup |
| `lookup.peer_uids` | a list: a 64-bit integer (at most 64 entries) |  | restart | lookup |
| `lookup.max_query_bytes` | 16 to 1048576 | `10000` | restart | lookup |
| `lookup.max_reply_bytes` | 16 to 1048576 | `100000` | restart | lookup |
| `lookup.max_length_digits` | 1 to 10 | `10` | restart | lookup |
| `lookup.idle_timeout` | a duration, 1s to 1h | `1m` | restart | lookup |
| `lookup.max_connections` | 1 to 10000 | `64` | restart | lookup |
| `lookup.providers` | a mapping from names to mappings, below |  | restart | lookup |

## `lookup.helper → lookup.providers → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.type` | one of postgresql, ldap, mysql, mariadb, redis | **required** | restart | lookup |
| `lookup.profile_ref` | a string (at most 64 octets) | **required** | restart | lookup |
| `lookup.base_dn` | a string |  | restart | lookup |
| `lookup.scope` | one of sub, one, base |  | restart | lookup |
| `lookup.attributes` | a list: a string (at most 128 octets) (at most 16 entries) |  | restart | lookup |
| `lookup.query` | a string (at most 4096 octets) | **required** | restart | lookup |
| `lookup.timeout` | a duration, 10ms to 1m | `3s` | restart | lookup |
| `lookup.max_rows` | 1 to 10000 | `100` | restart | lookup |

## `smtp.rate_limits → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.windows` | a list of mappings, below | **required** | restart | deliver |

## `smtp.rate_limits → <name> → smtp.windows[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.window` | a duration, 1s to 24h | **required** | restart | deliver |
| `smtp.max_recipient_attempts` | 1 to 100000000 | **required** | restart | deliver |

## `smtpd.rate_limits → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.key` | one of authenticated_account, client_ip | **required** | restart | queue |
| `smtpd.windows` | a list of mappings, below | **required** | restart | queue |

## `smtpd.rate_limits → <name> → smtpd.windows[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.window` | a duration, 1s to 744h | **required** | restart | queue |
| `smtpd.max_messages` | 1 to 100000000 |  | restart | queue |
| `smtpd.max_accepted_recipients` | 1 to 1000000000 |  | restart | queue |
| `smtpd.max_final_recipients` | 1 to 1000000000 |  | restart | queue |

## `dsn.templates → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dsn.failure` | a mapping, below |  | next attempt | queue |
| `dsn.delay` | a mapping, below |  | next attempt | queue |

## `dsn.templates → <name> → dsn.failure`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dsn.subject` | a string (at most 150 octets) |  | next attempt | queue |
| `dsn.body` | a text (at most 4000 octets) |  | next attempt | queue |

## `dsn.templates → <name> → dsn.delay`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dsn.subject` | a string (at most 150 octets) |  | next attempt | queue |
| `dsn.body` | a text (at most 4000 octets) |  | next attempt | queue |

## `nauthilus.profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.password` | a mapping, below |  | restart | receive |
| `nauthilus.oauth` | a mapping, below |  | restart | receive |

## `nauthilus.profiles → <name> → nauthilus.password`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.tenant` | a string (at most 63 octets) |  | restart | receive |
| `nauthilus.protocol` | one of grpc | `grpc` | restart | receive |
| `nauthilus.endpoint` | host:port |  | restart | receive |
| `nauthilus.server_name` | a DNS host name |  | restart | receive |
| `nauthilus.tls_profile_ref` | a name in `tls.profiles` |  | restart | receive |
| `nauthilus.service_auth` | a mapping, below |  | restart | receive |
| `nauthilus.account_id_source` | one of account_field, unique_user_id_field | `account_field` | restart | receive |

## `nauthilus.profiles → <name> → nauthilus.password → nauthilus.service_auth`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.method` | one of basic, bearer, client_credentials |  | restart | receive |
| `nauthilus.username` | a protected file, `${file:/path}` |  | restart | receive |
| `nauthilus.password` | a protected file, `${file:/path}` |  | restart | receive |
| `nauthilus.token` | a protected file, `${file:/path}` |  | restart | receive |
| `nauthilus.token_url` | an https URL without user information or fragment |  | restart | receive |
| `nauthilus.client_id` | a protected file, `${file:/path}` |  | restart | receive |
| `nauthilus.client_secret` | a protected file, `${file:/path}` |  | restart | receive |
| `nauthilus.client_auth` | one of client_secret_basic, client_secret_post |  | restart | receive |
| `nauthilus.scopes` | a list: a string (at most 128 octets) (at most 16 entries) |  | restart | receive |

## `nauthilus.profiles → <name> → nauthilus.oauth`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.introspection_url` | an https URL without user information or fragment |  | restart | receive |
| `nauthilus.tls_profile_ref` | a name in `tls.profiles` |  | restart | receive |
| `nauthilus.service_auth` | a mapping, below |  | restart | receive |
| `nauthilus.account_claim` | a string (at most 64 octets) |  | restart | receive |
| `nauthilus.issuer` | a string (at most 512 octets) |  | restart | receive |
| `nauthilus.audience` | a string (at most 512 octets) |  | restart | receive |
| `nauthilus.scope` | a string (at most 128 octets) |  | restart | receive |

## `nauthilus.profiles → <name> → nauthilus.oauth → nauthilus.service_auth`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.method` | one of client_secret_basic | `client_secret_basic` | restart | receive |
| `nauthilus.client_id` | a protected file, `${file:/path}` |  | restart | receive |
| `nauthilus.client_secret` | a protected file, `${file:/path}` |  | restart | receive |

## `core.instances → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `core.hostname` | a DNS host name | **required** | restart | receive, cleanup, queue, deliver |
| `core.postmaster` | a mail address such as postmaster@example.org (at most 320 octets) |  | next session | receive, queue |
| `core.condition_sets` | a mapping, below |  | next session | receive |
| `core.soft_bounce` | true or false | `false` | next transaction | receive, queue |
| `dsn.double_bounce_recipient` | a mail address such as postmaster@example.org (at most 320 octets) |  | next attempt | queue |
| `dsn.delay_notice` | a mapping, below |  | next attempt | queue |
| `dsn.failure_report` | a mapping, below |  | next attempt | queue |
| `dsn.template_ref` | a name in `dsn.templates` |  | next attempt | queue |
| `smtpd.max_connections` | 1 to 1000000 | `100` | next session | receive |
| `smtpd.max_tls_handshakes` | 1 to 1000000 | `1000` | next session | receive |
| `smtpd.postmaster_target` | a mail address such as postmaster@example.org (at most 320 octets) |  | next transaction | receive |
| `smtpd.extensions` | a list: one of SIZE, 8BITMIME, PIPELINING, ENHANCEDSTATUSCODES, SMTPUTF8, DSN, STARTTLS, REQUIRETLS, LIMITS, AUTH, CHUNKING (at most 16 entries) |  | next session | receive |
| `smtpd.listeners` | a mapping from names to mappings, below |  | next session | receive |
| `smtpd.limits` | a mapping, below |  | next session | receive |
| `smtpd.admission` | a mapping, below |  | next session | receive |
| `smtpd.timeouts` | a mapping, below |  | next session | receive |
| `smtpd.inbound_domains` | a list of mappings, below |  | next transaction | receive, cleanup, queue |
| `smtpd.relay_default` | one of reject, permit | `reject` | next transaction | receive |
| `smtpd.relay_rules` | a list of mappings, below |  | next transaction | receive |
| `smtpd.mail_from_default` | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.mail_from_rules` | a list of mappings, below |  | next transaction | receive |
| `smtpd.rcpt_default` | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.reject_policy` | a list of mappings, below |  | next transaction | receive |
| `smtpd.unknown_recipient_reply` | one of generic, reason, address | `generic` | next transaction | receive |
| `smtpd.reject_footers` | a list of mappings, below |  | next transaction | receive |
| `smtpd.rcpt_rules` | a list of mappings, below |  | next transaction | receive |
| `smtpd.restriction_classes` | a mapping from names to: a string (at most 320 octets) (at most 32 entries) |  | next transaction | receive |
| `smtpd.connect_default` | one of permit, reject | `permit` | next session | receive |
| `smtpd.connect_rules` | a list of mappings, below |  | next session | receive |
| `smtpd.helo_default` | one of permit, reject | `permit` | next session | receive |
| `smtpd.helo_rules` | a list of mappings, below |  | next session | receive |
| `smtpd.before_data_default` | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.before_data_rules` | a list of mappings, below |  | next transaction | receive |
| `smtpd.end_of_message_default` | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.end_of_message_rules` | a list of mappings, below |  | next transaction | receive |
| `smtpd.end_of_headers_default` | one of permit, reject | `permit` | next transaction | receive |
| `smtpd.end_of_headers_rules` | a list of mappings, below |  | next transaction | receive |
| `lookup.maps` | a mapping from names to mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.connections` | a mapping from names to mappings, below |  | next transaction | receive, deliver |
| `policy.services` | a mapping from names to mappings, below |  | next transaction | receive |
| `nauthilus.policies` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.filters` | a mapping from names to mappings, below |  | next transaction | receive |
| `hooks.registrations` | a mapping from names to mappings, below |  | next transaction | receive, deliver |
| `lua.root` | a clean absolute path (at most 4096 octets) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.platform` | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.worker` | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.budget` | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.bindings` | a mapping from names to mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.calls` | a list of mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `smtpd.finding_sources` | a list of mappings, below |  | next transaction | receive |
| `smtpd.authserv_id` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.hold_sources` | a list of mappings, below |  | next transaction | receive |
| `smtpd.discard_sources` | a list of mappings, below |  | next transaction | receive |
| `lookup.max_parallel` | 1 to 10000 | `64` | next transaction | receive, deliver |
| `lookup.max_waiting` | 0 to 10000 | `32` | next transaction | receive, deliver |
| `lookup.wait_timeout` | a duration, 1ms to 10s | `200ms` | next transaction | receive, deliver |
| `lookup.alias_map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `lookup.alias_limits` | a mapping, below |  | next transaction | receive |
| `lookup.alias_forward_domains` | a list: a DNS host name (at most 1024 entries) |  | next transaction | receive |
| `lookup.alias_forward_any` | true or false | `false` | next transaction | receive |
| `lookup.alias_forward_return` | a string (at most 64 octets) |  | restart | queue |
| `lookup.alias_self_target` | one of loop, mailbox | `loop` | next transaction | receive |
| `lookup.recipient_delimiter` | a string (at most 8 octets) |  | next transaction | receive, deliver |
| `canonical.classes` | a list: one of envelope_sender, envelope_recipient, header_sender, header_recipient (at most 4 entries) |  | next transaction | receive |
| `canonical.sender_map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `canonical.recipient_map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `canonical.map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `bcc.rules` | a list of mappings, below |  | next transaction | receive |
| `routing.defaults` | a mapping, below |  | next transaction | receive, queue |
| `smtpd.authentication` | a mapping, below |  | next session | receive |
| `smtpd.auth_capabilities_default_mechanisms` | a list: one of OAUTHBEARER, XOAUTH2, PLAIN, LOGIN (at most 4 entries) |  | next session | receive |
| `smtpd.auth_capabilities_rules` | a list of mappings, below |  | next session | receive |
| `cleanup.staging` | a mapping, below | **required** | restart | cleanup |
| `cleanup.max_parallel` | 1 to 10000 | `16` | restart | cleanup |
| `cleanup.max_waiting` | 0 to 10000 | `8` | restart | cleanup |
| `cleanup.wait_timeout` | a duration, 10ms to 1m | `500ms` | next session | receive, cleanup |
| `cleanup.max_final_recipients` | 1 to 100000 | `1000` | next transaction | receive, cleanup |
| `cleanup.before_queue_default` | one of permit, reject, defer | `permit` | next transaction | cleanup |
| `cleanup.before_queue_rules` | a list of mappings, below |  | next transaction | cleanup |
| `cleanup.signing` | a mapping, below |  | next transaction | cleanup |
| `queue.store` | a mapping, below | **required** | restart | queue |
| `queue.reserve_bytes` | 0 to 1125899906842624 |  | restart | queue |
| `queue.lease` | a mapping, below |  | restart | queue, deliver |
| `queue.overload` | a mapping, below |  | next transaction | queue |
| `queue.handoff_timeout` | a duration, 1s to 10m | `10s` | next transaction | receive, cleanup, queue |
| `queue.retry` | a mapping, below |  | next attempt | queue |
| `queue.concurrency` | a mapping, below |  | next attempt | queue |
| `queue.hold` | a mapping, below |  | restart | queue |
| `queue.hold_notify_by_mail_enabled` | true or false | `false` | restart | queue |
| `grpc.relay` | a mapping, below |  | next session | receive |
| `jmap.submit` | a mapping, below |  | next session | receive |
| `grpc.max_active_transfers` | 1 to 10000 | `32` | restart | receive, deliver |
| `grpc.max_active_per_egress` | 1 to 10000 | `8` | restart | deliver |
| `grpc.max_waiting` | 0 to 10000 | `0` | restart | deliver |
| `grpc.wait_timeout` | a duration, 1ms to 1m | `200ms` | restart | deliver |
| `grpc.keepalive_policy` | a mapping, below |  | restart | receive |
| `routing.per_service` | a mapping, below |  | restart | receive, queue |
| `queue.classes` | a mapping from names to mappings, below |  | next attempt | queue |
| `queue.retry_profiles` | a mapping from names to mappings, below |  | next attempt | queue |
| `queue.max_pace_duration` | a duration, 1s to 24h | `10m` | next attempt | queue |
| `smtp.ehlo_name` | a DNS host name |  | next attempt | queue, deliver |
| `smtp.source_ip_limits` | a mapping from names to mappings, below |  | restart | deliver |
| `smtp.rate_state_directory` | a clean absolute path |  | restart | deliver |
| `smtpd.rate_limits_ref` | a list: a string (at most 64 octets) (at most 2 entries) |  | restart | queue |
| `smtpd.on_rate_limit_exceeded` | one of defer | `defer` | restart | queue |
| `smtp.bind_ipv4` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.bind_ipv6` | a string (at most 64 octets) |  | next attempt | queue, deliver |
| `smtp.max_parallel` | 1 to 10000 | `32` | next attempt | deliver |
| `smtp.timeouts` | a mapping, below |  | next attempt | deliver |
| `smtp.outbound_hooks` | a list: a string (at most 255 octets) (at most 16 entries) |  | next attempt | deliver |
| `dkim2.daemon` | a mapping, below |  | restart | receive, deliver, queue |
| `smtp.route_selection` | a list of mappings, below |  | next attempt | deliver |
| `smtp.tls_profiles` | a mapping from names to mappings, below |  | next attempt | deliver |
| `smtp.route_groups` | a mapping from names to mappings, below |  | next attempt | deliver |
| `smtp.sender_routes` | a list of mappings, below |  | next attempt | deliver |
| `dns.profile_ref` | a name in `dns.profiles` |  | restart | deliver |
| `smtpd.dns_profile_ref` | a name in `dns.profiles` |  | next transaction | receive |
| `smtp.sts_state_directory` | a clean absolute path |  | restart | deliver |
| `smtp.sts_state_profile_ref` | a name in `postgresql.profiles` |  | restart | deliver |
| `tlsrpt.organization_ref` | a name in `tlsrpt.organizations` |  | restart | deliver |
| `smtp.self_endpoints` | a list: host:port (at most 64 entries) |  | next attempt | deliver |
| `smtp.mx_limits` | a mapping, below |  | next attempt | deliver |
| `smtp.target_outage` | a mapping, below |  | restart | queue, deliver |
| `core.runtime_directory` | a clean absolute path |  | restart | receive, cleanup, queue, deliver |
| `core.ipc` | a mapping, below |  | restart | receive, cleanup, queue, deliver |
| `prometheus.textfile` | a clean absolute path |  | restart | queue |
| `prometheus.listeners` | a mapping, below |  | restart | receive, cleanup, queue, deliver |

## `core.instances → <name> → core.condition_sets`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `core.networks` | a mapping from names to: a list: an IP prefix such as 10.42.0.0/16 (at most 1000 entries) |  | next session | receive |
| `core.strings` | a mapping from names to: a list: a string (at most 1000 entries) |  | next session | receive |

## `core.instances → <name> → dsn.delay_notice`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dsn.enabled` | true or false | `true` | next attempt | queue |
| `dsn.after` | a duration, 1s to 744h | `4h` | next attempt | queue |

## `core.instances → <name> → dsn.failure_report`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dsn.default_return` | one of headers, full | `headers` | next attempt | queue |
| `dsn.max_full_message_bytes` | 1 to 16777216 | `1048576` | next attempt | queue |

## `core.instances → <name> → smtpd.listeners → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.protocol` | one of smtp, submission, lmtp | **required** | next session | receive |
| `smtpd.addresses` | a list: an IP address without zone (at most 16 entries) | **required** | next session | receive, deliver |
| `smtpd.port` | 1 to 65535 | **required** | next session | receive, deliver |
| `smtpd.max_connections` | 1 to 1000000 |  | next session | receive |
| `smtpd.tls_profile_ref` | a name in `tls.profiles` |  | next session | receive |
| `smtpd.tls_mode` | one of none, starttls, starttls_required, implicit | `none` | next session | receive |
| `smtpd.identity_map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.trace_client` | one of show, hide | `show` | next session | receive |
| `smtpd.greeting_delay` | a duration, at most 30s |  | next session | receive |
| `smtpd.reject_unauth_pipelining` | true or false |  | next session | receive |
| `smtpd.auth_mechanisms` | a list: one of OAUTHBEARER, XOAUTH2, PLAIN, LOGIN (at most 4 entries) |  | next session | receive |
| `smtpd.milter_service` | a string (at most 64 octets) |  | next session | receive |
| `smtpd.remove_bcc` | true or false |  | next session | receive |
| `smtpd.add_missing_headers` | true or false |  | next session | receive |
| `smtpd.prepared` | true or false |  | next session | receive |
| `smtpd.offer_requiretls` | true or false | `true` | next session | receive |
| `smtpd.prepared_client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.prepared_grant_key` | a protected file, `${file:/path}` |  | next session | receive |
| `smtpd.redirect_accounts` | a list: a string (at most 256 octets) (at most 16 entries) |  | next session | receive |
| `smtpd.auth_proxy_accounts` | a list: a string (at most 256 octets) (at most 16 entries) |  | next session | receive |
| `smtpd.auth_proxy_domains` | a list: a DNS host name (at most 64 entries) |  | next session | receive |
| `smtpd.proxy_protocol` | a mapping, below |  | next session | receive |
| `smtpd.xclient` | a mapping, below |  | next session | receive |
| `smtpd.xforward` | a mapping, below |  | next session | receive |

## `core.instances → <name> → smtpd.listeners → <name> → smtpd.proxy_protocol`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.version` | one of none, v1, v2 | `none` | next session | receive |
| `smtpd.trusted_peers` | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.header_timeout` | a duration, 100ms to 30s | `3s` | next session | receive |

## `core.instances → <name> → smtpd.listeners → <name> → smtpd.xclient`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.trusted_peers` | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.attributes` | a list: one of NAME, ADDR, PORT, PROTO, HELO (at most 5 entries) |  | next session | receive |

## `core.instances → <name> → smtpd.listeners → <name> → smtpd.xforward`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.trusted_peers` | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next session | receive |
| `smtpd.attributes` | a list: one of NAME, ADDR, PORT, PROTO, HELO, IDENT, SOURCE (at most 7 entries) |  | next session | receive |

## `core.instances → <name> → smtpd.limits`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.max_message_bytes` | 1024 to 1099511627776 | `52428800` | next session | receive |
| `smtpd.max_accepted_recipients` | 1 to 100000 | `100` | next session | receive |
| `smtpd.max_received_headers` | 1 to 1000 | `100` | next transaction | receive |
| `smtpd.max_header_bytes` | 1024 to 1048576 | `1048576` | next transaction | receive |
| `smtpd.max_header_fields` | 10 to 100000 | `5000` | next transaction | receive |
| `smtpd.max_mime_depth` | 1 to 100 | `100` | next transaction | receive |
| `smtpd.max_mime_parts` | 1 to 1000000 | `10000` | next transaction | receive |
| `smtpd.max_mime_boundary_bytes` | 70 to 4096 | `2048` | next transaction | receive |
| `smtpd.max_address_tokens_per_header` | 10 to 1000000 | `10000` | next transaction | receive |
| `smtpd.max_recipients_per_domain` | 1 to 100000 | `100000` | next transaction | receive |
| `smtpd.max_data_line_bytes` | 1000 to 65536 | `1000` | next session | receive |
| `smtpd.max_session_messages` | 1 to 10000 | `50` | next session | receive |
| `smtpd.decision_history` | 0 to 100000 | `1000` | restart | receive |
| `smtpd.max_command_buffer_bytes` | 512 to 1048576 | `16384` | next session | receive |
| `smtpd.max_pipelined_commands` | 1 to 1000 | `32` | next session | receive |

## `core.instances → <name> → smtpd.admission`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.window` | a duration, 1s to 1h | `1m` | next session | receive |
| `smtpd.max_connections_per_ip` | 1 to 1000000 | `50` | next session | receive |
| `smtpd.max_connection_starts` | 1 to 10000000 | `600` | next session | receive |
| `smtpd.max_tls_starts` | 1 to 10000000 | `600` | next session | receive |
| `smtpd.max_auth_attempts` | 1 to 10000000 | `120` | next session | receive |
| `smtpd.max_rcpt_attempts` | 1 to 10000000 | `3000` | next session | receive |
| `smtpd.max_rcpt_rejections` | 1 to 10000000 | `30` | next session | receive |
| `smtpd.rcpt_exempt_client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries) |  | next session | receive |
| `smtpd.max_client_entries` | 100 to 10000000 | `50000` | next session | receive |
| `smtpd.max_session_errors` | 1 to 1000 | `10` | next session | receive |
| `smtpd.error_delay` | a duration, at most 1m |  | next session | receive |
| `smtpd.error_delay_after` | 1 to 1000 | `10` | next session | receive |
| `smtpd.min_data_bytes_per_second` | 1 to 1000000000 | `100` | next session | receive |
| `smtpd.progress_grace` | a duration, 1s to 2h | `30s` | next session | receive |
| `smtpd.max_nonprogress_commands` | 1 to 10000 | `20` | next session | receive |

## `core.instances → <name> → smtpd.timeouts`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.greeting` | a duration, 1s to 10m | `30s` | next session | receive |
| `smtpd.command` | a duration, 10s to 1h | `5m` | next session | receive |
| `smtpd.data` | a duration, 10s to 2h | `10m` | next session | receive |
| `smtpd.session` | a duration, 1m to 6h | `1h` | next session | receive |
| `smtpd.tls_handshake` | a duration, 1s to 2m | `30s` | next session | receive |
| `smtpd.stage` | a duration, 1s to 5m | `30s` | next transaction | receive |
| `smtpd.end_of_message` | a duration, 1s to 10m | `30s` | next transaction | receive |
| `smtpd.before_queue` | a duration, 100ms to 5m | `5m` | next transaction | cleanup |

## `core.instances → <name> → smtpd.inbound_domains[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.domain` | a DNS host name |  | next transaction | receive, cleanup, queue |
| `smtpd.domain_map_ref` | a string (at most 255 octets) |  | next transaction | receive, cleanup, queue |
| `smtpd.recipient_service_ref` | a string (at most 255 octets) |  | next transaction | receive, cleanup, queue |
| `smtpd.route_allowlist_ref` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue |
| `smtpd.route_ref` | a name in `routing.routes` |  | next transaction | receive, cleanup, queue |
| `smtpd.recipients_map_ref` | a string (at most 255 octets) |  | next transaction | receive, cleanup, queue |
| `smtpd.recipient_class` | one of local, relay, virtual_alias, virtual_mailbox | `local` | next transaction | receive, cleanup, queue |

## `core.instances → <name> → smtpd.relay_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.when` | a mapping, below |  | next transaction | receive |
| `smtpd.action` | one of permit, reject, defer |  | next transaction | receive |
| `smtpd.mode` | one of enforce | `enforce` | next transaction | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.relay_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | true or false | `false` | next transaction | receive |
| `smtpd.destination_in` | a list: one of final, relay (at most 2 entries) |  | next transaction | receive |
| `smtpd.tls_client_cert_verified` | true or false | `false` | next transaction | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.tls_client_fingerprint_in` | a list: a SHA-256 fingerprint: 64 hex digits, optionally in colon-separated pairs (at most 1000 entries) |  | next transaction | receive |
| `smtpd.partner` | a string (at most 64 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.mail_from_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | a mapping, below |  | next transaction | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.use` | one of sender_login, access_map, unknown_sender_domain, unlisted_sender |  | next transaction | receive |
| `smtpd.map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.policy_service_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | one of defer, continue |  | next transaction | receive |

## `core.instances → <name> → smtpd.mail_from_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.ingress_in` | a list: one of smtp, submission, lmtp, jmap (at most 4 entries) |  | next transaction | receive |
| `smtpd.sender_is_null` | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_not_null` | true or false | `false` | next transaction | receive |
| `smtpd.sender_address_in` | a list: a mail address such as postmaster@example.org (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.sender_address_not_in` | a list: a mail address such as postmaster@example.org (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.sender_domain_in` | a list: a DNS host name (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | true or false | `false` | next transaction | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |

## `core.instances → <name> → smtpd.mail_from_rules[] → smtpd.overrides`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.ok` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.reject_policy[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.reply_key` | one of rcpt.unknown, rcpt.relay_denied, connect.unknown_client, helo.unknown_domain, mail.unknown_domain, rcpt.unknown_domain, rcpt.unknown_relay_recipient, rcpt.unknown_virtual_alias, rcpt.unknown_virtual_mailbox, connect.dnsbl_listed | **required** | next transaction | receive |
| `smtpd.disposition` | one of temporary, permanent | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.reject_footers[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.reply_key` | one of *, connect.denied, connect.deferred, hello.denied, hello.deferred, mail.sender_denied, mail.sender_deferred, rcpt.unknown, rcpt.unknown_relay_recipient, rcpt.unknown_virtual_alias, rcpt.unknown_virtual_mailbox, connect.dnsbl_listed, rcpt.relay_denied, rcpt.relay_deferred, rcpt.denied, rcpt.deferred, rcpt.lookup_unavailable, rcpt.no_route, rcpt.unknown_domain, helo.unknown_domain, connect.unknown_client, mail.unknown_domain, data.denied, data.deferred, message.denied, message.deferred, header.denied, header.deferred | **required** | next transaction | receive |
| `smtpd.text` | a string (at most 400 octets) | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.rcpt_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | a mapping, below |  | next transaction | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.use` | one of access_map, account_access, unknown_recipient_domain, unknown_helo_hostname, unknown_reverse_client_hostname, dnsbl |  | next transaction | receive |
| `smtpd.map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.policy_service_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.milter_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | one of defer, continue |  | next transaction | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.dnsbl_zones` | a list: a DNS host name (at most 16 entries) |  | next transaction | receive |
| `smtpd.dnsbl_codes` | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next transaction | receive |

## `core.instances → <name> → smtpd.rcpt_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.ingress_in` | a list: one of smtp, submission, lmtp, jmap (at most 4 entries) |  | next transaction | receive |
| `smtpd.authenticated` | true or false | `false` | next transaction | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.recipient_domain_in` | a list: a DNS host name (at most 1024 entries; or a condition set) |  | next transaction | receive |
| `smtpd.sender_is_null` | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_not_null` | true or false | `false` | next transaction | receive |
| `smtpd.tls_client_fingerprint_in` | a list: a SHA-256 fingerprint: 64 hex digits, optionally in colon-separated pairs (at most 1000 entries) |  | next transaction | receive |

## `core.instances → <name> → smtpd.rcpt_rules[] → smtpd.overrides`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.ok` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.connect_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next session | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next session | receive |
| `smtpd.when` | a mapping, below |  | next session | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next session | receive |
| `smtpd.policy_service_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.nauthilus_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.milter_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.mta_hook_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.overrides` | a mapping, below |  | next session | receive |
| `smtpd.on_error` | one of defer, continue |  | next session | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next session | receive |

## `core.instances → <name> → smtpd.connect_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next session | receive |
| `smtpd.peer_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.helo_name_kind` | one of single_label, address_literal |  | next session | receive |
| `smtpd.helo_name_in` | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.authenticated` | true or false | `false` | next session | receive |
| `smtpd.sender_is_null` | true or false | `false` | next session | receive |
| `smtpd.accepted_rcpt_count_gt` | -1 to 100000 | `-1` | next session | receive |
| `smtpd.origin_in` | a list: one of external, system (at most 2 entries) |  | next session | receive |
| `smtpd.message_kind_in` | a list: one of message, dsn (at most 2 entries) |  | next session | receive |
| `smtpd.findings` | a list of mappings, below |  | next session | receive |

## `core.instances → <name> → smtpd.connect_rules[] → smtpd.when → smtpd.findings[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.check` | one of spf, dkim, dmarc, arc | **required** | next session | receive |
| `smtpd.result_in` | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next session | receive |

## `core.instances → <name> → smtpd.connect_rules[] → smtpd.overrides`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.ok` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.dunno` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.reject` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer_if_permit` | one of continue, defer |  | next session | receive |
| `smtpd.defer_if_reject` | one of continue, defer |  | next session | receive |
| `smtpd.prepend` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.permit` | one of permit, continue |  | next session | receive |
| `smtpd.deny` | one of reject, defer |  | next session | receive |
| `smtpd.not_applicable` | one of permit, continue, reject, defer |  | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next session | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next session | receive |
| `smtpd.when` | a mapping, below |  | next session | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next session | receive |
| `smtpd.policy_service_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.nauthilus_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.milter_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.mta_hook_ref` | a string (at most 255 octets) |  | next session | receive |
| `smtpd.overrides` | a mapping, below |  | next session | receive |
| `smtpd.on_error` | one of defer, continue |  | next session | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next session | receive |
| `smtpd.peer_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.helo_name_kind` | one of single_label, address_literal |  | next session | receive |
| `smtpd.helo_name_in` | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.authenticated` | true or false | `false` | next session | receive |
| `smtpd.sender_is_null` | true or false | `false` | next session | receive |
| `smtpd.accepted_rcpt_count_gt` | -1 to 100000 | `-1` | next session | receive |
| `smtpd.origin_in` | a list: one of external, system (at most 2 entries) |  | next session | receive |
| `smtpd.message_kind_in` | a list: one of message, dsn (at most 2 entries) |  | next session | receive |
| `smtpd.findings` | a list of mappings, below |  | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[] → smtpd.when → smtpd.findings[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.check` | one of spf, dkim, dmarc, arc | **required** | next session | receive |
| `smtpd.result_in` | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next session | receive |

## `core.instances → <name> → smtpd.helo_rules[] → smtpd.overrides`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.ok` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.dunno` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.reject` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.defer_if_permit` | one of continue, defer |  | next session | receive |
| `smtpd.defer_if_reject` | one of continue, defer |  | next session | receive |
| `smtpd.prepend` | one of permit, continue, reject, defer |  | next session | receive |
| `smtpd.permit` | one of permit, continue |  | next session | receive |
| `smtpd.deny` | one of reject, defer |  | next session | receive |
| `smtpd.not_applicable` | one of permit, continue, reject, defer |  | next session | receive |

## `core.instances → <name> → smtpd.before_data_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | a mapping, below |  | next transaction | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.policy_service_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.milter_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | one of defer, continue |  | next transaction | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.before_data_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.peer_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.helo_name_kind` | one of single_label, address_literal |  | next transaction | receive |
| `smtpd.helo_name_in` | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_null` | true or false | `false` | next transaction | receive |
| `smtpd.accepted_rcpt_count_gt` | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.origin_in` | a list: one of external, system (at most 2 entries) |  | next transaction | receive |
| `smtpd.message_kind_in` | a list: one of message, dsn (at most 2 entries) |  | next transaction | receive |
| `smtpd.findings` | a list of mappings, below |  | next transaction | receive |

## `core.instances → <name> → smtpd.before_data_rules[] → smtpd.when → smtpd.findings[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.check` | one of spf, dkim, dmarc, arc | **required** | next transaction | receive |
| `smtpd.result_in` | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.before_data_rules[] → smtpd.overrides`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.ok` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | a mapping, below |  | next transaction | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.policy_service_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.nauthilus_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.milter_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.mta_hook_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.overrides` | a mapping, below |  | next transaction | receive |
| `smtpd.on_error` | one of defer, continue |  | next transaction | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.peer_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.helo_name_kind` | one of single_label, address_literal |  | next transaction | receive |
| `smtpd.helo_name_in` | a list: a string (at most 255 octets) (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_null` | true or false | `false` | next transaction | receive |
| `smtpd.accepted_rcpt_count_gt` | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.origin_in` | a list: one of external, system (at most 2 entries) |  | next transaction | receive |
| `smtpd.message_kind_in` | a list: one of message, dsn (at most 2 entries) |  | next transaction | receive |
| `smtpd.findings` | a list of mappings, below |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[] → smtpd.when → smtpd.findings[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.check` | one of spf, dkim, dmarc, arc | **required** | next transaction | receive |
| `smtpd.result_in` | a list: one of pass, fail, softfail, neutral, none, policy, temperror, permerror, unknown (at most 9 entries) | **required** | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_message_rules[] → smtpd.overrides`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.ok` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.dunno` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.reject` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.defer_if_permit` | one of continue, defer |  | next transaction | receive |
| `smtpd.defer_if_reject` | one of continue, defer |  | next transaction | receive |
| `smtpd.prepend` | one of permit, continue, reject, defer |  | next transaction | receive |
| `smtpd.permit` | one of permit, continue |  | next transaction | receive |
| `smtpd.deny` | one of reject, defer |  | next transaction | receive |
| `smtpd.not_applicable` | one of permit, continue, reject, defer |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.id` | a string (at most 64 octets) |  | next transaction | receive |
| `smtpd.mode` | one of enforce, observe | `enforce` | next transaction | receive |
| `smtpd.when` | a mapping, below |  | next transaction | receive |
| `smtpd.action` | one of permit, reject, defer, hold |  | next transaction | receive |
| `smtpd.use` | one of header_sender_login, access_map |  | next transaction | receive |
| `smtpd.map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `smtpd.key` | one of header.from.address, header.sender.address |  | next transaction | receive |
| `smtpd.fields` | a list: one of from, sender (at most 2 entries) |  | next transaction | receive |
| `smtpd.lua_ref` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.client_ip_not_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next transaction | receive |
| `smtpd.authenticated` | true or false | `false` | next transaction | receive |
| `smtpd.sender_is_null` | true or false | `false` | next transaction | receive |
| `smtpd.header_matches` | a mapping, below |  | next transaction | receive |
| `smtpd.header_count` | a mapping, below |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[] → smtpd.when → smtpd.header_matches`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.name` | a string (at most 76 octets) |  | next transaction | receive |
| `smtpd.view` | one of raw, unfolded, decoded | `decoded` | next transaction | receive |
| `smtpd.pattern` | a string |  | next transaction | receive |
| `smtpd.unless_pattern` | a string |  | next transaction | receive |

## `core.instances → <name> → smtpd.end_of_headers_rules[] → smtpd.when → smtpd.header_count`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.name` | a string (at most 76 octets) |  | next transaction | receive |
| `smtpd.equal` | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.not_equal` | -1 to 100000 | `-1` | next transaction | receive |
| `smtpd.greater_than` | -1 to 100000 | `-1` | next transaction | receive |

## `core.instances → <name> → lookup.maps → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.type` | one of static, regexp, list, lmdb, cdb | `static` | next transaction | receive, cleanup, queue, deliver |
| `lookup.maps_ref` | a list: a string (at most 64 octets) (at most 8 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.connection_ref` | a string (at most 64 octets) |  | restart | receive, cleanup, queue, deliver |
| `lookup.name` | a string (at most 256 octets) |  | restart | receive, cleanup, queue, deliver |
| `lookup.path` | a clean absolute path (at most 4096 octets) |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.service` | one of map, access, sender, recipient | `map` | restart | receive, cleanup, queue, deliver |
| `lookup.entries` | a mapping from names to: a list: a string (at most 320 octets) (at most 100000 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lookup.patterns` | a list of mappings, below |  | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lookup.maps → <name> → lookup.patterns[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.pattern` | a string | **required** | next transaction | receive, cleanup, queue, deliver |
| `lookup.values` | a list: a template (at most 320 octets) (at most 100 entries) | **required** | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lookup.connections → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.type` | one of socketmap, grpc, srsmail | **required** | next transaction | receive, deliver |
| `lookup.endpoint` | a string (at most 4096 octets) | **required** | next transaction | receive, deliver |
| `lookup.network` | one of loopback, private | `loopback` | next transaction | receive, deliver |
| `lookup.max_query_bytes` | 16 to 1048576 | `10000` | next transaction | receive, deliver |
| `lookup.max_reply_bytes` | 16 to 1048576 | `100000` | next transaction | receive, deliver |
| `lookup.max_length_digits` | 1 to 10 | `10` | next transaction | receive, deliver |
| `lookup.connect_timeout` | a duration, 10ms to 1m | `1s` | next transaction | receive, deliver |
| `lookup.write_timeout` | a duration, 10ms to 1m | `1s` | next transaction | receive, deliver |
| `lookup.read_timeout` | a duration, 10ms to 1m | `5s` | next transaction | receive, deliver |
| `lookup.lookup_timeout` | a duration, 10ms to 1m | `6s` | next transaction | receive, deliver |
| `lookup.idle_timeout` | a duration, 1s to 1h | `10s` | next transaction | receive, deliver |
| `lookup.max_connection_age` | a duration, 1s to 24h | `100s` | next transaction | receive, deliver |
| `lookup.mtls` | a mapping, below |  | next transaction | receive, deliver |
| `lookup.token` | a protected file, `${file:/path}` |  | next transaction | receive, deliver |

## `core.instances → <name> → lookup.connections → <name> → lookup.mtls`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.server_name` | a DNS host name |  | next transaction | receive, deliver |
| `lookup.ca_file` | a clean absolute path |  | next transaction | receive, deliver |
| `lookup.chain` | a protected file, `${file:/path}` |  | next transaction | receive, deliver |
| `lookup.private_key` | a protected file, `${file:/path}` |  | next transaction | receive, deliver |

## `core.instances → <name> → policy.services → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `policy.endpoint` | a string (at most 4096 octets) | **required** | next transaction | receive |
| `policy.network` | one of loopback, private | `loopback` | next transaction | receive |
| `policy.timeout` | a duration, 10ms to 30s | `2s` | next transaction | receive |
| `policy.connect_timeout` | a duration, 10ms to 30s | `1s` | next transaction | receive |
| `policy.idle_timeout` | a duration, 1s to 1h | `10s` | next transaction | receive |
| `policy.max_connection_age` | a duration, 1s to 24h | `100s` | next transaction | receive |
| `policy.max_reply_bytes` | 64 to 65536 | `4096` | next transaction | receive |
| `policy.context` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → nauthilus.policies → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.protocol` | one of grpc, https | `grpc` | next transaction | receive |
| `nauthilus.endpoint` | a string (at most 4096 octets) | **required** | next transaction | receive |
| `nauthilus.tls_profile_ref` | a name in `tls.profiles` | **required** | next transaction | receive |
| `nauthilus.service_auth` | a mapping, below |  | next transaction | receive |
| `nauthilus.namespace` | a string (at most 128 octets) | **required** | next transaction | receive |
| `nauthilus.action` | a string (at most 128 octets) | **required** | next transaction | receive |
| `nauthilus.timeout` | a duration, 10ms to 30s | `2s` | next transaction | receive |
| `nauthilus.attributes` | a list: one of stage, listener, client_ip, helo_name, sender, recipient, recipient_count, authenticated, account, tls_version, size (at most 11 entries) |  | next transaction | receive |

## `core.instances → <name> → nauthilus.policies → <name> → nauthilus.service_auth`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `nauthilus.method` | one of basic, bearer, client_credentials |  | next transaction | receive |
| `nauthilus.username` | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.password` | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.token` | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.token_url` | an https URL without user information or fragment |  | next transaction | receive |
| `nauthilus.client_id` | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.client_secret` | a protected file, `${file:/path}` |  | next transaction | receive |
| `nauthilus.client_auth` | one of client_secret_basic, client_secret_post |  | next transaction | receive |
| `nauthilus.scopes` | a list: a string (at most 128 octets) (at most 16 entries) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.endpoint` | a string (at most 4096 octets) | **required** | next transaction | receive |
| `milter.network` | one of loopback, private | `loopback` | next transaction | receive |
| `milter.protocol` | 6 to 6 | `6` | next transaction | receive |
| `milter.macros` | a mapping, below |  | next transaction | receive |
| `milter.permissions` | a mapping, below |  | next transaction | receive |
| `milter.timeouts` | a mapping, below |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.connect` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.helo` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.mail` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.rcpt` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.data` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.end_of_headers` | a mapping from names to mappings, below |  | next transaction | receive |
| `milter.end_of_message` | a mapping from names to mappings, below |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.connect → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.helo → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.mail → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.rcpt → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.data → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.end_of_headers → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.macros → milter.end_of_message → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.from` | one of session.id, listener.name, instance.name, client.address, helo.name, auth.account, auth.mechanism, message.id |  | next transaction | receive |
| `milter.value` | a string (at most 255 octets) |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.permissions`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.add_headers` | true or false |  | next transaction | receive |
| `milter.change_headers` | true or false |  | next transaction | receive |
| `milter.change_body` | true or false |  | next transaction | receive |
| `milter.change_sender` | true or false |  | next transaction | receive |
| `milter.change_recipients` | true or false |  | next transaction | receive |

## `core.instances → <name> → milter.filters → <name> → milter.timeouts`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `milter.connect` | a duration, 10ms to 30s | `2s` | next transaction | receive |
| `milter.command` | a duration, 10ms to 30s | `5s` | next transaction | receive |
| `milter.end_of_message` | a duration, 10ms to 30s | `30s` | next transaction | receive |

## `core.instances → <name> → hooks.registrations → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.label` | a string (at most 64 octets) |  | next transaction | receive, deliver |
| `hooks.registration_url` | a string (at most 4096 octets) |  | next transaction | receive, deliver |
| `hooks.discovery_url` | a string (at most 4096 octets) |  | next transaction | receive, deliver |
| `hooks.origins` | a list: an https URL without user information or fragment (at most 16 entries) |  | next transaction | receive, deliver |
| `hooks.tls_profile_ref` | a name in `tls.profiles` |  | next transaction | receive, deliver |
| `hooks.bearer` | a protected file, `${file:/path}` |  | next transaction | receive, deliver |
| `hooks.loopback_plaintext` | true or false | `false` | next transaction | receive, deliver |
| `hooks.timeout` | a duration, 100ms to 30s | `3s` | next transaction | receive, deliver |
| `hooks.registration_ttl` | a duration, 1m to 720h | `1h` | next transaction | receive, deliver |
| `hooks.renew_before` | a duration, 1s to 24h | `5m` | next transaction | receive, deliver |
| `hooks.max_reply_bytes` | 1024 to 16777216 | `65536` | next transaction | receive, deliver |
| `hooks.max_retries` | 0 to 5 | `1` | next transaction | receive, deliver |
| `hooks.retry_interval` | a duration, 10ms to 10s | `200ms` | next transaction | receive, deliver |
| `hooks.serialization` | one of json, cbor, auto | `json` | next transaction | receive, deliver |
| `hooks.http3` | true or false | `false` | next transaction | receive, deliver |
| `hooks.max_message_bytes` | 1024 to 1073741824 | `26214400` | next transaction | receive, deliver |
| `hooks.working_set_bytes` | 1048576 to 1099511627776 | `536870912` | next transaction | receive, deliver |
| `hooks.max_failures` | 0 to 1000 | `5` | next transaction | receive, deliver |
| `hooks.failure_pause` | a duration, 1s to 1h | `30s` | next transaction | receive, deliver |
| `hooks.subscriptions` | a list of mappings, below | **required** | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.stages` | a list: one of connect, ehlo, mail, rcpt, data, route, transmit, delivery, dsn (at most 9 entries) | **required** | next transaction | receive, deliver |
| `hooks.filter` | a mapping, below |  | next transaction | receive, deliver |
| `hooks.properties` | a list: a string (at most 255 octets) (at most 32 entries) |  | next transaction | receive, deliver |
| `hooks.grants` | a list of mappings, below |  | next transaction | receive, deliver |
| `hooks.on_failure` | one of continue, tempfail | `tempfail` | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.envelope_from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |
| `hooks.operator` | one of and, or, not |  | next transaction | receive, deliver |
| `hooks.conditions` | a list of mappings, below |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter → hooks.conditions[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.envelope_from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |
| `hooks.operator` | one of and, or, not |  | next transaction | receive, deliver |
| `hooks.conditions` | a list of mappings, below |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter → hooks.conditions[] → hooks.conditions[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.envelope_from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |
| `hooks.operator` | one of and, or, not |  | next transaction | receive, deliver |
| `hooks.conditions` | a list of mappings, below |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.filter → hooks.conditions[] → hooks.conditions[] → hooks.conditions[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.envelope_from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.envelope_to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.client_ip` | an IP prefix such as 10.42.0.0/16 |  | next transaction | receive, deliver |
| `hooks.server_port` | 0 to 65535 | `0` | next transaction | receive, deliver |
| `hooks.tls` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.authenticated` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.auth_login` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.min_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.max_size` | 0 to 1073741824 | `0` | next transaction | receive, deliver |
| `hooks.has_attachment` | one of required, absent |  | next transaction | receive, deliver |
| `hooks.text` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.from` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.to` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.cc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.bcc` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.subject` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.body` | a string (at most 255 octets) |  | next transaction | receive, deliver |
| `hooks.header` | a list: a string (at most 255 octets) (at most 2 entries) |  | next transaction | receive, deliver |

## `core.instances → <name> → hooks.registrations → <name> → hooks.subscriptions[] → hooks.grants[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `hooks.path` | a string (at most 255 octets) | **required** | next transaction | receive, deliver |
| `hooks.values` | a list: a string (at most 255 octets) (at most 64 entries) |  | next transaction | receive, deliver |
| `hooks.max` | -1 to 1073741824 | `-1` | next transaction | receive, deliver |
| `hooks.relax` | true or false | `false` | next transaction | receive, deliver |

## `core.instances → <name> → lua.platform`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.jit` | true or false | `false` | next transaction | receive, cleanup, queue, deliver |
| `lua.worker_grace` | a duration, 1ms to 5s | `50ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_message_calls` | 1 to 100000 | `256` | next transaction | receive, cleanup, queue, deliver |
| `lua.stack_frames` | 16 to 4096 | `128` | next transaction | receive, cleanup, queue, deliver |
| `lua.registers` | 256 to 1048576 | `4096` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_code_bytes` | 4096 to 67108864 | `1048576` | next transaction | receive, cleanup, queue, deliver |
| `lua.cpu_timeout` | a duration, 1ms to 30s | `20ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_message_cpu` | a duration, 1ms to 5m | `500ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_ipc_bytes` | 4096 to 16777216 | `131072` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.worker`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.processes` | 1 to 64 | `2` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_waiting` | 0 to 4096 | `16` | next transaction | receive, cleanup, queue, deliver |
| `lua.memory_bytes` | 16777216 to 17179869184 | `134217728` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_source_bytes` | 1024 to 4194304 | `262144` | next transaction | receive, cleanup, queue, deliver |
| `lua.compile_timeout` | a duration, 100ms to 30s | `1s` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_restarts` | 1 to 1000 | `3` | next transaction | receive, cleanup, queue, deliver |
| `lua.restart_window` | a duration, 1s to 24h | `1m` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.budget`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.timeout` | a duration, 1ms to 30s | `25ms` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_input_bytes` | 1024 to 16777216 | `65536` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_output_bytes` | 256 to 1048576 | `8192` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_depth` | 1 to 64 | `8` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_lookups` | 0 to 256 | `8` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.bindings → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.api_version` | 1 to 1 | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.language` | one of lua51 | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.file` | a string | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.sha256` | a string (at most 64 octets) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.stage` | a string (at most 64 octets) | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.mode` | one of observe, enforce | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.on_error` | one of continue, defer, disable_auth, block_activation, unavailable | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.read` | a list: a string (at most 64 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.required` | a list: a string (at most 64 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.actions` | a list: a string (at most 64 octets) (at most 16 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.reply_keys` | a list: a string (at most 64 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.reason_keys` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.operations` | a list: a string (at most 32 octets) (at most 6 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.read_header_names` | a list: a string (at most 998 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.header_names` | a list: a string (at most 998 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.map_allowlist_ref` | a list: a string (at most 255 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.route_allowlist_ref` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.class_allowlist_ref` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.retry_profile_allowlist_ref` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.categories` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.findings` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.explanations` | a list: a string (at most 64 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.param_schema` | a mapping from names to mappings, below |  | next transaction | receive, cleanup, queue, deliver |
| `lua.params` | a mapping from names to: a list: a string (at most 4096 octets) (at most 64 entries) |  | next transaction | receive, cleanup, queue, deliver |
| `lua.budget` | a mapping, below |  | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.bindings → <name> → lua.param_schema → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.type` | one of string, integer, boolean, strings, integers, booleans | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.required` | true or false | `false` | next transaction | receive, cleanup, queue, deliver |
| `lua.min` | -9007199254740991 to 9007199254740991 | `-9007199254740991` | next transaction | receive, cleanup, queue, deliver |
| `lua.max` | -9007199254740991 to 9007199254740991 | `9007199254740991` | next transaction | receive, cleanup, queue, deliver |
| `lua.allowed` | a list: a string (at most 4096 octets) (at most 256 entries) |  | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.bindings → <name> → lua.budget`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.timeout` | a duration, at most 30s |  | next transaction | receive, cleanup, queue, deliver |
| `lua.max_input_bytes` | 0 to 16777216 | `0` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_output_bytes` | 0 to 1048576 | `0` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_depth` | 0 to 64 | `0` | next transaction | receive, cleanup, queue, deliver |
| `lua.max_lookups` | -1 to 256 | `-1` | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → lua.calls[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lua.stage` | a string (at most 64 octets) | **required** | next transaction | receive, cleanup, queue, deliver |
| `lua.binding_ref` | a string (at most 255 octets) | **required** | next transaction | receive, cleanup, queue, deliver |

## `core.instances → <name> → smtpd.finding_sources[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.milter_ref` | a string (at most 255 octets) | **required** | next transaction | receive |
| `smtpd.checks` | a list: one of spf, dkim, dmarc, arc (at most 4 entries) |  | next transaction | receive |

## `core.instances → <name> → smtpd.hold_sources[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.milter_ref` | a string (at most 255 octets) | **required** | next transaction | receive |
| `smtpd.stage` | one of inbound.end_of_message | `inbound.end_of_message` | next transaction | receive |

## `core.instances → <name> → smtpd.discard_sources[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.milter_ref` | a string (at most 255 octets) | **required** | next transaction | receive |
| `smtpd.stage` | one of inbound.end_of_message | `inbound.end_of_message` | next transaction | receive |

## `core.instances → <name> → lookup.alias_limits`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `lookup.max_depth` | 1 to 16 | `12` | next transaction | receive |
| `lookup.max_direct_targets` | 1 to 10000 | `100` | next transaction | receive |
| `lookup.max_references` | 1 to 100000 | `4096` | next transaction | receive |
| `lookup.max_calls` | 1 to 10000 | `512` | next transaction | receive |
| `lookup.timeout` | a duration, 10ms to 1m | `5s` | next transaction | receive |

## `core.instances → <name> → bcc.rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `bcc.id` | a string (at most 64 octets) | **required** | next transaction | receive |
| `bcc.source` | one of always, sender, recipient | **required** | next transaction | receive |
| `bcc.key` | one of canonical, original | `canonical` | next transaction | receive |
| `bcc.target` | a string (at most 256 octets) |  | next transaction | receive |
| `bcc.map_ref` | a string (at most 255 octets) |  | next transaction | receive |
| `bcc.allowed_domains` | a list: a DNS host name (at most 256 entries) | **required** | next transaction | receive |
| `bcc.route_ref` | a name in `routing.routes` | **required** | next transaction | receive |
| `bcc.archive` | true or false |  | next transaction | receive |

## `core.instances → <name> → routing.defaults`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `routing.relayhost_ref` | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.relay_transport_ref` | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |
| `routing.mailbox_transport_ref` | a name in `routing.routes` (`null` clears an inherited value) |  | next transaction | receive, queue |

## `core.instances → <name> → smtpd.authentication`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.provider` | one of nauthilus | `nauthilus` | next session | receive |
| `smtpd.auth_profile_ref` | a name in `nauthilus.profiles` |  | next session | receive |
| `smtpd.timeout` | a duration, 100ms to 1m | `5s` | next session | receive |
| `smtpd.max_attempts_per_session` | 1 to 20 | `3` | next session | receive |

## `core.instances → <name> → smtpd.auth_capabilities_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.when` | a mapping, below | **required** | next session | receive |
| `smtpd.allow_mechanisms` | a list: one of OAUTHBEARER, XOAUTH2, PLAIN, LOGIN (at most 4 entries) | **required** | next session | receive |

## `core.instances → <name> → smtpd.auth_capabilities_rules[] → smtpd.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtpd.listener_in_ref` | a list: a string (at most 64 entries; or a condition set) |  | next session | receive |
| `smtpd.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 256 entries; or a condition set) |  | next session | receive |
| `smtpd.tls_client_cert_verified` | true or false | `false` | next session | receive |

## `core.instances → <name> → cleanup.staging`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `cleanup.directory` | a clean absolute path | **required** | restart | cleanup |
| `cleanup.max_bytes` | 1048576 to 1125899906842624 | `10737418240` | next transaction | cleanup |
| `cleanup.max_concurrent_messages` | 1 to 100000 | `100` | next transaction | cleanup |
| `cleanup.min_free_bytes` | 0 to 1125899906842624 |  | restart | cleanup |

## `core.instances → <name> → cleanup.before_queue_rules[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `cleanup.id` | a string (at most 64 octets) |  | next transaction | cleanup |
| `cleanup.mode` | one of enforce, observe | `enforce` | next transaction | cleanup |
| `cleanup.when` | a mapping, below |  | next transaction | cleanup |
| `cleanup.action` | one of permit, reject, defer |  | next transaction | cleanup |
| `cleanup.lua_ref` | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.mime_header_map_ref` | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.header_map_ref` | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.body_map_ref` | a string (at most 255 octets) |  | next transaction | cleanup |
| `cleanup.hook_ref` | a string (at most 255 octets) |  | next transaction | cleanup |

## `core.instances → <name> → cleanup.before_queue_rules[] → cleanup.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `cleanup.origin_in` | a list: one of external, system (at most 2 entries) |  | next transaction | cleanup |
| `cleanup.message_kind_in` | a list: one of message, dsn (at most 2 entries) |  | next transaction | cleanup |
| `cleanup.ingress_in` | a list: one of smtp, submission, lmtp, jmap (at most 4 entries) |  | next transaction | cleanup |

## `core.instances → <name> → cleanup.signing`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `cleanup.domains` | a mapping from names to mappings, below |  | next transaction | cleanup |
| `cleanup.client_ip_in` | a list: an IP prefix such as 10.42.0.0/16 (at most 64 entries) |  | next transaction | cleanup |
| `cleanup.arc_domain` | a DNS host name |  | next transaction | cleanup |

## `core.instances → <name> → cleanup.signing → cleanup.domains → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `cleanup.keys` | a list of mappings, below | **required** | next transaction | cleanup |

## `core.instances → <name> → cleanup.signing → cleanup.domains → <name> → cleanup.keys[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `cleanup.dkim_selector` | a DNS host name (at most 63 octets) | **required** | next transaction | cleanup |
| `cleanup.private_key` | a protected file, `${file:/path}` | **required** | next transaction | cleanup |

## `core.instances → <name> → queue.store`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.type` | one of file, postgresql | **required** | restart | queue |
| `queue.directory` | a clean absolute path |  | restart | queue |
| `queue.profile_ref` | a name in `postgresql.profiles` |  | restart | queue |
| `queue.namespace` | a string (at most 63 octets) |  | restart | queue |
| `queue.max_bytes` | 1048576 to 1125899906842624 | `107374182400` | restart | queue |
| `queue.max_messages` | 1 to 100000000 | `100000` | restart | queue |
| `queue.shared` | true or false | `false` | restart | queue |
| `queue.accept_timeline` | 0 to 4294967295 | `0` | restart | queue |
| `queue.max_staged_bytes` | 0 to 1125899906842624 | `10737418240` | restart | queue |
| `queue.orphan_grace` | a duration, 1m to 168h | `1h` | restart | queue |
| `queue.chunk_bytes` | 65536 to 4194304 |  | restart | queue |
| `queue.reclaim_batch_bytes` | 65536 to 1073741824 |  | restart | queue |
| `queue.reclaim_interval` | a duration, 1s to 1h |  | restart | queue |

## `core.instances → <name> → queue.lease`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.duration` | a duration, 15s to 10m | `60s` | restart | queue, deliver |
| `queue.renew_interval` | a duration, 5s to 5m | `20s` | restart | queue, deliver |
| `queue.max_duration` | a duration, 2m to 6h | `30m` | restart | queue, deliver |

## `core.instances → <name> → queue.overload`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.throttle_percent` | 0 to 100 | `80` | next transaction | queue |
| `queue.refuse_percent` | 0 to 100 | `95` | next transaction | queue |
| `queue.release_percent` | 1 to 100 | `70` | next transaction | queue |
| `queue.throttle_delay` | a duration, 10ms to 1m | `1s` | next transaction | queue |

## `core.instances → <name> → queue.retry`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.initial_interval` | a duration, 1s to 24h | `5m` | next attempt | queue |
| `queue.max_interval` | a duration, 1m to 168h | `4h` | next attempt | queue |
| `queue.jitter_percent` | 0 to 100 | `10` | next attempt | queue |
| `queue.max_attempts` | 1 to 10000 | `64` | next attempt | queue |
| `queue.max_age` | a duration, 1h to 720h | `120h` | next attempt | queue |
| `queue.dsn_max_age` | a duration, 1h to 720h |  | next attempt | queue |

## `core.instances → <name> → queue.concurrency`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.max_active_deliveries` | 1 to 100000 | `200` | next attempt | queue |
| `queue.max_per_recipient_domain` | 1 to 100000 | `10` | next attempt | queue |
| `queue.max_per_next_hop` | 1 to 100000 | `25` | next attempt | queue |

## `core.instances → <name> → queue.hold`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.max_messages` | 0 to 1000000000 | `10000` | restart | queue |
| `queue.max_bytes` | 0 to 1125899906842624 | `10737418240` | restart | queue |
| `queue.warning_percent` | 1 to 100 | `80` | restart | queue |
| `queue.critical_percent` | 1 to 100 | `95` | restart | queue |
| `queue.warning_age` | a duration, 1m to 8760h | `24h` | restart | queue |
| `queue.repeat_interval` | a duration, 1m to 168h | `1h` | restart | queue |
| `queue.notify_interval` | a duration, 10m to 168h | `1h` | restart | queue |

## `core.instances → <name> → grpc.relay`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `grpc.listen` | host:port |  | restart | receive, deliver |
| `grpc.tls_profile_ref` | a name in `tls.profiles` |  | restart | receive |
| `grpc.allowed_methods` | a list: one of shared_secret, mtls, oauth2 (at most 3 entries) |  | next session | receive |
| `grpc.services` | a mapping from names to mappings, below |  | next session | receive |

## `core.instances → <name> → grpc.relay → grpc.services → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `grpc.allowed_methods` | a list: one of shared_secret, mtls, oauth2 (at most 3 entries) | **required** | next session | receive |
| `grpc.permissions` | a list: one of submit, health (at most 2 entries) | **required** | next session | receive |
| `grpc.secret` | a protected file, `${file:/path}` |  | next session | receive |
| `grpc.previous_secret` | a protected file, `${file:/path}` |  | next session | receive |
| `grpc.previous_secret_valid_until` | a string (at most 32 octets) |  | next session | receive |
| `grpc.dns_sans` | a list: a DNS host name (at most 16 entries) |  | next session | receive |
| `grpc.ip_sans` | a list: an IP address without zone (at most 16 entries) |  | next session | receive |
| `grpc.issuer` | an https URL without user information or fragment (at most 4096 octets) |  | next session | receive |
| `grpc.issuer_tls_profile_ref` | a name in `tls.profiles` |  | next session | receive |
| `grpc.audience` | a string (at most 256 octets) |  | next session | receive |
| `grpc.subject` | a string (at most 256 octets) |  | next session | receive |
| `grpc.scope` | a string (at most 128 octets) |  | next session | receive |
| `grpc.source_instances` | a list: a string (at most 128 octets) (at most 64 entries) |  | next session | receive |
| `grpc.recipient_domains` | a list: a DNS host name (at most 1000 entries) |  | next session | receive |
| `grpc.smtp_accounts` | a list: a string (at most 255 octets) (at most 16 entries) |  | restart | receive |

## `core.instances → <name> → jmap.submit`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `jmap.enabled` | true or false | `false` | restart | receive |
| `jmap.listen` | host:port |  | restart | receive |
| `jmap.tls_profile_ref` | a name in `tls.profiles` |  | next session | receive |
| `jmap.service_id` | a string (at most 64 octets) |  | next session | receive |
| `jmap.authorized_san` | a DNS host name |  | next session | receive |
| `jmap.account_domains` | a list: a DNS host name (at most 1000 entries) |  | next session | receive |
| `jmap.replay_window` | a duration, 168h to 744h | `168h` | next session | receive |
| `jmap.timeout` | a duration, 1s to 10m | `10s` | next session | receive |
| `jmap.max_active` | 1 to 1000 | `20` | restart | receive |

## `core.instances → <name> → grpc.keepalive_policy`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `grpc.min_interval` | a duration, 10s to 24h | `5m` | restart | receive |
| `grpc.permit_without_stream` | true or false | `false` | restart | receive |

## `core.instances → <name> → routing.per_service`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `routing.window` | a duration, 1s to 744h | `1m` | restart | receive, queue |
| `routing.max_messages` | 1 to 100000000 |  | restart | receive, queue |
| `routing.max_recipients` | 1 to 1000000000 |  | restart | receive, queue |
| `routing.max_bytes` | 1 to 1125899906842624 |  | restart | receive, queue |

## `core.instances → <name> → queue.classes → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.max_active_deliveries` | 1 to 100000 | **required** | next attempt | queue |

## `core.instances → <name> → queue.retry_profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `queue.initial_interval` | a duration, 1s to 24h | **required** | next attempt | queue |
| `queue.max_interval` | a duration, 1m to 168h | **required** | next attempt | queue |
| `queue.jitter_percent` | 0 to 100 | `10` | next attempt | queue |

## `core.instances → <name> → smtp.source_ip_limits → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.window` | a duration, 1s to 24h | **required** | restart | deliver |
| `smtp.max_recipient_attempts` | 1 to 100000000 | **required** | restart | deliver |

## `core.instances → <name> → smtp.timeouts`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.connect` | a duration, 1s to 10m | `30s` | next attempt | deliver |
| `smtp.greeting` | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.ehlo` | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.tls_handshake` | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.auth` | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.mail` | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.rcpt` | a duration, 1s to 30m | `5m` | next attempt | deliver |
| `smtp.data_start` | a duration, 1s to 30m | `2m` | next attempt | deliver |
| `smtp.data_block` | a duration, 1s to 30m | `3m` | next attempt | deliver |
| `smtp.data_final` | a duration, 1m to 30m | `10m` | next attempt | deliver |
| `smtp.lmtp_final` | a duration, 1m to 30m | `10m` | next attempt | deliver |
| `smtp.reset` | a duration, 1s to 30m | `30s` | next attempt | deliver |
| `smtp.quit` | a duration, 1s to 1m | `10s` | next attempt | deliver |
| `smtp.attempt` | a duration, at most 2h |  | next attempt | deliver |

## `core.instances → <name> → dkim2.daemon`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `dkim2.enabled` | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.endpoint` | a string (at most 64 octets) |  | restart | receive, deliver, queue |
| `dkim2.tls_profile_ref` | a name in `tls.profiles` |  | restart | receive, deliver, queue |
| `dkim2.server_name` | a DNS host name (at most 253 octets) |  | restart | receive, deliver, queue |
| `dkim2.timeout` | a duration, 100ms to 30s | `3s` | restart | receive, deliver, queue |
| `dkim2.message_bytes` | 1 to 134217728 | `33554432` | restart | receive, deliver, queue |
| `dkim2.working_set_bytes` | 1048576 to 68719476736 | `536870912` | restart | receive, deliver, queue |
| `dkim2.tenant` | a string (at most 128 octets) |  | restart | receive, deliver, queue |
| `dkim2.sign` | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.sign_capability` | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.null_sender_accounts` | a list: a string (at most 320 octets) (at most 64 entries) |  | restart | receive, deliver, queue |
| `dkim2.verify` | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.process_capability` | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.authserv_id` | a DNS host name (at most 253 octets) |  | restart | receive, deliver, queue |
| `dkim2.sign_reports` | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.dsn_capability` | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.forward` | true or false | `false` | restart | receive, deliver, queue |
| `dkim2.revise_capability` | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |
| `dkim2.forward_return` | a string (at most 64 octets) |  | restart | receive, deliver, queue |
| `dkim2.batch_revise_capability` | a protected file, `${file:/path}` |  | restart | receive, deliver, queue |

## `core.instances → <name> → smtp.route_selection[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.use` | one of transport_map |  | next attempt | deliver |
| `smtp.map_ref` | a string (at most 64 octets) |  | next attempt | deliver |
| `smtp.lookup_key` | one of recipient, sender |  | next attempt | deliver |
| `smtp.route_allowlist_ref` | a list: a string (at most 64 octets) (at most 256 entries) |  | next attempt | deliver |
| `smtp.when` | a mapping, below |  | next attempt | deliver |
| `smtp.route_ref` | a name in `routing.routes` |  | next attempt | deliver |
| `smtp.mta_hook_ref` | a string (at most 255 octets) |  | next attempt | deliver |
| `smtp.lua_ref` | a string (at most 255 octets) |  | next attempt | deliver |
| `smtp.final_recipients` | true or false |  | next attempt | deliver |

## `core.instances → <name> → smtp.route_selection[] → smtp.when`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.envelope_sender` | a string (at most 320 octets) |  | next attempt | deliver |
| `smtp.recipient_domain` | a DNS host name |  | next attempt | deliver |

## `core.instances → <name> → smtp.tls_profiles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.tls_policy` | one of may, encrypt, verify, fingerprint, dane, dane_only | **required** | next attempt | deliver |
| `smtp.tls_profile_ref` | a name in `tls.profiles` |  | next attempt | deliver |
| `smtp.spki_sha256` | a list: a string (at most 95 octets) (at most 8 entries) |  | next attempt | deliver |

## `core.instances → <name> → smtp.route_groups → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.members` | a list of mappings, below | **required** | next attempt | deliver |

## `core.instances → <name> → smtp.route_groups → <name> → smtp.members[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.route_ref` | a name in `routing.routes` | **required** | next attempt | deliver |
| `smtp.weight` | 1 to 1000000 | **required** | next attempt | deliver |

## `core.instances → <name> → smtp.sender_routes[]`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.empty_envelope_sender` | true or false |  | next attempt | deliver |
| `smtp.sender_domain` | a DNS host name |  | next attempt | deliver |
| `smtp.sender_map_ref` | a string (at most 64 octets) |  | next attempt | deliver |
| `smtp.route_allowlist_ref` | a list: a string (at most 64 octets) (at most 256 entries) |  | next attempt | deliver |
| `smtp.route_ref` | a name in `routing.routes` |  | next attempt | deliver |
| `smtp.route_group_ref` | a string (at most 64 octets) |  | next attempt | deliver |

## `core.instances → <name> → smtp.mx_limits`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.max_addresses` | 2 to 100 | `10` | next attempt | deliver |
| `smtp.max_sessions` | 2 to 100 | `5` | next attempt | deliver |

## `core.instances → <name> → smtp.target_outage`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `smtp.failure_threshold` | 1 to 1000 | `3` | restart | queue, deliver |
| `smtp.pause` | a duration, 1s to 24h | `1m` | restart | queue, deliver |
| `smtp.max_probes` | 1 to 100 | `1` | restart | queue, deliver |
| `smtp.max_targets` | 1 to 1000000 | `10000` | restart | queue, deliver |

## `core.instances → <name> → core.ipc`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `core.cleanup_peer_uids` | a list: a 64-bit integer (at most 64 entries) |  | restart | cleanup, queue |
| `core.queue_ingest_peer_uids` | a list: a 64-bit integer (at most 64 entries) |  | restart | queue |
| `core.queue_deliver_peer_uids` | a list: a 64-bit integer (at most 64 entries) |  | restart | queue |
| `core.cleanup_uid` | -1 to 4294967295 | `-1` | restart | receive, queue |
| `core.queue_uid` | -1 to 4294967295 | `-1` | restart | cleanup, queue, deliver, receive |

## `core.instances → <name> → prometheus.listeners`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `prometheus.receive` | host:port |  | restart | receive |
| `prometheus.cleanup` | host:port |  | restart | cleanup |
| `prometheus.queue` | host:port |  | restart | queue |
| `prometheus.deliver` | host:port |  | restart | deliver |

## `admin.roles → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `admin.permissions` | a list: one of inspect, queue_mutate, queue_cancel, simulate, activate (at most 5 entries) | **required** | restart | queue, receive, cleanup, deliver |
| `admin.users` | a list: a string (at most 32 octets) (at most 64 entries) |  | restart | queue, receive, cleanup, deliver |
| `admin.principals` | a list: a string (at most 253 octets) (at most 64 entries) |  | restart | queue, receive, cleanup, deliver |
| `admin.instances` | a list: a string (at most 64 octets) (at most 64 entries) |  | restart | queue, receive, cleanup, deliver |

## `admin.remote → <name>`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `admin.listen` | host:port | **required** | restart | queue, receive, cleanup, deliver |
| `admin.tls_profile_ref` | a name in `tls.profiles` | **required** | restart | queue, receive, cleanup, deliver |
| `admin.permissions` | a list: one of inspect, queue_mutate, queue_cancel, simulate, activate (at most 5 entries) |  | restart | queue, receive, cleanup, deliver |

## `admin.manifest`

| Field | Value | Default | Change | Seen by |
|---|---|---|---|---|
| `admin.manifest_file` | a string (at most 4096 octets) |  | next session | receive, cleanup, queue, deliver |
| `admin.manifest_keys` | a list: a string (at most 64 octets) (at most 8 entries) |  | next session | receive, cleanup, queue, deliver |
