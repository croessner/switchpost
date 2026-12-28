# Container deployment

[Documentation](README.md) · [Configuration](configuration.md) · [Architecture: process model](../ARCHITECTURE.md)

This guide describes how the role programs run in containers. The [example](../contrib/image/example) is a complete single-instance deployment with the PostgreSQL queue store, and `make image-smoke` runs it with synthetic traffic. Replace its names, addresses and peers before production use.

## Image

`make image VERSION=<version>` builds `contrib/image/Dockerfile` into `switchpost:<version>` for the local Docker daemon. It publishes nothing. The image contains every program under `cmd/` in `/usr/local/bin`, built without cgo by the Go version of `tools/versions.mk`. It has no configuration, keys or maps. The base images are pinned by index digest.

The image defines one user per program in the instance group `switchpost` (2000):

| Program | User | UID |
|---|---|---|
| `switchpost-receive` | `sp-receive` | 2001 |
| `switchpost-cleanup` | `sp-cleanup` | 2002 |
| `switchpost-queue` | `sp-queue` | 2003 |
| `switchpost-deliver` | `sp-deliver` | 2004 |
| `switchpost-lookup` | `sp-lookup` | 2005 |
| `switchpost-tlsrpt` | `sp-tlsrpt` | 2006 |
| `switchpost-mcp` | `sp-mcp` | 2007 |
| `switchpost-jmap` | `sp-jmap` | 2008 |

`switchpost-map` builds local maps and is no role: run it as the user who owns the map directory. `switchpost-rollout` signs configurations and brings them to several nodes; it runs on an operator's host with the signing key, which no node needs. The default user is `nobody`. A deployment sets each container's user explicitly.

## One container per role

Each role of an instance runs in a container of its own, as its own user, with the same configuration file and the same `--instance`. The roles talk over Unix sockets in `core.runtime_directory`, so their containers share that directory as a volume. Peer credentials work across containers on one kernel, so `core.ipc` lists the UIDs above:

- `core.cleanup_peer_uids: [2001]`, `core.queue_ingest_peer_uids: [2002]` and `core.queue_deliver_peer_uids: [2004]`;
- `core.cleanup_uid: 2002` and `core.queue_uid: 2003`, so clients check the serving user.

**Directories.** A one-shot container running as root prepares the shared volumes before the roles start:

- the runtime directory belongs to root and the instance group, with mode 1770, as [configuration.md](configuration.md) requires for roles with different users. Receive keeps its spool below it (`receive-spool`), so the volume needs room for the largest messages in flight;
- the staging directory (`cleanup.staging.cleanup.directory`) belongs to the cleanup user, with mode 0700;
- a file queue store (`queue.directory`) belongs to the queue user. A file store has one owner; only one queue container may use it.

**Networks.** The queue and cleanup containers need no network (`network_mode: none`). Receive needs its listeners. Deliver needs its next hops. Docker lets an unprivileged user bind ports below 1024 inside a container's own network namespace; with the host's network, the container needs `CAP_NET_BIND_SERVICE` instead. Receive answers on every address it binds, so a listener reachable from other hosts gets TLS (the configuration check warns otherwise).

**Mounts.** Mount everything the configuration names read-only into the container of the role that uses it: certificates and keys into receive and deliver, maps and scripts where the configuration refers to them, Milter and policy sockets into receive. A role reads nothing outside its configuration.

**Services with a file of their own.** `switchpost-tlsrpt`, `switchpost-mcp` and `switchpost-jmap` belong to no instance. When such a program has its own configuration file with `tlsrpt.service`, `mcp.service` or `jmap.service`, the file needs no `core.instances`.

## MCP endpoint

`switchpost-mcp` is optional and lets AI assistants of authorized people read the state of the instances ([architecture](../ARCHITECTURE.md#read-only-mcp-endpoint)). One container serves all instances of a host:

- mount the runtime directory of each instance read-only and name it in `mcp.instances` with the UIDs above, for example `mcp.receive_uid: 2001`. The container's user needs the instance group (2000) to open the sockets;
- give UID 2007 a role of its own in the `admin.roles` of each instance, with `admin.permissions: [inspect]` only. The roles read this at their start;
- let TLS end at the container itself (`mcp.tls_profile_ref`) or at a reverse proxy (`mcp.trusted_proxies`). The proxy must forward the path of `mcp.resource` and the metadata path `/.well-known/oauth-protected-resource` followed by that path, set `X-Forwarded-Proto`, and append the client's address to `X-Forwarded-For` or replace the field. The host in `Host`, and in `X-Forwarded-Host` if the proxy sends it, must be allowed;
- register the resource, the scope and a confidential client for introspection at the issuer. The access token of the assistant's client must have `mcp.resource` in its audience;
- the container needs a way to the issuer, and none to the mail peers or the database.

Without `mcp.service` in the configuration the program refuses to start. Stopping it has no effect on mail.

## JMAP submission server

`switchpost-jmap` is optional and lets JMAP clients send mail ([architecture](../ARCHITECTURE.md#jmap-submission-server)). It needs a front end that joins its session with the one of the mail store.

- **Submission instance.** Switch `jmap.submit` on, with a client certificate for UID 2008 that carries `jmap.authorized_san`. The listener `jmap` needs sender and relay rules like the other submission listeners.
- **Database.** Create a role of its own for `sp-jmap`. The program creates its tables `sp_jmap_*` at its first start, so the role needs `CREATE` on the schema `public`. The database may be the one of the queue; the rights must not overlap.
- **Mail store.** `jmap.session_url` is the session of the server that has the messages. If the front end distributes accounts over several mail stores, name an internal listener of the front end that serves the mail store alone, never the joined session.
- **Front end.** Route `urn:ietf:params:jmap:submission` to `jmap.listen` and send the client's address with PROXY protocol v2 from an address in `jmap.trusted_proxies`. The front end must wait longer for a response than the longest request takes: two minutes, five times `jmap.timeout` of the mail store and once that of the handoff, together five and a half minutes with the defaults. It must not repeat a request that got no answer.
- **Networks.** The container reaches Nauthilus, the database, the mail store and the submission instance, and nothing else.

Several processes may share one database. A submission is always in the hands of one of them.

**Taking over from another JMAP server.** Send or cancel what is still pending there first, because a client reaches only one of the two servers. Then import the identities with `switchpost-jmap identities import` and let the front end route the capability to the new service. An identity keeps its ID, so clients need no change.

## PostgreSQL queue store

In this example the store connects over the server's Unix socket with peer authentication; a server on another host needs verified TLS and a password ([configuration](configuration.md)). Here the server runs in a container without network and puts its socket in a volume that the queue container mounts:

- the server's start command sets `listen_addresses=` and adds the shared socket directory to `unix_socket_directories`;
- `hba_file` names a rule file with `peer` rules only, for the server's own user and for `sp-queue` on the database `switchpost`; `ident_file` lets root of the server's container connect as the server's user, for the health check;
- peer authentication resolves the client's UID in the server's container, so the server's container defines `sp-queue` with UID 2003 too;
- a one-time initialization script creates the role `sp-queue` with `LOGIN` and grants `USAGE` and `CREATE` on the schema `public`. The store creates and migrates its tables itself.

The server keeps `fsync` and `full_page_writes` on; the store checks them every second. Put the data volume on protected storage and include it in backups. An acknowledged message then survives a crash of any role, of PostgreSQL and of the host as long as the server's disk survives; against the loss of that disk only a replica helps.

## Start, stop and drain

- **Start.** Prepare the directories, then start the queue. The other roles wait for its sockets and retry.
- **Stop.** Stop receive first, then cleanup, deliver and the queue (SIGTERM). Each role finishes or hands back its work in progress.
- **Drain.** To move new mail to another server, stop only receive and move the listener addresses. Cleanup, the queue and deliver keep running until the queue's inventory shows no open work; reports they generate still reach cleanup. Accepted mail is never moved to another server: it drains at the instance that accepted it.

## Smoke test

`make image-smoke VERSION=<version>` runs the example with a synthetic LMTP peer (`tools/mailprobe`):

1. 200 messages of 20 KB to two recipients each arrive exactly once.
2. With the peer deferring, 40 messages are accepted. Receive stops and refuses further connections. The queue and deliver restart. When the peer accepts again, each of the 40 messages arrives exactly once.
3. The queue lists no open job (`switchpost-queue admin list`), and no recipient of either step arrived twice.

The containers, volumes and journals are removed on exit.

## Cutover rehearsal

`make image-rehearsal VERSION=<version>` rehearses a cutover and a rollback between two owners, each a copy of the example with its own PostgreSQL and its own synthetic LMTP peer:

1. The old owner accepts 21 messages while its peer defers, among them one of 8 MB and one to a recipient the peer refuses; an operator holds one job.
2. Cutover: the old owner's receive stops and refuses connections; new traffic goes to the new owner and arrives there.
3. The old owner drains: its queue and deliver restart and the peer accepts. Every message arrives exactly once at the old owner's peer, the refused recipient's report reaches its sender once, and the held job stays held across the restart until an operator releases it.
4. Rollback: the new owner holds deferred work when its receive stops and the old owner's receive starts again. New traffic arrives through the old owner; the new owner drains its work at its own peer.
5. Neither owner keeps open work, and no message arrived twice or at the other owner.

Accepted mail never changes owner, so the rehearsal moves only the listener. Keys and receipts of a forwarding provider (srsmail) stay with that provider and are outside the rehearsal.

`make image-memory VERSION=<version>` runs two tenants side by side and takes the memory of one tenant's receive and queue away while messages are offered to both. The kernel kills those processes; the other tenant accepts every message at its first offer and delivers it. With its memory back, the first tenant takes the rest. Nothing either tenant accepted is lost or arrives twice.

## Short run on the target host

`make image-hostrun VERSION=<version>` (contrib/image/hostrun.sh) runs one copy of the example, loopback only, on the host that will carry the deployment: `LOAD_COUNT` messages of 16 KB (default 2000) from `LOAD_WORKERS` senders (default 8), each accepted at its first offer, with the acceptance rate and the transaction times from the connection to the final reply (p50, p99, max) (the single synthetic client gets an admission budget it never reaches, so the rate measures the host), three messages just below `SIZE_LIMIT` bytes (default 100 MiB, set as the listener's `smtpd.max_message_bytes`), and a queue process killed while messages are offered (after some were accepted, before the sender finished). Every accepted message must arrive exactly once, checked again once the queue is empty; the peak resident memory of each role is reported. On a host without Go, `MAILPROBE` names a prebuilt Linux `mailprobe` of the host's architecture (also for `rehearsal.sh`). The containers, volumes and journals are removed on exit.

`tools/mailprobe` also serves rehearsals on other systems: `send` offers numbered synthetic messages and journals each accepted one with its attempts and transaction time, `sink` is an SMTP or LMTP peer that journals each accepted message (`-defer-file` defers every recipient while the file exists, `-refuse-local` refuses one local part with `550`, `-cert` offers STARTTLS and marks each message received over TLS, `-max-size` sets the size it announces and enforces, 50 MiB by default, `-content` journals each message's content, for synthetic mail only), `authfake` is a synthetic Nauthilus AuthService that answers password checks from a JSON file of test identities (`-token-listen` adds an HTTPS token endpoint for the client credentials login), and `check` compares the journals. Journals contain Message-IDs, envelopes and sizes, and content only with `-content`. `check` counts each recipient of each message, so a recipient missing from a delivery or delivered twice fails it; `send` never offers a message again after its final reply was lost or unclear.
