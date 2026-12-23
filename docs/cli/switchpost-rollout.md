# switchpost-rollout command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-rollout

signs configurations and rolls them out to several nodes.

```text
switchpost-rollout [flags]
```

## switchpost-rollout apply

Activate the configuration that lies on the nodes, on all of them or on none.

Activate the configuration that lies on the nodes. Every role of every node prepares it first; nothing changes
unless all of them can. The nodes then follow one after the other. If one refuses, does not answer or has lost the
configuration after --settle, every role that changed goes back to the one before. The nodes' admin.remote listeners
are called over mutual TLS and need the activate and inspect permissions.

```text
switchpost-rollout apply --node INSTANCE@HOST:PORT [--node ...] --reason TEXT [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--ca string` | CA file that verifies the nodes |
| `--cert string` | certificate chain of the operator |
| `--json` | write each step as a line of JSON |
| `--key string` | private key of that certificate |
| `--manifest string` | refuse nodes whose configuration is none of this manifest's |
| `--node stringArray` | instance and admin.remote listener of a node, in the order of the rollout (repeatable) |
| `--reason string` | audited reason (1 to 200 characters) |
| `--server-name string` | name every node's certificate must carry (default: the host of --node) |
| `--settle duration` | time a node runs the configuration before it is looked at again and the next one follows; default `10s` |
| `--trust stringArray` | with --manifest: public key in base64 that may have signed it (repeatable) |

## switchpost-rollout keygen

Write a new Ed25519 signing key to FILE and print its public key for admin.manifest_keys.

```text
switchpost-rollout keygen FILE [flags]
```

## switchpost-rollout show

Check a manifest's signature and show what it describes.

```text
switchpost-rollout show --trust KEY MANIFEST [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--trust stringArray` | public key in base64 that may have signed it (repeatable) |

## switchpost-rollout sign

Compile configurations and write a signed manifest that describes them.

```text
switchpost-rollout sign --key FILE --config FILE [--config FILE] MANIFEST [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--config stringArray` | main configuration file (repeat it for nodes whose settings differ); default `[/etc/switchpost/switchpost.yaml]` |
| `--key string` | Ed25519 signing key (keygen, or PKCS #8 in PEM) |
| `--sequence int64` | number of the manifest; nodes take none below their active one (default: the time in seconds) |
| `--valid duration` | time in which nodes may take the configuration; default `24h0m0s` |
