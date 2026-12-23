# switchpost-map command reference

Generated from the command tree by `make generate-cli`; do not edit.

## switchpost-map

builds and reads local lookup maps.

```text
switchpost-map [flags]
```

## switchpost-map build

Build MAP from a text table and publish it.

Build MAP from SOURCE, a table of "key value" lines as postmap(1) reads them; - reads standard input.
The new file is written beside MAP, read back in full and renamed, so MAP is always the old or the complete
new version. Reload the roles that use it afterwards.

A MAP whose name ends in .cdb is a cdb file (lookup.type cdb), any other an LMDB file (lookup.type lmdb).

```text
switchpost-map build SOURCE MAP [flags]
```

Flags:

| Flag | Meaning |
|---|---|
| `--fold` | make keys lower case, as postmap does by default |

## switchpost-map check

Check all of MAP and count its entries.

```text
switchpost-map check MAP [flags]
```

## switchpost-map dump

Print MAP as a text table that build reads.

```text
switchpost-map dump MAP [flags]
```

## switchpost-map get

Print the value of KEY; fails when MAP has none.

```text
switchpost-map get MAP KEY [flags]
```
