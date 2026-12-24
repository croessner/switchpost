# SwitchPost

SwitchPost is a mail transfer agent in Go. It receives SMTP mail and authenticated submissions, queues messages durably and delivers over SMTP, LMTP or gRPC. ShardPost is the separate mailbox service.

The role programs receive, queue and deliver mail; the [milestones](docs/developers/milestones.md) say what is built and how it is tested, and the [conformance table](docs/developers/conformance.md) where the program departs from the architecture. Build and check with `make build` and `make guardrails`; see the [engineering toolchain](docs/developers/toolchain.md) and the [container deployment](docs/deployment.md).

## Build from source

No container is needed. With Git and Go installed:

```sh
git clone https://github.com/croessner/switchpost.git
cd switchpost
make build
```

The programs are then in `bin/`: one for each role, such as `bin/switchpost-receive`, and the tools beside them. Without `make`, `go build -o bin/ ./cmd/...` does the same, and the programs then report the version `dev`. A bare `go build` in the top directory finds no program there; they are below `cmd/`. Without a checkout, `go install github.com/croessner/switchpost/cmd/...@latest` puts them into Go's `bin` directory.

The module needs Go 1.27.5. Go 1.21 and later fetch that version on their own, unless `GOTOOLCHAIN=local` forbids it. Linux and macOS run all roles. The programs also compile for FreeBSD, but the roles refuse to talk to each other there, because the check of the peer's user is not implemented for it. Windows is not supported.

Look around with `bin/switchpost-receive --help` and check a configuration without starting anything with `bin/switchpost-receive config check --offline --config FILE`. The [guides](docs/README.md) go on from there.

- [Architecture and release gates](ARCHITECTURE.md)
- [Developer guide and UML diagrams](docs/developers/README.md)
- [Development milestones and evidence](docs/developers/milestones.md)
- [Configuration and operating guides](docs/README.md)
- [Changes](CHANGELOG.md), with what to do before an update
- [Full YAML example](docs/switchpost.full.yaml) and [configuration reference](docs/configuration-reference.md), with a [Vim syntax](contrib/vim/README.md) that colors it

## License

SwitchPost, including its documentation and diagrams, is licensed under the [GNU General Public License, version 3 only](LICENSE) (SPDX `GPL-3.0-only`).
