# SwitchPost

SwitchPost is a mail transfer agent in Go. It receives SMTP mail and authenticated submissions, queues messages durably and delivers over SMTP, LMTP or gRPC. ShardPost is the separate mailbox service.

The role programs receive, queue and deliver mail; the [milestones](docs/developers/milestones.md) say what is built and how it is tested, and the [conformance table](docs/developers/conformance.md) where the program departs from the architecture. Build and check with `make build` and `make guardrails`; see the [engineering toolchain](docs/developers/toolchain.md) and the [container deployment](docs/deployment.md).

- [Architecture and release gates](ARCHITECTURE.md)
- [Developer guide and UML diagrams](docs/developers/README.md)
- [Development milestones and evidence](docs/developers/milestones.md)
- [Configuration and operating guides](docs/README.md)
- [Full YAML example](docs/switchpost.full.yaml) and [configuration reference](docs/configuration-reference.md)

## License

SwitchPost, including its documentation and diagrams, is licensed under the [GNU General Public License, version 3 only](LICENSE) (SPDX `GPL-3.0-only`).
