# SwitchPost

SwitchPost is a Go mail transfer agent in the design phase. It will receive SMTP mail and authenticated submissions, queue messages durably and deliver over SMTP or LMTP. ShardPost is the separate mailbox service.

There is no runnable mail service yet. The role programs build and report their version, and otherwise refuse to start. The examples describe the intended behavior. Build and check with `make build` and `make guardrails`; see the [engineering toolchain](docs/developers/toolchain.md).

- [Architecture and release gates](ARCHITECTURE.md)
- [Developer guide and UML diagrams](docs/developers/README.md)
- [Development milestones and evidence](docs/developers/milestones.md)
- [Configuration and operating guides](docs/README.md)
- [Full YAML design example](docs/switchpost.full.yaml)

## License

SwitchPost, including its documentation and diagrams, is licensed under the [GNU General Public License, version 3 only](LICENSE) (SPDX `GPL-3.0-only`).
