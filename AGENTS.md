# Working on SwitchPost

- Read [POLICY.md](POLICY.md) and the relevant part of [ARCHITECTURE.md](ARCHITECTURE.md). Use the [UML guide](docs/developers/README.md) to trace ownership and failure paths.
- For protocol behavior, follow the [RFC review checklist](.agents/skills/switchpost-rfc-review/SKILL.md). Cite the relevant section and test observable results.
- Inspect the current checkout and existing changes first. Keep unrelated work intact.
- Check sources before guessing. Ask one focused question when ambiguity changes observable behavior, permissions or data safety. State small reversible assumptions and proceed.
- Choose the simplest change that satisfies the request. Avoid speculative abstractions, unrelated refactors and new dependencies without a concrete benefit.
- Keep project text in English. Update affected examples, diagrams and tests together. Mark proposals and unverified integrations explicitly.
- Verify the changed path and a failure case. Check staged changes for secrets and unintended files. Report what passed, what was skipped and why.

The initial repository contains design documents and a Go module. Check which tools and targets actually exist before reporting a build or test result.
