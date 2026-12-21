# GoreeCloud Context

**Your knowledge. Every intelligence.**

Context is a planned self-hosted, model-independent intelligence service for authorized knowledge federation, persistent memory, instruction resolution, context compilation and agent continuity. Its goal is to help independent AI applications use portable, source-attributed knowledge without duplicating authoritative storage or workflow systems.

Status: early development; offline fixture only. No production runtime, integration, benchmark or release is qualified. Intended interfaces: REST, MCP, CLI and SDK. Core operation should not require a generative model.

See [roadmap](docs/ROADMAP.md), [planned features](docs/PLANNED%20FEATURES.md), [implemented features](docs/IMPLEMENTED%20FEATURES.md), [integrations](docs/INTEGRATIONS.md), [competitive objectives](docs/COMPETITIVE-OBJECTIVES.md) and [changelog](docs/CHANGELOGS.md).

License: [Apache-2.0](LICENSE). Third-party components will require separate provenance and compatibility checks.

Document revision: rev.3 | Edition: 0.1.0 planning | Last edited: 2026-12-21T16:50:13+00:00

Development fixture: run `go run ./cmd/gc-context compile-fixture < examples/compile-fixture.json` with Go 1.24+. Trusted synthetic input only; no live integrations. See [foundation](docs/FOUNDATION.md).

Resolved fixture: `go run ./cmd/gc-context compile-resolved-fixture < examples/resolved-fixture.json`. Operator-supplied synthetic catalog only; no real agent authentication. See [foundation](docs/FOUNDATION.md).
