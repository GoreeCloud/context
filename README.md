<img src="assets/app-icon.svg" alt="Context icon: a page completed by a puzzle piece" width="96" height="96">

# GoreeCloud Context

**Your knowledge. Every intelligence.**

Context is a planned self-hosted, model-independent intelligence service for authorized knowledge federation, persistent memory, instruction resolution, context compilation and agent continuity. Its goal is to help independent AI applications use portable, source-attributed knowledge without duplicating authoritative storage or workflow systems.

Status: early development; offline components and fixtures only. No production runtime, integration, benchmark or release is qualified. Intended interfaces: REST, MCP, CLI and SDK. Core operation should not require a generative model.

See [roadmap](docs/ROADMAP.md), [planned features](docs/PLANNED%20FEATURES.md), [implemented features](docs/IMPLEMENTED%20FEATURES.md), [integrations](docs/INTEGRATIONS.md), [competitive objectives](docs/COMPETITIVE-OBJECTIVES.md) and [changelog](docs/CHANGELOGS.md).

License: [Apache-2.0](LICENSE). Third-party components will require separate provenance and compatibility checks.

Document revision: rev.10 | Edition: 0.1.0 planning | Last edited: 2026-12-26T10:19:27+00:00

Development fixture: run `go run ./cmd/gc-context compile-fixture < examples/compile-fixture.json` with Go 1.24+. Trusted synthetic input only; no live integrations. See [foundation](docs/FOUNDATION.md).

Resolved fixture: `go run ./cmd/gc-context compile-resolved-fixture < examples/resolved-fixture.json`. Operator-supplied synthetic catalog only; no real agent authentication. See [foundation](docs/FOUNDATION.md).

Library packages under `internal/` add signed authorization, encrypted snapshots, bounded source reads and instruction-authority resolution. They are development components, not a production service. See [foundation](docs/FOUNDATION.md).

A read-only OpenCloud backend exists as a library. It has no default server. It has passed a read-only test against one live OpenCloud 9.1.1 server with synthetic files. In the lab it also reads approved files from GoreeCloud Drive; see the [lab guide](docs/LAB.md).

To try the whole flow on one Linux machine with made-up files, run `go run ./cmd/gc-context lab demo`. See the [lab guide](docs/LAB.md).

In the lab, a local AI program can ask for context through MCP `2026-07-28` with `gc-context lab mcp`. Programs that speak only older MCP versions get a clear error. See the [lab guide](docs/LAB.md).
