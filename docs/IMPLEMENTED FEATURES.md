# Implemented features

No production software functionality is verified. The repository was initialized with a README and Apache-2.0 LICENSE; this documentation change establishes planning only. No server, connector, compiler, CLI, MCP endpoint, user interface, deployment or performance result is claimed. Future entries must identify exact revision, platform, test and limitations.

Document revision: rev.3 | Edition: 0.1.0 planning | Last edited: 2026-12-21T16:50:13+00:00

Development branch: offline Go compiler and fixture CLI, exact required pins, workspace/project and source filtering, external allow flags, deterministic ordering and byte budget. VPS Go 1.27.5 vet/build and all fixture tests passed; compiler coverage 85.0%, CLI 78.9%. No live authorization or model tokens measured.

Offline resolver validates exact principal/destination/workspace/project grant, expiry, per-record revision and SHA-256 content pins, destination egress and budget cap. Strict JSON rejects duplicate object keys including Unicode fold aliases, deep nesting and trailing documents. VPS tests passed: resolver and strict JSON 93.8%, CLI 81.0%, compiler 85.0% statement coverage.
