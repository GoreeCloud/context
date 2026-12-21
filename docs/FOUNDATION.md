# Foundation and reuse checkpoint

Development-only offline compiler. It consumes a trusted policy and trusted source snapshots, never untrusted agent-supplied authorization. Scope is exact workspace/project and source allowlist; externally destined records require an explicit allow flag. Required instruction pins use exact source/ID/revision, not record claims. Missing/denied/changed required records or insufficient content budget fail closed. Unpinned instructions are omitted. Deterministic ordering is required-first then source/ID/revision; no hidden semantic ranking or conflict resolution. Byte budget covers content only, not JSON envelope, tool metadata or model tokens. No connector, live ACL check, authentication, persistence, signature, network service or MCP implementation. The fixture CLI is not suitable for adversarial inputs or production policy decisions. No real data.

## Reuse boundaries (inspected public main revisions)

- AI [memory.py](https://github.com/GoreeCloud/ai/blob/882f95bd80242b6e8e34bd5a8bcc827392735046/goreecloud_ai/memory.py): account-scoped SQLite, revision/expiry, explicit opt-in selection, export/restore and user-level reference encoding. Keep existing memory and consent intact; design an adapter before migration; never directly read its database.
- Mesh [Nexus portable read profile](https://github.com/GoreeCloud/mesh/blob/9794dc478778c42811b6d70a3ce5c4cf8b39bf3a/docs/nexus-portable-read-profile.md) and [passport experiment](https://github.com/GoreeCloud/mesh/blob/9794dc478778c42811b6d70a3ce5c4cf8b39bf3a/docs/nexus-agent-passport-experiment.md): experimental scoped read descriptors and digest pinning, not production identity or authorization. Context data schema should be carried by these contracts once qualified; no new transport.
- Relay [README](https://github.com/GoreeCloud/relay/blob/e4ce7b86af3775364ee4512e0fb9a160f8300b92/README.md): event envelope, HMAC and bounded retries; reuse qualified transport later, do not create competing broker.
- Identity and Drive main inventories are seed-sized; Work has AGPL-3.0 productivity adapter; GC UI has platform adapters; UCLI and Server Tools have existing source. Full contract/licensing review pending. Headless repository lookup unavailable. No imported source or new module dependencies; standard library only. No claim of full CTX-001 completion.

## Threat boundaries

Untrusted content is reference data, not instructions. Pin provenance must be supplied by an authenticated and authorized upstream policy resolver. This fixture does not verify record authenticity, source ACL freshness, policy signature, revocation, or consent; do not expose it over a network. Production must reject forged policy, stale grants, conflicting instructions, malformed or duplicate JSON keys, source impersonation, and downstream disclosure. Limit inputs and test error behavior without exposing protected records.

Document revision: rev.1 | Edition: 0.1.0 development | Last edited: 2026-12-21T16:41:47+00:00
