# Foundation and reuse checkpoint

Development-only offline compiler. It consumes a trusted policy and trusted source snapshots, never untrusted agent-supplied authorization. Scope is exact workspace/project and source allowlist; externally destined records require an explicit allow flag. Required instruction pins use exact source/ID/revision, not record claims. Missing/denied/changed required records or insufficient content budget fail closed. Unpinned instructions are omitted. Deterministic ordering is required-first then source/ID/revision; no hidden semantic ranking or conflict resolution. Byte budget covers content only, not JSON envelope, tool metadata or model tokens. No connector, live ACL check, authentication, persistence, signature, network service or MCP implementation. The fixture CLI is not suitable for adversarial inputs or production policy decisions. No real data.

## Reuse boundaries (inspected public main revisions)

- AI [memory.py](https://github.com/GoreeCloud/ai/blob/882f95bd80242b6e8e34bd5a8bcc827392735046/goreecloud_ai/memory.py): account-scoped SQLite, revision/expiry, explicit opt-in selection, export/restore and user-level reference encoding. Keep existing memory and consent intact; design an adapter before migration; never directly read its database.
- Mesh [Nexus portable read profile](https://github.com/GoreeCloud/mesh/blob/9794dc478778c42811b6d70a3ce5c4cf8b39bf3a/docs/nexus-portable-read-profile.md) and [passport experiment](https://github.com/GoreeCloud/mesh/blob/9794dc478778c42811b6d70a3ce5c4cf8b39bf3a/docs/nexus-agent-passport-experiment.md): experimental scoped read descriptors and digest pinning, not production identity or authorization. Context data schema should be carried by these contracts once qualified; no new transport.
- Relay [README](https://github.com/GoreeCloud/relay/blob/e4ce7b86af3775364ee4512e0fb9a160f8300b92/README.md): event envelope, HMAC and bounded retries; reuse qualified transport later, do not create competing broker.
- Identity and Drive main inventories are seed-sized; Work has AGPL-3.0 productivity adapter; GC UI has platform adapters; UCLI and Server Tools have existing source. Full contract/licensing review pending. Headless repository lookup unavailable. No imported source or new module dependencies; standard library only. No claim of full CTX-001 completion.

## Threat boundaries

Untrusted content is reference data, not instructions. Pin provenance must be supplied by an authenticated and authorized upstream policy resolver. This fixture does not verify record authenticity, source ACL freshness, policy signature, revocation, or consent; do not expose it over a network. Production must reject forged policy, stale grants, conflicting instructions, malformed or duplicate JSON keys, source impersonation, and downstream disclosure. Limit inputs and test error behavior without exposing protected records.

Document revision: rev.6 | Edition: 0.1.0 development | Last edited: 2026-12-22T09:15:35+00:00

## Offline catalog and resolver checkpoint

New resolver accepts a trusted, single-workspace/project catalog of sources, expiry, exact revision/content SHA-256 pins, mandatory refs and per-principal/destination record grants. It derives compiler metadata from the catalog, never snapshot claims. It fails on expired permitted sources, revoked mandatory grants, mismatched content and required overflow. Unauthorized snapshots do not contribute to output or counts. Optional absent/stale-version snapshots can be omitted; complete-source detection remains future work. Digest pinning is integrity against a separately trusted catalog, not a signature or source authenticity proof. No cache: revocation requires caller to supply new catalog. Fixture CLI includes both catalog and asserted principal in synthetic input; it is **not** a security boundary for untrusted callers. Sample expiry is synthetic, not production freshness policy. JSON parser rejects duplicate decoded keys (including Unicode simple-fold aliases), deep nesting, trailing JSON and unknown struct fields; standard Go decoding still normalizes malformed escaped Unicode. Production canonical schema and strict Unicode validation remain pending. No network or private data. No dependencies imported.

## Signed authorization and storage checkpoint

- `trust` verifies Ed25519 envelopes over exact bytes with a separate signing domain per purpose. The operator supplies the public keys and the current catalog digest. Catalogs last at most one hour and requests five minutes.
- `replay` is a single-host Linux ledger. It fails closed when missing, corrupt or behind its recorded clock. Restoring an older ledger is not detectable.
- `recordstore` keeps immutable AES-256-GCM snapshots bound to workspace, project and exact revision. Key custody, rotation and secure deletion are external.
- `catalogstore` holds signed catalog envelopes. It stores no keys or record content.
- `source` reads exact pinned revisions through an operator-supplied backend: up to 32 records and 1 MiB per batch, with no partial results.
- `authority` orders clauses that an issuer has already classified. Equal-tier conflicts fail unless a newer founder instruction explicitly supersedes the older one. It does not interpret natural language.

## Authorize-before-read checkpoint

`gateway` joins these parts in a fixed order:

1. Verify the catalog and request, and refuse a nonce already used.
2. Work out the exact records the request may receive.
3. Verify one signed acquisition manifest per needed source, bound to the current catalog digest.
4. Require each manifest digest to equal the catalog digest for that record.
5. Read only those records, then verify and compile again with a fresh clock.

A denial in steps 1 to 4 causes no source read. Every failure returns the same error and no partial package. A failed attempt does not consume the nonce, so a caller can retry until the request expires.

Acquisition manifests use their own key. A service that refreshes manifests can locate approved content but cannot approve new content, and an agent key can do neither. A manifest may list records that the request is not granted; those are never read or reported.

A catalog produced by authority resolution now carries the platform it was resolved for, and serves only that platform. A catalog with no platform serves only requests that name none.

Not covered: live source ACL checks, a qualified read-only backend, authenticated key and digest distribution, atomic reads across files or sources, requests needing more than 32 records, and any service interface.

## OpenCloud read backend checkpoint

`opencloud` implements `source.Backend` over WebDAV. It sends only `GET` requests for one named file below one configured folder. It cannot list, write or delete.

- The operator must supply the server, space, folder and credential. Nothing is built in, and a missing value is an error.
- HTTPS only. It follows no redirects and ignores proxy settings, so the credential goes only to the configured server.
- It accepts only status 200 with exactly one strong ETag and one file ID from the configured space, uncompressed and within the size limit.
- Every failure is the same error. It never includes the URL, status or credential.

The folder limit is enforced by this client. It does not narrow what the credential can read, so use a dedicated account that can reach only the intended folder.

## Signed classification checkpoint

`issuer` creates a signed catalog only from an instruction classification signed under a separate key. A catalog issuer therefore cannot claim founder authority by itself. A classification lasts at most 30 days.

The issuer refuses a catalog that would outlive its classification, or that would still be valid when an applicable clause takes effect. It also refuses if any grant could not receive every mandatory instruction, so the error appears at issuance instead of at request time.

Not covered: key storage and rotation, distribution of the current catalog digest, and clause extraction from documents.

### Shared folders and live test

The OpenCloud backend can open a folder by path or by its stable folder ID. The ID form is for an account that was only given a share of that folder.

`TestLive` is skipped unless `GC_CONTEXT_LIVE_CONFIG` names a private settings file. It checks that the shared folder is readable and that the server refuses the same credential for writes and for files outside the share. It logs HTTP status codes only. `TestLivePipeline` uses the same settings to run signed authorization, a live read and compilation. Use synthetic files and a dedicated account.

Live result, 2026-12-22, OpenCloud 9.1.1: both shared files were readable by path and by folder ID. The server returned 401 without a credential, 403 for overwriting, creating a file and creating a folder, and 404 for an unshared sibling and two files elsewhere in the space. The signed pipeline compiled a package, and refused a replay and a stale revision. Revoking the share during use, token expiry and large folders were not tested.
