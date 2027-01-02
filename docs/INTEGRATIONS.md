# Integrations

Planned interfaces: REST/OpenAPI, JSON Schema, stateless MCP, CLI, SDK and events. Native ecosystem integrations: GoreeCloud AI (consumer), Mesh (qualified adapters and execution), Identity (authorization), UI, Open Sync (app state only), Wardveil and GoreeShield. Evaluate Drive, Work, authorized document stores, GitHub, email and other data providers. Original sources remain authoritative; Context owns derived indexes, memory and context manifests. Reuse existing Nexus API and Nexus Agent Protocol contracts where suitable. No integrations verified; no provider-specific access promises.

Separate read/propose/approve/delete scopes, respect source ACLs, external processing consent, source revision and connector isolation. Keep core non-generative paths and import/export fallback.

Document revision: rev.15 | Edition: 0.1.0 planning | Last edited: 2027-01-02T01:40:29+00:00

Existing AI memory and Nexus read/passport contracts inspected; see [foundation](FOUNDATION.md). No connector or transport qualified.

Resolver treats catalog and identity assertion as trusted operator input, not an authorization token. Identity/Mesh contracts must supply verified principal, scope and fresh grants; no live integration.

Source reads go through the `source.Backend` interface. An integration must supply its own scoped, read-only credential and honor cancellation and byte limits. No backend is included or qualified.

GoreeCloud Drive: a read-only WebDAV backend is included. On 2026-12-22 it passed a live test against the document store used before Drive, version 9.1.1, with synthetic files and an account limited to one shared folder. It is not connected to real data or approved for production. GoreeCloud Identity, Mesh, Open Sync, Wardveil and GoreeShield are not integrated.

MCP: the lab offers revision `2026-07-28` over standard input and output. It is not registered with GoreeCloud Mesh or Nexus and does not use GoreeCloud Identity.

A local AI program that uses the lab's MCP command is given `agent.key` only.

Accounts in the lab are plain Linux accounts. They are not connected to GoreeCloud Identity.

The lab can run under systemd. It does not use GoreeCloud Containers, which has nothing to install yet.

GoreeCloud Drive: the same WebDAV backend reads from it, with an account for programs at an OpenID Connect provider. On 2026-12-26 it passed a test against a throwaway Drive and a throwaway GoreeCloud Identity with made-up accounts and files. It has not been used with a real Drive, and the service does not use it yet.

GoreeCloud Drive in the lab: `lab connect` lets the service use files from there. Tested on throwaway machines with a throwaway Drive and Identity. GoreeCloud Identity is used only to sign in to Drive. Who may ask Context still depends on accounts of the operating system.

Connecting to GoreeCloud Drive step by step uses its WebFinger answer, the discovery document of the identity provider, and its list of shared folders. All three are only read, and only while a person connects.

GoreeCloud Identity: an account for programs signs in with a key. Identity has to know the program `drive-context` for this.
