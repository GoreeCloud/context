# Changelogs

## 2026-12-21 — planning documentation
Initial product description, planned features, roadmap, integration boundaries and competitive objectives. No software release or deployment.

Document revision: rev.31 | Edition: 0.1.0 planning | Last edited: 2027-01-02T01:40:29+00:00

2026-12-21: offline compiler fixture, tests and proposed hosted CI; no release.

2026-12-21: offline source catalog resolver, exact record grants, digest validation and strict JSON fixture hardening. No release.

2026-12-21: offline signed catalog and request verification, catalog envelope store, encrypted snapshot store, durable replay ledger, bounded source acquisition contract and instruction-authority resolver. No release.

2026-12-22: signed acquisition manifests under a separate key, platform binding, and a gateway that authorizes before reading any source. Restored the resolved-fixture smoke test in CI. No release.

Behavior change for internal callers: `authority.BindCatalog` now binds the catalog to the platform it resolved, so requests must name that platform. `trust.ReplayGuard` gained a `Check` method.

2026-12-22: read-only OpenCloud snapshot backend, and a catalog issuer that requires a separately signed instruction classification. No release.

2026-12-22: OpenCloud backend can open a shared folder by ID and accepts multi-word app tokens. Added an opt-in live test. No release.

2026-12-22: live test passed against OpenCloud 9.1.1 with synthetic files. Added an opt-in live test of the full signed pipeline. No release.

2026-12-22: encrypted signing-key store, root-signed key set with rotation and revocation, and a rollback-protected pointer to the current catalog. The replay ledger now uses the shared private-file code, which also checks file ownership. No release.

2026-12-22: single-machine lab: commands to create keys, approve files, serve, ask, rotate and retire, and a self-checking demo that CI also runs. The service uses a private Unix socket and opens no network port. No release.

2026-12-22: lab `init` now compares real folder locations, so a symlink can no longer hide the lab home or the wrapping key inside the source folder. Added direct tests for eleven older checks. No release.

2026-12-22: `gc-context lab mcp` adds a stateless MCP `2026-07-28` interface with one read-only tool. It uses only the standard library. No release.

2026-12-22: the lab keeps root, issuer and agent keys in separate stores with separate unlock files. Behavior change: `-wrapping-key-file` is replaced by `-keys` and `-agent-key-file`, and lab homes made earlier must be created again. No release.

2026-12-22: the lab's jobs can run under separate accounts. New commands: `split`, `newkey`, `approve`, `deliver` and `forget`, and `init -socket`. `rotate` and `retire` now also print retired key IDs. CI runs the account check in an empty container. No release.

2026-12-22: `lab issue -every` no longer approves changed files. MCP text now quotes files first and puts the rules last. Results of the first trial with a real model added to the foundation page.

2026-12-22: `lab issue` shows a review and asks for a typed yes. New: `lab review`, and `issue -reviewed CODE` for scripts. Behavior change: scripts that ran `issue` without `-reviewed` now stop. No release.

2026-12-22: new `lab install`, `lab remove` and `lab renew`. The record of the last approval now holds its time; a record made earlier cannot be renewed and needs a new look. No release.

2026-12-23: official icon added, as exact copies from GoreeCloud/brand-assets. CI checks that they do not change. No release.

2026-12-23: questions. `lab ask -question` and the `question` argument of the MCP tool return only the matching parts of the permitted files, with line numbers. Rules still come whole. Answers gained two optional fields, `lines` and `no_match`; answers without a question are unchanged. An older service refuses a request with a question, so update the service first. No release.

2026-12-24: new `lab update`, with `-plan` and `-back`. It keeps keys, approvals and files, and brings the earlier version back if the new one does not work. `install`, `update` and `remove` no longer run at the same time. After an update, use the installed program for `remove`; the program from before the update refuses the newer setup record. No release.

2026-12-24: limits for each account, so that one program cannot keep the service busy, fill the list of used requests or end the service. New answer "busy" next to "refused". A question asked at the moment of a renewal is no longer refused. The service file changes with it, so update with `lab update` or set the lab up again. No release.

2026-12-25: signed answers, checked by the one who asks against its own copy of the key list. New `lab pin`, and `root_key` in `lab status`. `lab update -back` returns to the newer version if the earlier one does not work. Behavior change: the service no longer sends unsigned answers, so AI programs that are already running have to be started again after the update. No release.

2026-12-25: added `lab backup` and `lab restore`. A backup is one file under AES-256-GCM with a random key that is kept in a file of its own. It holds the files and the policy, never a private key or an approval. No release.

2026-12-25: with a question, the file that fits best comes whole if it is at most 1,000 bytes and there is still room, so that a question for two things does not get half an answer. No release.

2026-12-25: added `gc-context setup`, `status`, `approve`, `ask` and `help`, so that nobody has to type the long lab commands. `lab review` can print what differs in short (`-json`). The time of the last backup is noted in the setup record. No release.

2026-12-25: found by cutting the power of a virtual machine at random moments. `lab remove` now also takes away the group of an account that was only half deleted; before, that group stayed and was in the way of the next setup. Setup and removal are on the drive before they are reported as done; before, a small record could come back after a removal. No release.

2026-12-26: the reader for OpenCloud also reads from GoreeCloud Drive. It can sign in with an account for programs at an identity provider, and it can open a whole space. Not used by the service yet. No release.

2026-12-26: the lab can read approved files from GoreeCloud Drive: `lab connect` and `lab disconnect`. A separate job fetches them, only it may use the network, and nothing is served for more than five minutes after the last look into Drive. No release.

2026-12-26: instructions can be read by section (`by_section`, `always`), and files can have 1 MB. Fixed: a question could be refused when two overlapped and the clock moved to the next second. An earlier version refuses a policy with the new settings. No release.

2026-12-27: `SECURITY.md` says where to report a security problem. The documents name GoreeCloud Drive as the source instead of the document store used before. No release.

2027-01-02: `gc-context connect` leads through connecting to GoreeCloud Drive. It finds the sign-in address and the shared folders by itself and accepts only a folder that is shared for viewing. `lab connect` stays for scripts. No release.

2027-01-02: Context can sign in to GoreeCloud Drive with a key (ES256, RFC 7523), which is the only way that GoreeCloud Identity offers programs. `connect` asks for the key file, and `lab connect` has `-key` and `-issuer`. An earlier version does not understand such a connection. No release.
