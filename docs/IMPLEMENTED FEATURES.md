# Implemented features

No production software functionality is verified. The repository was initialized with a README and Apache-2.0 LICENSE; this documentation change establishes planning only. No server, connector, compiler, CLI, MCP endpoint, user interface, deployment or performance result is claimed. Future entries must identify exact revision, platform, test and limitations.

Document revision: rev.27 | Edition: 0.1.0 planning | Last edited: 2027-01-02T01:40:29+00:00

Development branch: offline Go compiler and fixture CLI, exact required pins, workspace/project and source filtering, external allow flags, deterministic ordering and byte budget. VPS Go 1.27.5 vet/build and all fixture tests passed; compiler coverage 85.0%, CLI 78.9%. No live authorization or model tokens measured.

Offline resolver validates exact principal/destination/workspace/project grant, expiry, per-record revision and SHA-256 content pins, destination egress and budget cap. Strict JSON rejects duplicate object keys including Unicode fold aliases, deep nesting and trailing documents. VPS tests passed: resolver and strict JSON 93.8%, CLI 81.0%, compiler 85.0% statement coverage.

Offline library components with synthetic tests: signed catalog, request and acquisition verification; durable replay ledger (Linux); encrypted snapshot store; bounded source acquisition; instruction-authority resolution with platform binding; and a gateway that authorizes before reading. No live source, identity provider, key service or real data has been used.

Offline library components with synthetic tests: read-only backend for GoreeCloud Drive, and catalog issuance from a signed instruction classification. The backend and the full signed pipeline have passed one live test with synthetic files.

Offline library components with synthetic tests (Linux): encrypted key store, key rotation and revocation, and current-catalog selection with rollback protection. No real keys have been created.

Linux lab with synthetic data: key setup, approval by policy, a local socket service, a signing client, key rotation and a self-checking demo. It is not a production service.

MCP `2026-07-28` over standard input and output, for the Linux lab only: one read-only tool, `get_context`, that goes through the same checks as `lab ask`. Tested with made-up files, a client written for these tests, and the official MCP Go SDK client (see [foundation](FOUNDATION.md)). No real AI program has been tested.

Separate key stores and unlock files for the lab's root, issuer and agent. The MCP process needs only the agent's. All still run under one account.

Linux lab, with made-up data: the service, issuer, root and agent can run under separate operating system accounts, with signed documents handed to the service over its local socket. Tested in a container without a network. No accounts have been set up on any server.

Automatic renewal in the lab that stops when the policy or an approved file changes. MCP answers that put approved rules after the quoted files. Tried with one small offline model; hidden commands inside approved files can still mislead it.

Review before approval in the lab: shows new lines and changed settings, warns about text that looks like orders to an AI or that cannot be seen, and publishes only after a typed yes or a matching review code. The warnings catch only blunt English wording and miss most others.

Lab setup and removal on Linux with systemd: separate accounts, a confined service, automatic start, and renewal of the last approval while nothing changes, for up to 30 days. Tested only on throwaway machines.

Official icon in `assets/`, approved by the founder on 2026-12-23. Only the README shows it; there is no app, site or package yet.

Word search over the permitted files in the lab: a question returns the matching parts with their line numbers, while rules stay whole. Tested with made-up files. It does not find other words for the same thing. The best matching file comes whole if it is short.

Updates in the lab: `lab update` replaces the program and the service files, keeps keys, approvals and files, and brings the earlier version back if the new one does not work. Tested only on throwaway machines.

Limits for each operating system account in the lab, for questions, lookups, deliveries and open connections. Too much is answered with "busy", which is not a refusal. Tested with floods from another account on throwaway machines.

Signed answers in the lab: every answer is bound to its question and checked against a chain of keys that ends in the root key. Changed, swapped, repeated and foreign answers are thrown away. Tested with a program in between, on made-up files.

Backup and restore in the lab: `lab backup` saves the files and the policy in one encrypted file, and `lab restore` sets Context up from it on an empty machine. Private keys and approvals are never saved, so a person approves again afterwards. Tested only on throwaway machines.

Short commands for a lab on systemd: `setup`, a guided first use that can be stopped and continued, and `status`, `approve`, `ask` and `help`. Tested only on throwaway machines.

Files from GoreeCloud Drive in the lab, on systemd: one connection, read only, at most 200 files of 1 MB and 8 MB together, checked once a minute. When Drive cannot be asked, or withdraws a file, Context gives nothing and says why. Tested only on throwaway machines.

Long documents of rules in the lab, up to 1 MB: sections that the owner names always go along, the others when they match the question, each of them whole. The answer says how much it leaves out. It matches words, not meanings.

A guided connection to GoreeCloud Drive in the lab: `connect` asks for the address, the account and its secret, and lets a person choose among the shared folders. Tested only on throwaway machines.

Signing in to GoreeCloud Drive with a key in the lab. Tested only on throwaway machines.
