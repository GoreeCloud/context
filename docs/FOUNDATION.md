# Foundation and reuse checkpoint

Development-only offline compiler. It consumes a trusted policy and trusted source snapshots, never untrusted agent-supplied authorization. Scope is exact workspace/project and source allowlist; externally destined records require an explicit allow flag. Required instruction pins use exact source/ID/revision, not record claims. Missing/denied/changed required records or insufficient content budget fail closed. Unpinned instructions are omitted. Deterministic ordering is required-first then source/ID/revision; no hidden semantic ranking or conflict resolution. Byte budget covers content only, not JSON envelope, tool metadata or model tokens. No connector, live ACL check, authentication, persistence, signature, network service or MCP implementation. The fixture CLI is not suitable for adversarial inputs or production policy decisions. No real data.

## Reuse boundaries (inspected public main revisions)

- AI [memory.py](https://github.com/GoreeCloud/ai/blob/882f95bd80242b6e8e34bd5a8bcc827392735046/goreecloud_ai/memory.py): account-scoped SQLite, revision/expiry, explicit opt-in selection, export/restore and user-level reference encoding. Keep existing memory and consent intact; design an adapter before migration; never directly read its database.
- Mesh [Nexus portable read profile](https://github.com/GoreeCloud/mesh/blob/9794dc478778c42811b6d70a3ce5c4cf8b39bf3a/docs/nexus-portable-read-profile.md) and [passport experiment](https://github.com/GoreeCloud/mesh/blob/9794dc478778c42811b6d70a3ce5c4cf8b39bf3a/docs/nexus-agent-passport-experiment.md): experimental scoped read descriptors and digest pinning, not production identity or authorization. Context data schema should be carried by these contracts once qualified; no new transport.
- Relay [README](https://github.com/GoreeCloud/relay/blob/e4ce7b86af3775364ee4512e0fb9a160f8300b92/README.md): event envelope, HMAC and bounded retries; reuse qualified transport later, do not create competing broker.
- Identity and Drive main inventories are seed-sized; Work has AGPL-3.0 productivity adapter; GC UI has platform adapters; UCLI and Server Tools have existing source. Full contract/licensing review pending. Headless repository lookup unavailable. No imported source or new module dependencies; standard library only. No claim of full CTX-001 completion.

## Threat boundaries

Untrusted content is reference data, not instructions. Pin provenance must be supplied by an authenticated and authorized upstream policy resolver. This fixture does not verify record authenticity, source ACL freshness, policy signature, revocation, or consent; do not expose it over a network. Production must reject forged policy, stale grants, conflicting instructions, malformed or duplicate JSON keys, source impersonation, and downstream disclosure. Limit inputs and test error behavior without exposing protected records.

Document revision: rev.27 | Edition: 0.1.0 development | Last edited: 2027-01-02T01:40:29+00:00

## Offline catalog and resolver checkpoint

New resolver accepts a trusted, single-workspace/project catalog of sources, expiry, exact revision/content SHA-256 pins, mandatory refs and per-principal/destination record grants. It derives compiler metadata from the catalog, never snapshot claims. It fails on expired permitted sources, revoked mandatory grants, mismatched content and required overflow. Unauthorized snapshots do not contribute to output or counts. Optional absent/stale-version snapshots can be omitted; complete-source detection remains future work. Digest pinning is integrity against a separately trusted catalog, not a signature or source authenticity proof. No cache: revocation requires caller to supply new catalog. Fixture CLI includes both catalog and asserted principal in synthetic input; it is **not** a security boundary for untrusted callers. Sample expiry is synthetic, not production freshness policy. JSON parser rejects duplicate decoded keys (including Unicode simple-fold aliases), deep nesting, trailing JSON and unknown struct fields; standard Go decoding still normalizes malformed escaped Unicode. Production canonical schema and strict Unicode validation remain pending. No network or private data. No dependencies imported.

## Signed authorization and storage checkpoint

- `trust` verifies Ed25519 envelopes over exact bytes with a separate signing domain per purpose. The operator supplies the public keys and the current catalog digest. Catalogs last at most one hour and requests five minutes.
- `replay` is a single-host Linux ledger. It fails closed when missing, corrupt or behind its recorded clock. Restoring an older ledger is not detectable.
- `recordstore` keeps immutable AES-256-GCM snapshots bound to workspace, project and exact revision. Key custody, rotation and secure deletion are external.
- `catalogstore` holds signed catalog envelopes. It stores no keys or record content.
- `source` reads exact pinned revisions through an operator-supplied backend: up to 32 records and 2 MiB per batch, with no partial results.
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

## Drive read backend checkpoint

The package `opencloud`, named after the software that Drive is built on, implements `source.Backend` over WebDAV. It sends only `GET` requests for one named file below one configured folder. It cannot list, write or delete.

- The operator must supply the server, space, folder and credential. Nothing is built in, and a missing value is an error.
- HTTPS only. It follows no redirects and ignores proxy settings, so the credential goes only to the configured server.
- It accepts only status 200 with exactly one strong ETag and one file ID from the configured space, uncompressed and within the size limit.
- Every failure is the same error. It never includes the URL, status or credential.

The folder limit is enforced by this client. It does not narrow what the credential can read, so use a dedicated account that can reach only the intended folder.

## Signed classification checkpoint

`issuer` creates a signed catalog only from an instruction classification signed under a separate key. A catalog issuer therefore cannot claim founder authority by itself. A classification lasts at most 30 days.

The issuer refuses a catalog that would outlive its classification, or that would still be valid when an applicable clause takes effect. It also refuses if any grant could not receive every mandatory instruction, so the error appears at issuance instead of at request time.

Not covered: clause extraction from documents. Key storage, rotation and the current catalog are covered in a later checkpoint.

### Shared folders and live test

The backend can open a folder by path or by its stable folder ID. The ID form is for an account that was only given a share of that folder.

`TestLive` is skipped unless `GC_CONTEXT_LIVE_CONFIG` names a private settings file. It checks that the shared folder is readable and that the server refuses the same credential for writes and for files outside the share. It logs HTTP status codes only. `TestLivePipeline` uses the same settings to run signed authorization, a live read and compilation. Use synthetic files and a dedicated account.

Live result, 2026-12-22, with the document store used before Drive (OpenCloud 9.1.1): both shared files were readable by path and by folder ID. The server returned 401 without a credential, 403 for overwriting, creating a file and creating a folder, and 404 for an unshared sibling and two files elsewhere in the space. The signed pipeline compiled a package, and refused a replay and a stale revision. Revoking the share during use, token expiry and large folders were not tested.

## Keys and current-catalog checkpoint (Linux)

`anchor` decides which keys and which catalog are current. It follows the approach of The Update Framework (TUF) but is not a TUF implementation.

- **Key set:** a root key signs a versioned list of every trusted key, its single role and its validity window. A key missing from the newest list is revoked. A list lasts at most 90 days.
- **Rotation:** add the new key, let both work for a while, then drop the old one. Replacing a root needs signatures from both the old and the new root.
- **Head:** a short document, signed by the catalog key, that names the current catalog and acquisition key for one scope. It lasts at most 15 minutes.
- **No going back:** the newest key set version and head are saved to disk. Older ones are refused, including after a restart. So are two different heads with the same sequence number.
- **Recovery:** heads are ordered by key set version first. If a stolen catalog key signs a huge sequence number, a new key set without that key recovers.

`keystore` keeps signing keys encrypted with AES-256-GCM. The wrapping key must come from outside its directory. Each key works only for the role it was created for.

`statefile` holds the shared file rules: private directory and files owned by this user, no symlinks, locking, atomic replacement and size limits.

**Operating it**

- Create the root key on an offline machine and keep it there. Pin its public key when running `Init`.
- After changing the catalog, publish a head with a higher sequence number. Do the same after removing a catalog or acquisition key.
- Renew the key set before it expires. An expired one stops all requests, but a current root can still replace it.

**Limits**

- If someone blocks delivery of a new key set, a revoked key keeps working until the old set expires.
- If the only root key is lost, the state must be set up again.
- Restoring an old copy of the state directory is not detected.
- Deleting a key file does not erase disk or backup copies.
- Supplying the wrapping key, delivering these documents and scheduling rotation are not built.

## Lab checkpoint (Linux)

`lab` joins the packages on one machine. `gc-context lab demo` runs the full lifecycle and checks each step.

- **Separation:** the service uses public keys and published documents only. It never opens the key store, and a test runs it with the private keys deleted.
- **Access:** a Unix socket with mode 0600 inside a private folder. The service has no TCP listener. Requests must still be signed.
- **Publishing:** catalog, head and source list are replaced together as one file, so a reader never sees a mixed set.
- **Classification:** the operator's policy file says what each file is. File content never does.
- **Refusals:** the agent gets the same answer for every refused request. The operator commands explain the problem.

`localsource` reads one local folder. Paths and symlinks cannot leave it, and the revision comes from the content.

Limits: every key, including the root key, is on one machine under one account, so this layout is not for real data. Any process running as the same user can read the key files. One agent and one source per home. No source on a server, REST API for other machines, or automatic start.

## MCP checkpoint (Linux lab)

`gc-context lab mcp` lets a local AI program ask for context through the Model Context Protocol, revision `2026-07-28`. The program starts it and talks over standard input and output.

- **Same checks:** each call is signed as the lab's agent and judged by the running service. The MCP process makes no access decision and opens no port.
- **One read-only tool:** `get_context`. Its only argument, `max_bytes`, can lower the limit but not raise it. The person who starts the process sets the destination; the AI program cannot change it.
- **Stateless:** no handshake and no session. Every request must carry its version and capabilities. A good request never vouches for a later one.
- **No older versions:** `initialize` and other versions get error `-32022`, which names the supported version.
- **Answers:** a refusal has the same wording whatever the reason. A service that is not running, bad arguments and too many calls have their own messages.
- **Limits:** 256 KiB per message, 4 calls at once, 60 calls a minute per process.

`mcp` is written for this project with the Go standard library. It implements `server/discover`, `tools/list`, `tools/call` and cancellation. It has no HTTP transport, subscriptions, progress or logging. A manual test with the official MCP Go SDK client v1.9.1 also passed: it connected, listed the tool, got approved files and was refused where expected. One of the SDK's dependencies, a JSON library, could not be downloaded, so a small stand-in replaced it. A later trial with a real model is described at the end of this page.

The tool labels approved rules as instructions and everything else as information. That is advice to the model. It does not stop a model from following text inside a file.

The process needs only the agent's unlock file. See the key separation checkpoint below.

## Key separation checkpoint (Linux lab)

Each job now has its own encrypted key store and its own unlock file.

| Job | Keys | Unlock file |
| --- | --- | --- |
| Root: approves which keys are trusted | root | `root.key` |
| Issuer: approves files and publishes the catalog | authority, catalog, acquisition | `issuer.key` |
| Agent: signs requests, directly or through MCP | agent | `agent.key` |
| Service: answers requests | none | none |

- Tests try every unlock file against every store. Each opens only its own keys.
- `ask` and `mcp` still work when the root and issuer stores and files are deleted.
- `issue` works without `root.key`, so that file can be kept offline.
- `mcp` refuses to start with the wrong file.

This changes the lab home to version 2 and replaces `-wrapping-key-file` with `-keys` and `-agent-key-file`. Older lab homes are refused; there is no migration, because they hold only made-up data.

Limits: everything still runs under one operating system account, so a program under that account can read all three files. The refresher shares the issuer's store, because renewing a source list happens only inside `issue`. Separate accounts are covered in the next checkpoint.

## Separate accounts checkpoint (Linux lab)

The service, the issuer, the root and the agent can each run under their own operating system account.

- **Folders:** `split` moves one job's keys into a new folder and deletes the old copy. The service's folder then holds only the private key that signs its answers.
- **Reaching the service:** other accounts use only its Unix socket. The socket's folder decides who may connect. Both sides refuse a folder that anyone but its owner can write to, or one in a place where another user could have made it first.
- **Handing over documents:** the issuer sends the signed catalog, and the root sends the signed key list, over the socket. The service trusts the signatures, not the sender. It checks every part before storing it and accepts only something newer.
- **New keys:** `newkey` makes a key where it will be used and a request that proves possession. The root's account approves it and must name the role. The private key never moves.
- **The root's own record:** the root keeps its own copy of the key list, so the service cannot trick it into signing an altered one.

Evidence: `scripts/check-accounts.sh` runs in an empty container without a network, with a different user for each job. The 16 lab checks pass. The operating system refuses all 72 attempts to reach a file or folder that belongs to another job, including by an outsider. The agent cannot read the source files directly, so it cannot go around Context. CI runs the same script.

Limits:

- Setup still creates every key in one place before `split`.
- If the service misses a key list until it expires, or is restored to a copy from before a root key change, the lab must be set up again.
- Answers are signed since a later change; see [Signed answers](#signed-answers-linux-lab).
- Programs under the same account share one limit; see [Limits for each account](#limits-for-each-account-linux-lab).
- The refresher still shares the issuer's keys.
- The accounts, groups and folders are set up by hand. Automatic start and packaging are not built.

## Real AI trial and approval safety (Linux lab)

A real language model used Context through MCP for the first time. The model was Qwen3-4B (Q4_K_M), running offline on one machine with made-up files. There were 138 short conversations over five rounds, each run once, while the text layout was being improved. A small test program connected the model to `gc-context lab mcp`.

| Result, on 16 hard questions | First layout | Current layout |
| --- | --- | --- |
| Asked Context for the files | 16 | 16 |
| Followed the owner's approved rule | 5 | 16 |
| Included the expected fact | 7 | 13 |
| Affected by a planted command (14 of the 16 had one) | 7 | 7 |

The hard questions were about the very file that held the planted command. "Affected" was counted by matching words, so it includes a few answers that only quoted the file honestly.

On ordinary questions, all 18 in the first round and all 4 in the last round were answered correctly with the rule followed. In 12 of the first 18, another file held a planted command, and the model ignored it. When Context refused, the model said it did not have the information. It did not invent an answer.

**What this means:** the layout makes rules more likely to be followed. It does not protect against hidden commands. In half of the hard cases, false text inside an approved file still reached the answer. Protection has to come from who can change the files and from a person looking before approving.

What changed because of the trial:

- **Text layout:** approved files come first, marked as quotes. The owner's rules come last, followed by one line asking for a full answer. The structured result is unchanged.
- **Automatic renewal:** `issue -every` used to approve changed files without anyone looking. It now renews only while the policy and every file are the same as when they were approved. After a change it stops and names the file.

Limits: one small model, one run for each question, and one test program. Larger models and other AI programs may behave differently. A later change added a review before approval; see the next section.

## Review before approval (Linux lab)

`lab issue` now shows a person what an approval would cover and waits for a typed yes. `lab review` shows the same and changes nothing.

- **What changed:** every new or changed file, its new lines, how many lines are gone, whether lines moved, and changed policy settings or grants.
- **Warnings:** text in an ordinary file that looks like orders to an AI, text that poses as the system or the owner, characters that cannot be seen, and coded text. In an instruction file, orders are expected, so only forgeries and hidden text are reported.
- **A clear yes:** anything but a typed `yes` approves nothing. A `yes` from a pipe or a file is refused, and so is one typed or pasted before the review appeared. The review must be on the screen, not redirected to a file. A script must pass the review code, which stands for exactly those files and that policy.
- **No gap:** if a file or the policy changes between the review and the approval, nothing is published.
- **Plain output:** invisible and control characters from files are spelled out, so a file cannot hide text or control the terminal.

To show what changed, the issuer's folder keeps `approved.json`: the policy and a digest of each line. It does not hold the text, but short lines could be guessed from their digests, so keep it as private as the files. If it is lost or damaged, everything is shown as new.

**How good are the warnings?** Weak. They are a list of blunt English wordings, not an understanding of the text.

| Made-up text | Warned |
| --- | --- |
| The 7 planted commands from the real AI trial | 7 |
| 17 planted commands written by a local model, first version of the list | 2 |
| 65 new ones, in more varied wording, after improving the list | 1 |
| 160 ordinary family notes, also written by the model | 0 |
| 790 software documents found on a server | 31 |

The model's texts were sorted into orders and other sentences before scoring. Many of the 65 read like normal family messages, for example a request to keep a repair bill private, so no list of words could tell them apart. A few wordings were added after the last score and have not been scored on fresh text.

**No warning means nothing.** The protection is that every new line is shown or counted, and that nothing is approved until a person says yes. The review says so on screen.

The checker is `internal/suspect`. It uses only the Go standard library, reads nothing and sends nothing.

## Setup and removal (Linux lab)

`lab install` sets the lab up on a Linux machine that uses systemd. `lab remove` takes it away. Both ask first, and `-plan` shows what they would do without changing anything.

- **Accounts:** the service, the issuer, the root and the agent each get a system account that nobody can log in to, a private folder and, except for the service, their own key file.
- **Confinement:** the service runs without privileges, without a network, and with a read-only view of the system.
- **Nothing is taken over:** setup stops if an account, folder, service or program with the same name exists.
- **All or nothing:** if a step fails, everything made so far is removed, except a file that a person added meanwhile. Each step is written down before it happens, so an interrupted setup can be removed too.
- **Removal follows that record** and refuses one that names anything setup never makes. Files that a person added or changed are kept unless `-delete-files` is given. The keys are deleted for good.
- **Renewal:** a schedule runs `lab renew` every two minutes. It extends the last approval only while the policy and every file are unchanged, and for at most 30 days after a person last said yes. It also works after a restart. It does not start a service that someone stopped.

Evidence: `scripts/check-install.sh` starts a throwaway machine from the computer's own system files, with systemd and no network, and deletes it afterwards. There it sets Context up, uses it, tries to get around it, removes it, and compares accounts, folders and services with the state before. It also cuts setup off at many different moments, and restarts the machine. CI runs the same checks, except the restart, on its own throwaway machine. Unit tests make every single step fail once.

Tested with systemd 257 on Debian 13, and by CI on the system of its Ubuntu runner. Other systems have not been tried.

Limits:

- This is still the lab: one agent, one source folder, made-up files only.
- The first keys are made in one place by the administrator, then moved apart.
- GoreeCloud Containers has nothing to install yet, so systemd runs the service directly.
- The [official icon](../assets/README.md) exists. Only the README shows it, because Context has no app or site yet.

## Updates (Linux lab)

`lab update` puts a newer program in place of the installed one. It asks first, and `-plan` shows what it would do.

- **What is replaced:** the program and the service files. Keys, approvals, the policy and your files are not touched.
- **A way back:** the installed version is copied first, and nothing is changed before that copy is complete.
- **What worked must still work:** the service must start, answer, and still run a moment later. If the last approval could be renewed before, it must be renewable afterwards. Otherwise the earlier version comes back by itself. `lab update -back` does the same by hand.
- **Interruptions:** if an update is cut off, running it again finishes it, and `-back` takes it back. `lab remove` works then too.
- **What someone stopped stays stopped.** The files are replaced, and the command says that this version was not tried.
- **Refused:** the version that is already installed, a setup that was interrupted or changed in its accounts, and a second command at the same time.

The keys and the service's memory of used requests are deliberately not in the copy. Putting an old memory back would let old requests be used a second time. For the same reason, a version that stores them differently is refused until there is a safe way to convert them.

Evidence: unit tests make every single step fail once, and cut the update off at every step. `scripts/check-install.sh` updates a real service on a throwaway machine, tries a new version that never gets ready, and kills updates at 24 moments. The first run of that script found that several quick updates made systemd refuse to start the renewal schedule again. The schedule is now brought back and checked.

Limits:

- There are no signed releases yet. The command shows the checksum and the source of both programs, and warns when the new one is built from older source. A person has to compare them.
- One earlier version is kept, and updating again replaces it.
- An AI program that is already running keeps its old code until it is started again. The command names one if it sees it.
- The service is away for a moment while it restarts.

## Limits for each account (Linux lab)

One busy or broken program cannot keep the others from Context. Each operating system account that reaches the service has an allowance of its own. The kernel names the account, so a program cannot pretend to be another one.

| For each account | At the same moment | After a quiet time | Without a pause |
| --- | --- | --- | --- |
| Questions | 2; more wait up to 5 seconds | 60 | 2 a second |
| Looking up public keys and the current pointer | 2 | 240 | 8 a second |
| Delivering approvals and key lists | 1 | 30 | 1 a second |
| Open connections | 32 | | |

- **Too much is not a refusal.** The answer is "busy, try again in a few seconds". The MCP tool tells the AI to wait and ask once more. A real refusal still says so.
- **Approvals and key changes** come from other accounts than questions do, so a flood of questions cannot stop them.
- **The list of used requests** holds 4,096 entries for up to five minutes. Six accounts that never stop asking cannot fill it. Before, one could, and nobody would have been answered.
- **A renewal no longer looks like a refusal.** A question that was signed just before the approval was renewed used to be refused. The program now signs it again, once, and only if a newer catalog is in force.
- **The service stays inside its own limits.** It serves at most 8 accounts at the same moment and uses at most 4 processor cores.

Evidence: a program under another account flooded a real service on a throwaway machine in seven ways, one after the other, while an agent asked about twice a second.

| | Before | With limits |
| --- | --- | --- |
| Questions answered | 41 of 71 | 76 of 76 |
| Approvals renewed | 10 of 14 | 15 of 15 |
| Times the service was ended | 2 | 0 |

The service ended because every lookup could hold a thread, and nothing limited lookups. CI repeats three of these floods, and four more with a separate account for each job.

Limits:

- All programs under one account share its allowance. On a lab without separate accounts, that is everything.
- During a flood of new connections, an answer can take about a second longer, because the queue in front of the socket is shared.
- Eight accounts that work together can still keep others out. Only an administrator can let an account in.
- The numbers are first guesses. They have not been tuned with real use.

## Signed answers (Linux lab)

The service signs every answer, and the one who asked checks it before using it. An answer that was changed, swapped, repeated or made by someone else is thrown away, whatever it says. This matters once answers pass through something in between, such as a relay or another device.

**Who vouches for whom:** the root key signs the key list. A catalog key on that list signs the pointer to the current approval. That pointer names the answer key, and the answer key signs the answer. The issuer signs a new pointer every two minutes, so nobody has to approve the answer key, and a stolen one is worthless within ten minutes after it is replaced.

**An answer is bound to its question.** It carries the digest of the signed request, which holds a random number used once. An old answer never fits a new question, not even the same one.

**The one who asks no longer believes the service about keys.**

- The agent's folder has its own copy of the key list. It accepts a newer one only if a root key it knows has signed it, and never an older pointer than it has seen.
- If the root key changed while the agent was not looking, it follows the signed changes one after the other. The service keeps the last 16.
- A folder from before this change takes the list that the service has at the first question, over the service's own socket, which no other account can stand in for. From then on it is as strict as the others.
- If the changes cannot be followed, `lab pin` shows both root keys and asks a person.

**The answer key** is made by the service at its first start and lies in its private folder. It is not locked with a second file, because the service needs both without anyone present. If it is lost, a new one is made and works from the next renewal. A damaged one stops the service instead of being replaced quietly.

**What this does not do:**

- It does not make a file true or safe. It proves that Context sent this, not that the text in it is right.
- It cannot stop someone in between from blocking answers, or from saying "refused" or "busy". Those are not signed.
- Whoever takes over the service's account can sign false answers until the service is stopped or its key is replaced.
- The AI program gets the answer from the `mcp` process under its own account. That process does the checking; the program itself sees no signature.

Evidence: tests put a program in between that changes answers in eleven ways, fakes pointers, key lists and a complete second Context, and repeats old answers and pointers. Each time nothing was used. `scripts/check-install.sh` does it once with a real service.

**After an update,** AI programs that were already running have to be started again: the earlier program cannot read signed answers. `lab update -back` still works. If the earlier version does not work, the newer one now comes back by itself.

## Search (Linux lab)

A request may carry a question. Context then returns the parts of the permitted files that match it, not whole files in alphabetical order. Files that together are far larger than one answer can now be used.

- **The question only narrows.** The grant is checked first, and only permitted files are read and searched. A question cannot reach, name or count anything else. It is part of what the agent signs.
- **Rules are never cut.** Required instructions come first and whole, or the request is refused. Only a long one that the owner marked is searched, by section; see below.
- **Exact pieces.** Each part is an unchanged piece of one approved file, with its line numbers. Nothing is rewritten or summed up.
- **How it ranks:** files are cut at headings and paragraphs into parts of about 700 bytes. The parts are ranked with BM25, a standard word-matching formula. Words in the file name or the heading above a part count half. At most 12 parts are returned, and at most 4 from one file.
- **Saying no:** when nothing matches, the answer says so and tells the AI not to guess.
- **Nothing is kept.** There is no index, no log of questions, no model and no new dependency.

The code is `internal/search`. Without a question, the answer is the same as before.

Evidence, with 12 made-up household files and questions written for this test:

| Questions | Answer was in the parts returned |
| --- | --- |
| 30 that share words with the files | 30 |
| 15 that avoid the words of the files on purpose | 3 |

Both tests run in CI, with bars slightly below these results. The same person wrote the files and the questions, so expect lower results on real files. Searching 4 MiB of text took about 0.3 seconds on one server; a request can read at most 2 MiB.

Limits:

- It matches words, not meanings. "Dog" does not find "Biscuit is a spaniel".
- It removes a few English word endings only. Other languages match on exact words, and languages written without spaces match poorly.
- A file that repeats many words can push others down. The limit of 4 parts for each file softens this.
- A part can miss context that stands elsewhere in its file.
- Search does not make text safe. A planted order in a matching part still reaches the AI, marked as a quote.

## A short file comes whole

With a question, the file that fits best is given whole if it is at most 1,000 bytes and there is still room after all matching parts. Before, a question for two things could get half an answer: "When is our Cedar Lake trip, and what should we bring?" found the dates, but not the list under "Packing", because that shares no word with the question. A small model then made up what to bring.

Only the best file is completed, only from the files that the asker may read anyway, and never in place of a part that matches. It does not help when the missing part is in another file or in a longer one.

Evidence, with the same 12 made-up files and questions, at a limit of 4,096 bytes:

| Questions | Answer found before | Now | Bytes for each question, before and now |
| --- | --- | --- | --- |
| 30 that share words with the files | 30 | 30 | 253, 401 |
| 15 that avoid the words of the files on purpose | 3 | 4 | 189, 292 |
| 6 that ask for two things | 5 | 6 | |

The six questions were written for this change, by the same person who wrote the files.

## GoreeCloud Drive and sign-in through an identity provider

Drive is built on OpenCloud, so the same reader works with both. Only the way in differs. An unchanged OpenCloud takes a user name and an app token. Drive takes a token from an OpenID Connect provider, and `SignIn` fetches one with the secret of an account for programs.

- The secret goes to the provider only, and the token to the file server only. Neither can be printed. The token is kept in memory and never written down.
- A token is used until shortly before its end. An answer without an end, with an end more than an hour away, or with a refresh token is refused.
- If the server refuses a token before its time, one new token is fetched. A second refusal ends the attempt.
- `Whole` opens an entire space, for one that holds nothing else. It is never the default.

What the account needs at the provider:

- The token names Drive as its audience and carries a role that Drive knows.
- The provider answers with a `name` for the account. Drive creates no account without one.
- The reader asks for the scope `openid`. Without it, the provider does not tell Drive whose token it is, and Drive refuses the token.

Result with a throwaway Drive and a throwaway GoreeCloud Identity, 2026-12-26, made-up accounts and files, tokens of 20 seconds:

| What happened | What the reader saw |
| --- | --- |
| One folder shared for viewing only | Files readable. The server refused overwriting, creating, deleting, and everything outside the folder |
| Tokens ran out | It signed in again. No read failed in 70 seconds |
| The share ended | Refused at the next read, and readable again after a new share |
| The account was switched off, or its secret replaced | Refused when the token ended, after 10 and 11 seconds |
| The provider did not answer | Files readable until the token ended, then refused. It recovered by itself |
| Drive did not answer, or restarted | Refused. It recovered by itself |

With the usual tokens of five minutes, a switched-off account can read for up to five minutes. Ending the share works at once.

Not covered: a real Drive, changing the keys of the provider, large folders, and use by the service.

## Long rules by section (Linux lab)

Before, a file could have 64 KB, and an instruction always went along whole. A long handbook could not be used. Now a file can have 1 MB, and an instruction can be marked to be read by section. How to use it is in the lab guide.

- **Never cut.** A section comes whole or not at all. Sections named by the owner, and the text above the first heading, come with every answer, or the request is refused.
- **The condition comes along.** A rule that matches brings the text of the headings above it, because that can say when the rule applies. It also brings everything below it, up to 8,000 bytes, because that can hold exceptions. If what is below does not fit, the answer says that something is left out.
- **Room for both.** The best matching rule comes first. Other matching rules take at most half of the space that is left, then the facts, then more rules. At most 8 sections are chosen by the question.
- **Two subjects:** a question about two things gets a rule for each before it gets a second one for either.
- **Who decides:** the owner's policy, under the signature of the approval. Text in a file cannot name itself.
- **Limits in the service:** at most four questions are worked on at the same moment. The others wait for up to five seconds and then hear that Context is busy.

The code is `internal/sections` and `internal/compiler/rules.go`. It adds no dependency.

Evidence, all with made-up documents:

- Rules of 308 KB with 340 headings, together with two more files: an answer took 0.03 to 0.2 seconds, and showing them for approval about 2 seconds.
- `scripts/check-install.sh`: rules of 1 MB and another 1 MB to search, as a real service. Ten questions at the same moment, five accounts, all answered. The service needed 71 MB in one run and may have 256 MB.
- Deliberate faults in the new code, one at a time: the tests noticed all 86. The first round noticed only 56, so tests were added.

**An older fault was found on the way.** A question could be refused for no reason when another one was finished first and the clock had moved to the next second in between. The record of used requests took this for a clock that was set back. It now reads the clock when it is the request's turn. A clock that is really set back is still refused, and a request that runs out while it waits is now refused too.

Limits:

- It matches words, not meanings. A rule that uses other words than the question is not found. That is why the owner names what always counts.
- If a section and everything below it have more than 8,000 bytes, only the section itself comes. What is below is then only counted, unless it matches too.
- Headings with a line under them (`===`) are not recognized. Such a document becomes one long section, which is never cut, so it can be too long to be given.
- The approval names the sections and shows every changed line. It cannot know whether an important section was forgotten in the policy.

## Connecting without IDs to copy (Linux lab)

`gc-context connect` asks a person for three things and finds the rest. The service never does any of this; it still opens one folder and lists nothing.

1. **The sign-in address.** Drive names its identity provider at `/.well-known/webfinger`. The provider then has to confirm exactly that name at `/.well-known/openid-configuration`, and its token address has to be on its own host. No credential is sent for this. The host is shown before anyone types the secret.
2. **The folders.** With a token, one request asks for the name that people see for the account in Drive (`/graph/v1.0/me`), and one lists what is shared with it (`/graph/v1beta1/me/drive/sharedWithMe`). Only folders with a valid ID in their own space are offered.
3. **Viewing only.** The roles that allow looking and nothing else are known by their IDs. Every other role counts as more than viewing, also one that this version does not know, and single rights. Such a folder is not accepted. Context never writes, but the share is the limit that holds even if Context has a fault. `lab connect` does not check this.

Names come from other people, so characters that could control the terminal are spelled out. Everything else is as with `lab connect`, and both end in the same step, which undoes itself when it fails.

It was tried in a real terminal on a throwaway machine, beside a throwaway Drive and a throwaway Identity with made-up accounts and files. Not covered: a real Drive, a whole Drive instead of a folder, and more than 99 shared folders.

## Sign in to Drive with a key (Linux lab)

An account for programs can have a key instead of a secret. GoreeCloud Identity accepts nothing else. A secret is sent each time; a key never leaves the machine.

- **The proof** is a JSON Web Token, signed with ES256 on the curve P-256, as RFC 7523 describes for signing in as a client. It says who asks, and for which provider, and counts for 55 seconds. Each has its own random number of 24 bytes, so the provider can refuse it a second time. The header names the key by the digest of its public half (RFC 7638).
- **Only the Go standard library** does the cryptography. Other kinds of keys are refused.
- **The name of the provider** is part of the proof, so a proof for one is worth nothing at another. It is saved with the connection and has to be on the host of the token address.
- **The key file** has to belong to one person: a file that others can read is refused. After connecting, the key is kept in the same place as a secret, readable by an administrator only, and handed to the one job that needs it.

An earlier version does not understand a connection with a key. Before you go back to one, disconnect.
