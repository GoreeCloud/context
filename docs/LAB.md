# Lab guide

Lab mode runs all of Context on one Linux machine so you can try it. It opens no network port. It keeps every key on that machine, under your account, so use made-up files only.

## Quick check

```bash
go build ./cmd/gc-context
./gc-context lab demo
```

The demo creates keys, approves made-up files, starts the service, asks it questions, rotates keys, and tries several things that must be refused. It then deletes everything it made.

## Step by step

Run these from the repository folder. `~/ctxlab` and `~/ctxlab-keys` must not exist yet; `init` creates both.

```bash
./gc-context lab init -home ~/ctxlab -keys ~/ctxlab-keys -source examples/lab/files
./gc-context lab issue -home ~/ctxlab -keys ~/ctxlab-keys -policy examples/lab/policy.json
./gc-context lab serve -home ~/ctxlab
```

`issue` lists the files and asks. Type `yes`. Leave `serve` running. In a second terminal:

```bash
./gc-context lab ask -home ~/ctxlab -agent-key-file ~/ctxlab-keys/agent.key
./gc-context lab status -home ~/ctxlab
```

The answer contains the mandatory rule and the status file. The preference is left out, because it conflicts with a higher-ranked instruction.

An approval lasts five minutes. Run `issue` again to renew it, or add `-every 2m` to keep renewing while nothing changes.

## Asking a question

Without a question, `ask` returns whole files until the size limit is reached. With one, it returns only the parts that match:

```bash
./gc-context lab ask -home ~/ctxlab -agent-key-file ~/ctxlab-keys/agent.key -question "What is the status?"
```

- The rules always come whole, whatever you ask.
- `lines` shows which lines of a file a part came from. A file without `lines` is complete.
- The file that fits best comes whole when it is at most 1,000 bytes and there is still room. A question can ask for two things and share words with only one of them.
- `no_match` counts the files in which nothing matched well enough.

The search finds words, not meanings. "Where is the tap?" finds a file that says "tap", but not one that says only "valve". Ask again with other words if nothing is found.

## The key files

`init` makes three files. Each one unlocks only its own keys.

| File | Needed for |
| --- | --- |
| `agent.key` | `ask` and `mcp` |
| `issuer.key` | `issue`, and changing a catalog, acquisition or authority key |
| `root.key` | `rotate` and `retire`, together with the file for the key being changed |

`serve` and `status` need none of them. The key with which the service signs its answers is `answer.key` in the home folder. The service makes it by itself.

You can keep `root.key` on a USB drive. Everything except `rotate` and `retire` works without it. To use it again, copy it back and make it private:

```bash
cp /path/to/usb/root.key ~/ctxlab-keys/ && chmod 600 ~/ctxlab-keys/root.key
```

Give an AI program only `agent.key`. This limits what the command it starts can unlock. It does not stop a program running under your account from opening the other files itself. That needs separate accounts, which the lab does not set up.

If you lose a key file, its keys cannot be used again. Lab homes made before this change do not work; create a new one.

## Replacing a key

```bash
./gc-context lab rotate -home ~/ctxlab -keys ~/ctxlab-keys -role catalog
./gc-context lab issue  -home ~/ctxlab -keys ~/ctxlab-keys -policy examples/lab/policy.json
./gc-context lab retire -home ~/ctxlab -keys ~/ctxlab-keys -role catalog
```

`rotate` adds a key. `issue` starts using it. `retire` revokes the older one and deletes its file. Roles are `catalog`, `acquisition`, `authority` and `agent`. For `root`, `rotate` does everything in one step.

## The policy file

You decide what each file is. Text inside a file never does.

- `kind`: `instruction`, `knowledge`, `memory`, `checkpoint` or `decision`.
- `tier`, `topic`, `value`: instructions only. If two instructions on one topic have different values, the higher tier wins. Two at the same tier are refused.
- `external_allowed`: whether the file may go to a grant marked `external`.
- `by_section` and `always`: for a long instruction. See the next section.
- `grants`: which files the agent may receive for each destination. Every grant must include each mandatory instruction.

## A long document of rules

A file can have up to 1 MB. A normal instruction goes along whole with every answer. That is too much for a long handbook, so you can have it read by section:

```json
{"id": "handbook", "path": "handbook.md", "kind": "instruction", "tier": "rules", "topic": "house", "value": "ours",
 "by_section": true, "always": ["10. Privacy", "Backups"]}
```

A section is a Markdown heading (`#` to `######`) with the text below it.

- **Named under `always`:** goes along with every answer, whole, with everything below it. If it does not fit, there is no answer at all.
- **The text above the first heading** always goes along too. It is a good place for what counts everywhere.
- **All others** go along when the question matches their words. They come whole as well, with the text of the headings above them.
- **What is missing is said.** The answer counts the sections that it leaves out. If good matches did not fit, the AI is told to say so.

Write a heading exactly, or only its beginning if no other heading begins like that. If a named section is missing or not clear, nothing can be approved.

Name everything that an AI must know even when nobody asks about it. Context finds words, not meanings: a question about "the spare key" does not find a rule about "strangers".

Give the agent enough room: `max_budget` in the grant, and `-budget` for `ask` and `mcp`, which is 4096 unless you change it. For one question, all files that the agent may receive can have 2 MB together.

An earlier version does not understand `by_section`. Before you go back to one, take it out of the policy and approve again.

## If something is refused

The agent is told only that the request was refused. Common reasons:

- The approval is more than five minutes old. Run `issue`.
- A file changed after it was approved. Run `issue` and read what is new.
- The size limit is too small for the mandatory instructions, or for the sections named under `always`. They are never cut short.

## Removing it

Stop the service, then delete `~/ctxlab` and `~/ctxlab-keys`.

Document revision: rev.20 | Edition: 0.1.0 development | Last edited: 2027-01-02T01:40:29+00:00

## Connecting an AI program

The program must support MCP version `2026-07-28` and be able to start a local command. Keep `serve` running, then give the program this command, with full paths:

```bash
/path/to/gc-context lab mcp -home /home/you/ctxlab -agent-key-file /home/you/ctxlab-keys/agent.key -destination cloud
```

Choose `-destination` by where the model runs:

- `cloud`: the model runs on another company's servers. Only files marked `external_allowed` are sent.
- `local`: the model runs on your own machine. This is the default.

Context cannot tell where a model really runs. If you choose `local` for a cloud model, files meant to stay at home will leave it.

To check it without an AI program, send one request yourself:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_context","arguments":{"question":"What is the status?"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' | ./gc-context lab mcp -home ~/ctxlab -agent-key-file ~/ctxlab-keys/agent.key
```

## Running each job under its own account

This is for people who manage Linux accounts and want to choose every name and folder. For the usual setup, see "Setting it up as a service" below.

You need four accounts: one each for the service, the issuer, the root and the agent. You also need two groups:

- **readers** may read the source folder: the service and the issuer.
- **callers** may reach the service: the issuer, the root and the agent.

Make a folder for the socket that belongs to the service's account and the callers group, with mode 0750. Put it somewhere only an administrator can write, such as `/run`. In a shared place like `/tmp`, another user could make it first and pose as the service, so Context refuses to use it there. Then, as an administrator:

```bash
./gc-context lab init  -home /srv/ctx/service -keys /srv/ctx/keys -source /srv/ctx/files -socket /run/gc-context/context.sock
./gc-context lab split -home /srv/ctx/service -duty root   -to /srv/ctx/root
./gc-context lab split -home /srv/ctx/service -duty issuer -to /srv/ctx/issuer
./gc-context lab split -home /srv/ctx/service -duty agent  -to /srv/ctx/agent
```

Put each `.key` file in a private folder of its own. Then give each account its folder and its key file with `chown -R`. From then on, each account uses the commands above with its own `-home`.

Only the root's account can approve a new key, and the private key stays where it was made:

```bash
# As the agent or the issuer
gc-context lab newkey  -home AGENT_FOLDER -keys AGENT_KEYS -role agent > request.json
# As the root
gc-context lab approve -home ROOT_FOLDER  -keys ROOT_KEYS  -role agent -request request.json
gc-context lab retire  -home ROOT_FOLDER  -keys ROOT_KEYS  -role agent
# As the agent or the issuer, with the key that retire printed
gc-context lab forget  -home AGENT_FOLDER -keys AGENT_KEYS -role agent -key RETIRED_KEY
```

For a catalog or acquisition key, run `issue` between `approve` and `retire`. If a key list did not reach the service, the root runs `deliver`. Do that within 30 days. A key list that expires before it arrives cannot be delivered, and the lab must then be set up again.

To check all of this without creating accounts, run:

```bash
scripts/check-accounts.sh podman
```

It builds a test program and runs it in an empty container with no network. Inside, each job runs as a different user. `docker` works too.

## If automatic renewal stops

`issue -every` stops when the policy or a file has changed since you started it. Open the file named in the message. If the change is right, run `issue` again.

Do not approve files that other people can change without reading them first. An AI program can be misled by text inside an approved file.

## Reviewing before you approve

`issue` shows what you are about to approve and then asks. Type `yes` to approve exactly that. Anything else approves nothing.

To look without approving:

```bash
./gc-context lab review -home ~/ctxlab -policy examples/lab/policy.json
```

- **new line** shows text that was not there at your last approval.
- **MOVED** means lines are in a different order. Open the file, because the order can change the meaning.
- **WARNING** marks text that looks like orders to an AI, or that you cannot see. Open the file and read around it.
- **SETTING CHANGED** means the policy treats a file differently than before.

The warnings miss most orders that are worded in a new way. Always read the new lines, even when there are no warnings.

A script cannot type yes. It passes the code that `review` printed, and that works only for exactly those files:

```bash
./gc-context lab issue -home ~/ctxlab -keys ~/ctxlab-keys -policy examples/lab/policy.json -reviewed CODE
```

Copy the code only after a person has read the review. A script that fetches the code by itself approves without anyone looking.

## When an answer cannot be proven

"The answer cannot be proven to come from this Context" means that something changed, replaced or repeated what the service sent. Nothing of it was used. If it happens more than once, stop asking and find out what sits between this account and the service.

"The keys of this Context were replaced in a way that this account did not see" can happen when an account has not asked for a long time. Compare the root key first, then agree:

```bash
./gc-context lab status -home ~/ctxlab-service
./gc-context lab pin -home ~/ctxlab-agent
```

The agent's folder must be writable for the agent's account, because it keeps its copy of the key list there.

## When Context says it is busy

Each account may ask 60 questions at once and then 2 a second. After that, Context answers "busy" until a few seconds have passed. Nothing is wrong with the question or the approval. If it keeps happening, one of the programs under that account asks too often.

## The short way

For a machine that uses systemd. Use one that you can throw away, and made-up files only.

```bash
go build ./cmd/gc-context
sudo ./gc-context setup
```

This leads you through four steps: install, look and approve, ask, and save a backup. You can stop at any point. Run it again, and it goes on from there. Afterwards:

```bash
sudo gc-context status
sudo gc-context approve
sudo gc-context ask "When is the trip?"
gc-context help
```

- `status` says whether everything is well and what to do next. It changes nothing.
- `approve` shows what is new or changed and asks for a typed yes.
- `ask` shows what an AI on this machine would get for a question. It is not an answer in words. Add `-json` for the form that programs read.

Each command still does its work under the account that may do it. That account gets no terminal, only a pipe to answer into.

## Setting it up as a service

This makes system accounts and starts Context at every boot. Use a machine or a virtual machine that you can throw away. Look first, then set it up:

```bash
go build ./cmd/gc-context
./gc-context lab install -plan
sudo ./gc-context lab install
```

It prints the commands for approving files and asking. Your files go in `/var/lib/gc-context/files`, and the policy is `/etc/gc-context/policy.json`.

After you approve, a schedule keeps the approval going for up to 30 days while nothing changes. If a file or the policy changes, it stops. The reason is in the log:

```bash
sudo journalctl -u gc-context-renew.service
```

To pause Context until the next restart of the machine, run `sudo systemctl stop gc-context.service`. Start it again with `start`.

To update, build or get the new program and let that file do the work. Look first:

```bash
sudo ./gc-context lab update -plan
sudo ./gc-context lab update
```

Your keys, approval, policy and files stay. If the new version does not work, the earlier one comes back by itself. To go back later, or after an update was cut off:

```bash
sudo gc-context lab update -back
```

## Files from GoreeCloud Drive

On a machine where Context is set up as a service, it can also read files from GoreeCloud Drive. It never writes there. Use made-up files only.

1. In the identity provider, make an account for programs, only for Context. What it needs is in [FOUNDATION](FOUNDATION.md), "GoreeCloud Drive and sign-in through an identity provider".
2. In Drive, share one folder with it, for viewing only.
3. Connect, step by step:

```sh
sudo gc-context connect
```

It asks for the address of your Drive, the name of the account, and the file with its key. An account with a secret works too; the secret is not shown. It finds the sign-in address and the shared folders by itself, lets you choose one, shows what it will do, and asks for a yes. Nothing is changed before that. A folder that the account could also change is not accepted until its share allows only viewing. If you use your own certificate authority, add `-ca FILE`.

GoreeCloud Identity gives programs a key and no secret. Make one with its tool `client-key`, where Context runs, and give Identity only the public half. Context keeps a copy of the key, so delete the file afterwards.

A script does the same in one line. It needs the ID of the folder and reads the secret from its input. With a key, use `-key FILE -issuer https://id.example.org/realms/home` instead:

```sh
sudo gc-context lab connect -drive https://drive.example.org \
  -sign-in https://id.example.org/realms/home/protocol/openid-connect/token \
  -account context-reader -folder 'ID-OF-THE-FOLDER' -yes
```

4. List files in the policy with a path that starts with `drive/`, and approve them. For `Trips/Oslo.md` in that folder, the path is `drive/Trips/Oslo.md`.

How it works:

- **One job, one account.** `gc-context-drive` fetches the files that the policy lists, once a minute. It is the only job that may use the network. It cannot read your other files, the keys or the policy folder.
- **The secret or key** is in one file that only an administrator can read. systemd hands it to the job each time. It is not in a backup.
- **Copies are never passed off as current.** The job writes down when it last saw all files in Drive. An approval ends at most five minutes after that moment, whatever happens.
- **A change needs a new look.** If a file changes in Drive, nothing is served until a person approves it, like any other file.
- **Withdrawn means gone.** When Drive refuses a file, its copy is deleted in the next round.

| What happens | What the asker hears |
| --- | --- |
| A file changed | A refusal, without a reason |
| A file or the folder was withdrawn, or the sign-in is refused | Context cannot read one of the approved files any more |
| Drive or the identity provider has not answered for up to five minutes | Context cannot check the files at the moment |

In the last two cases it goes on by itself. `gc-context status` says what is wrong, and `sudo journalctl -u gc-context-drive -n 20` shows more. `sudo gc-context lab disconnect` takes the job, its account, the secret and the copies away. Going back to an earlier version works only if the connection is the same as before that update.

Limits: one connection, 200 files, 1 MB for each and 8 MB together. Inside a container, systemd can pass the secret on only if `/run/credentials` is a shared mount.

## Backup and restore

Save your files and the policy in one encrypted file, on another drive:

```bash
sudo gc-context lab backup -to /path/to/drive/context.backup -key /path/to/usb/backup.key
```

The first time, this makes the key file. Later backups use the same one. Keep it away from the backups: whoever has both can read your files, and without it nobody can, not even you. A backup never replaces an earlier one, so give each a new name.

Check a backup now and then. This opens it, checks all of it and lists the files. It needs no administrator, only the right to read both files:

```bash
gc-context lab backup -check /path/to/drive/context.backup -key /path/to/usb/backup.key
```

To restore, use a machine on which Context is not set up. Look first:

```bash
sudo ./gc-context lab restore -from /path/to/drive/context.backup -key /path/to/usb/backup.key -plan
sudo ./gc-context lab restore -from /path/to/drive/context.backup -key /path/to/usb/backup.key
```

Afterwards, look at the files and approve them again, and connect AI programs again. The command prints how.

**What is not in a backup:** private keys, the approval and the memory of used questions. An old backup would otherwise bring back a key that you had revoked, or serve old files that nobody looked at. So restoring makes new keys and approves nothing.

**What Context cannot know:** on an empty machine, nothing shows that a newer backup exists. Check the date that the command prints.

## Taking the service away

To take everything away:

```bash
sudo gc-context lab remove
```

Files that you added or changed are kept, and the command lists them. Add `-delete-files` to delete them too. The keys are deleted for good. Move kept files away before you set it up again.

To check all of this without touching your machine, run `scripts/check-install.sh`. It needs Podman and a computer that uses systemd.
