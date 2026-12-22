# Lab guide

Lab mode runs all of Context on one Linux machine so you can try it. It opens no network port. It keeps every key on that machine, so use made-up files only.

## Quick check

```bash
go build ./cmd/gc-context
./gc-context lab demo
```

The demo creates keys, approves made-up files, starts the service, asks it questions, rotates keys, and tries several things that must be refused. It then deletes everything it made.

## Step by step

Run these from the repository folder. `~/ctxlab` must not exist yet.

```bash
mkdir -m 700 ~/ctxlab-secret
./gc-context lab init -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key -source examples/lab/files
./gc-context lab issue -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key -policy examples/lab/policy.json
./gc-context lab serve -home ~/ctxlab
```

Leave that running. In a second terminal:

```bash
./gc-context lab ask -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key
./gc-context lab status -home ~/ctxlab
```

The answer contains the mandatory rule and the status file. The preference is left out, because it conflicts with a higher-ranked instruction.

An approval lasts five minutes. Run `issue` again to renew it, or add `-every 2m` to keep renewing.

## Replacing a key

```bash
./gc-context lab rotate -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key -role catalog
./gc-context lab issue  -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key -policy examples/lab/policy.json
./gc-context lab retire -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key -role catalog
```

`rotate` adds a key. `issue` starts using it. `retire` revokes the older one and deletes its file. Roles are `catalog`, `acquisition`, `authority` and `agent`. For `root`, `rotate` does everything in one step.

## The policy file

You decide what each file is. Text inside a file never does.

- `kind`: `instruction`, `knowledge`, `memory`, `checkpoint` or `decision`.
- `tier`, `topic`, `value`: instructions only. If two instructions on one topic have different values, the higher tier wins. Two at the same tier are refused.
- `external_allowed`: whether the file may go to a grant marked `external`.
- `grants`: which files the agent may receive for each destination. Every grant must include each mandatory instruction.

## If something is refused

The agent is told only that the request was refused. Common reasons:

- The approval is more than five minutes old. Run `issue`.
- A file changed after it was approved. Run `issue`.
- The size limit is too small for the mandatory instructions. They are never cut short.

## Removing it

Stop the service, then delete `~/ctxlab` and `~/ctxlab-secret`.

Document revision: rev.2 | Edition: 0.1.0 development | Last edited: 2026-12-22T12:12:39+00:00

## Connecting an AI program

The program must support MCP version `2026-07-28` and be able to start a local command. Keep `serve` running, then give the program this command, with full paths:

```bash
/path/to/gc-context lab mcp -home /home/you/ctxlab -wrapping-key-file /home/you/ctxlab-secret/key -destination cloud
```

Choose `-destination` by where the model runs:

- `cloud`: the model runs on another company's servers. Only files marked `external_allowed` are sent.
- `local`: the model runs on your own machine. This is the default.

Context cannot tell where a model really runs. If you choose `local` for a cloud model, files meant to stay at home will leave it.

To check it without an AI program, send one request yourself:

```bash
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_context","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' | ./gc-context lab mcp -home ~/ctxlab -wrapping-key-file ~/ctxlab-secret/key
```
