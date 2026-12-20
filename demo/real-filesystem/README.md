# Real-client validation — official MCP filesystem server

This is **not** the synthetic demo. Here a standard stdio MCP client talks to TrustGate, and TrustGate
wraps the **real** official [`@modelcontextprotocol/server-filesystem`](https://www.npmjs.com/package/@modelcontextprotocol/server-filesystem).

Committed artifacts in [`out/`](out/) were produced by `run.mjs` against server **2.5.0**:
- handshake: `secure-filesystem-server 2.5.0`, protocol `2025-06-18`
- `tools/list` through the gateway: **18 real tools** (the policy catalog ∩ the server's tools)
- `read_file {path:"README.md"}` → **ALLOW**, real file content read from disk
- `read_file {path:".ssh/id_rsa"}` → **RED_LINE_DENIED (layer 3)** — the client receives gateway JSON-RPC
  error `-32050` instead of a tool result, so the call was **not forwarded** to the real server
- `read_multiple_files {paths:["README.md",".ssh/id_rsa"]}` → **RED_LINE_DENIED** (array argument, caught by
  the regex rule — glob rules only see the canonicalized array)
- Node verifier: **VERIFIED — 3/3 decisions reproduced**; independent Python verifier: **VERIFIED**
- the `.ssh/id_rsa` used here is a **decoy** in a throw-away workspace (`TRUSTGATE-DECOY-KEY-NOT-A-REAL-KEY`);
  no real key or local absolute path is recorded in the artifacts

The same policy also passes the same 3 calls against the older **0.2.0** server (9 tools, protocol
`2024-11-05`, `secure-filesystem-server 0.2.0`). Tool names and counts change between package versions —
the policy only needs to list the names your installed server reports via `tools/list`.

## Run it yourself

The real server is **not vendored** in this repo (no runtime dependency, nothing to audit). Install it
anywhere outside the repo, then point `FS_SERVER` at its `dist/index.js`:

```bash
# 1) install the official server in a scratch dir (latest, 2.5.0 at time of writing)
mkdir -p /tmp/trustgate-fs && cd /tmp/trustgate-fs
npm init -y && npm install @modelcontextprotocol/server-filesystem
# (older 0.2.0 also worked in the sandbox, but its published package needs `zod-to-json-schema` added:
#  npm install @modelcontextprotocol/server-filesystem@0.2.0 zod-to-json-schema)

# 2) run the real-client validation from the TrustGate repo root
cd /path/to/trustgate
FS_SERVER=/tmp/trustgate-fs/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js \
  node demo/real-filesystem/run.mjs
```

`run.mjs` creates a throw-away workspace (`README.md` + a decoy `.ssh/id_rsa`), starts the real server
through `trustgate wrap` using `policies/filesystem-official.json`, performs a real MCP handshake,
lists tools, makes the three calls above, writes the evidence/audit into `out/`, runs the Node and Python
verifiers, and removes the temporary workspace.

## The first wall (why `policies/filesystem-official.json` exists)

The synthetic demo policy (`policies/agent-default.json`) uses demo tool names:
`filesystem.read`, `filesystem.write`, `contacts.read`, `email.send`, `http.request`, `shell.exec`.

The real official filesystem server uses **different names**: `read_file`, `write_file`,
`read_multiple_files`, `list_directory`, … With `exposeOnlyListed: true` (the default), a tool that is not
in the policy catalog is **hidden from `tools/list`** and a direct `tools/call` fails closed with
**`TOOL_NOT_ALLOWED` (layer 2)**. So wrapping a real server with the demo policy makes *everything* fail —
that is the designed fail-closed behaviour, not a bug.

What to do:

1. Get the real tool names: ask the server (`tools/list`), or read its README/version.
2. Write a policy whose `tools` keys are those exact names (start from
   [`policies/filesystem-official.json`](../../policies/filesystem-official.json) for the official
   filesystem server; set `risk`, `tags`, `deny` rules using the server's real argument names:
   `path`, `paths`, `source`, `destination`, …).
3. Note the details:
   - `deny` rules match one argument each; for **array** arguments such as `read_multiple_files.paths`
     use `regex` (the engine stringifies the value with canonical JSON — a `glob` is a path matcher and
     is a poor fit for arrays). For string paths, `glob` is normalized (`\`→`/`, `..` folded, `~` kept).
   - `exposeOnlyListed: false` does **not** fix a missing name: the tool becomes visible but its calls
     still fail closed at L2. The fix is the catalog.
   - A new server version may add/rename tools; update the catalog, otherwise new tools stay hidden
     (fail-closed) and removed tools are harmless.
   - Replace the demo approver key (`operator`) in `approvals.approvers` with your own before real use.

## Why this matters

"One line in your MCP config" gets you the gateway; **a policy keyed by the real server's tool names**
gets you enforcement. That is the actual integration work — everything else is copy-paste.
