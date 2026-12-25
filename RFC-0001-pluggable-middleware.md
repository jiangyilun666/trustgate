# RFC-0001 — Pluggable security middleware for TrustGate (plugin API v1)

- **Status:** Proposed / implemented behind opt-in `--plugin` flags in this branch
- **Version:** TrustGate 0.5.0 · plugin API `1`
- **Related:** `SPEC.md`, `THREAT-MODEL.md`, [`trustgate-middleware`](https://github.com/jiangyilun666/trustgate-middleware) (SDK + reference plugins + conformance)
- **Non-goal:** this is not a sandbox for untrusted plugins.

## 1. Problem

TrustGate's core is a fixed six-layer policy engine plus an optional, vendored
omni-guard layer. Organizations need additional gates — a tool-poisoning audit,
an evidence exporter, an org-specific rule, a redaction pass — without forking
the gateway or weakening its decision algebra. Today any new gate means editing
`gateway.mjs` and `verify.mjs` together, which makes drift between runtime and
verifier likely.

## 2. Goals

1. A documented, versioned **out-of-process plugin protocol** (`trustgate.plugins/v1`)
   usable from any language.
2. **Monotonic composition:** plugins can only block or require approval; the
   base deny always wins; plugins never broaden access.
3. **Fail-closed everywhere:** bad manifest, bad entry digest, spawn error,
   timeout, crash, malformed response, or a malformed decision all end in a deny
   or a `tools/list` error; no tool call is forwarded after a plugin failure.
4. **Evidence-grade:** plugin manifests, digests, effective config, every
   verdict, and `tools/list` quarantine decisions are bound into the signed
   evidence bundle; receipts stay hash-chained; the verifier replays the
   composition from recorded verdicts.
5. **Zero impact when unused:** without `--plugin`, evidence, decisions and
   verifier output remain byte-for-byte compatible (only a new `checks.plugins:
   null` field is added to the verifier result).
6. **Minimal capability surface:** plugins get tool metadata and call arguments
   only when the manifest grants `tools:read` / `args:read`; no policy raw
   rules, no approval keys, no result-content hook in v1, no network by default.

## 3. Non-goals (v1)

- Running untrusted plugins safely. A plugin is **deployment trust**, on the same
  level as a local policy file or the wrapped MCP server command. OS sandboxing
  (containers, seccomp, WASM) is future work.
- Remote plugins, plugin discovery/marketplace, hot reload.
- Hooks on tool results, approval decisions, or arbitrary JSON-RPC methods.
- Re-executing external plugins inside the offline verifier. The verifier
  re-checks the plugin **binding** (manifests/configs/digests) and replays the
  **recorded verdict composition**; plugin truth remains a deployment claim.
  This boundary is explicit in the evidence and in verifier output.

## 4. Plugin manifest

```json
{
  "apiVersion": 1,
  "name": "mcp-audit-gate",
  "version": "0.1.0",
  "description": "Quarantine tools marked by an MCP audit evidence file",
  "entry": "plugin.mjs",
  "entryDigest": "<sha256 hex of the entry file bytes>",
  "command": ["node", "plugin.mjs"],
  "capabilities": ["tools:read", "args:read"],
  "timeoutMs": 1500,
  "failMode": "closed",
  "config": { "evidencePath": "./evidence.sample.json" }
}
```

Rules (enforced before the gateway starts; any violation aborts startup):

- `apiVersion` must be `1`.
- `name` matches `^[a-z0-9][a-z0-9._-]{1,63}$`, unique across the invocation; at
  most 8 plugins.
- `entry` is a relative path without `..`; the resolved file must stay inside
  the manifest directory and its SHA-256 bytes must equal `entryDigest`.
- `command` is a non-empty argv array (no shell); the process runs with
  `cwd = manifest directory`, a minimal environment (PATH/TEMP/HOME/SYSTEMROOT),
  stdin/stdout pipes, and stderr captured for diagnostics.
- `capabilities` is a unique subset of `tools:read`, `args:read`.
- `timeoutMs` defaults to 1500; integer in `[50, 10000]`.
- `failMode` may only be `closed`; `open` is rejected. There is no fail-open
  plugin mode.
- `config` is a JSON object. `--plugin-config <file>` is an optional object
  `{ "<plugin-name>": { ... } }` shallow-merged over `manifest.config`; unknown
  names are rejected. **Never put secrets in plugin config** — the effective
  config is stored in evidence and shown to the plugin.

`manifestDigest = sha256(canonical(manifest))` and
`configDigest = sha256(canonical(effectiveConfig))` are recorded and
recomputed by verifiers.

## 5. Protocol (`trustgate.plugin/v1`, JSON-lines over stdin/stdout)

TrustGate → plugin (one JSON object per line):

```json
{"id": 1, "method": "evaluate", "params": {
  "apiVersion": 1, "hook": "tool.call",
  "policy": {"name": "…", "digest": "<sha256>"},
  "session": {"id": "<32 hex>"},
  "config": { },
  "tool": {"name": "contacts.read"},
  "arguments": { }
}}
```

Plugin → TrustGate: `{"id": 1, "result": { ... }}` or
`{"id": 1, "error": {"message": "…"}}`. Responses over 512 KiB, non-JSON lines,
missing ids, or unknown ids (ignored only if not pending) fail closed.

### Hook `tools.list`

Request adds `"tools": [...]` (full upstream tool objects) when `tools:read` is
granted; otherwise `"tools": []`. Result:

```json
{"blockedTools": ["filesystem.write"], "reason": "optional"}
```

- `blockedTools` is a string array; unknown names are ignored; duplicates are
  collapsed. Names are unioned across plugins and filtered from the response.
- Plugin quarantine runs **before** `exposeOnlyListed` filtering and before the
  built-in guard meta tool is appended; the meta tool is never quarantined.
- Recording: `evidence.plugins.toolsList[] = { seq, upstreamTools, ok, blocked,
  verdicts }` (`ok:false` records the failing plugin and error).
- Any failure/timeout/malformed result returns a JSON-RPC error
  `TRUSTGATE_ERROR` with `code: "PLUGIN_FAILED"`, `plugin`, `reason`; **no
  tools are listed**.

### Hook `tool.call`

Runs **after** the core six layers and the optional verified guard, and only
if the resulting base decision is **not** deny. (A base deny is preserved
unchanged; plugins are not invoked and their verdicts are recorded as `[]`.)
A plugin with `args:read` receives `arguments`; without it, `arguments` is
omitted. Result:

```json
{"decision": "allow" | "deny" | "approval_required", "reason": "optional"}
```

Missing `decision` means `allow`; any other value is a protocol failure. Every
plugin in manifest order is called; failures become a deny verdict with
`code: "PLUGIN_FAILED"`. Each verdict is recorded in the receipt:

```json
{"name": "mcp-audit-gate", "decision": "deny", "code": "PLUGIN_BLOCKED", "reason": "…"}
```

(`allow` → `code: null`; explicit deny → `PLUGIN_BLOCKED`; failure/timeout/
malformed → `PLUGIN_FAILED`; approval escalation → `APPROVAL_REQUIRED`.)
Reasons are truncated to 500 characters.

## 6. Composition (normative; `applyPluginVerdicts` in `src/engine.mjs`)

Given base decision `B` (already composed with guard) and verdicts `V`:

1. `B.decision === 'deny'` → `B` (plugins not invoked).
2. Any `v.decision === 'deny'` → deny / `PLUGIN_FAILED` if any deny is a
   failure else `PLUGIN_BLOCKED`, layer **7**, `pluginBlocked = first.name`.
3. Else any `v.decision === 'approval_required'` and `B.decision === 'allow'`:
   - compute `approvalId = apr_ + sha256(tool + "\n" + paramsFingerprint + "\n" +
     policyDigest)[0:24]`;
   - a valid, eligible, signed approval bound to that id → allow, approval used
     (and recorded in `approvalsUsed`), `pluginEscalated: true`;
   - otherwise `APPROVAL_REQUIRED` layer 5, `pluginEscalated: true`.
4. Otherwise `B`.

Core order: L1 kill → L2 catalog → L3 redline → L4 sequence → L5 approval →
L6 allow → guard → **L7 plugin**. Layers 1–6 and guard are unchanged; plugin
block/escalation codes are `PLUGIN_BLOCKED` / `PLUGIN_FAILED` / the existing
`APPROVAL_REQUIRED`. A plugin can never turn a deny into an allow, or an
approval into an allow without a valid signed approval.

## 7. Evidence and verification

When plugins are active, `evidence.plugins` is:

```json
{
  "format": "trustgate.plugins/v1",
  "plugins": [{
    "manifest": { }, "manifestDigest": "<sha256>", "entryDigest": "<sha256>",
    "config": { }, "configDigest": "<sha256>"
  }],
  "toolsList": [ { "seq": 1, "upstreamTools": 6, "ok": true, "blocked": ["…"], "verdicts": [ ] } ]
}
```

`evidence.plugins` is inside the Ed25519-signed evidence; `receipt.plugins`
is inside the hash-chained receipt. `tools/list` events are signed in evidence
but not hash-chained per event.

Verifier (`src/verify.mjs`, shared with the browser; `verifiers/verify.py`):

- recomputes `manifestDigest` / `configDigest`, validates manifest shape,
  entry digest equality, unique names, capability set, and `toolsList` shape;
- checks every receipt has one verdict per plugin in manifest order when the
  base decision (after core + guard) is not deny, and `[]` when it is deny;
- replays plugin **composition** from the recorded verdicts via
  `applyPluginVerdicts` and compares the final decision/code/layer/approval;
- does **not** re-execute plugin processes. The independent Python verifier
  does the same structural + recorded-composition replay. `checks.plugins` is
  `null` when unused, `true` when binding + composition verify, `false`
  otherwise; errors use `E_PLUGIN_*` / `E_PLUGINS_*` codes.

A malicious gateway could lie about a plugin verdict just as it could lie about
any core decision; signatures/keys and the verifier's recomputation of core
decisions are the trust anchor. To make plugin claims independently checkable,
ship a verifier for the plugin (e.g., audit evidence with its own attestation)
— TrustGate binds it but does not pretend to prove it.

## 8. Threat model / operational rules

- **Trust:** plugins are deployment-trusted. A malicious plugin already shares
  the authority to block calls and can read whatever its capabilities allow.
  Do not install third-party plugins without review; pin commit + manifest
  digest; use the minimal capability set.
- **Data exposure:** `args:read` exposes full tool arguments (including secrets)
  to the plugin process; prefer `tools:read`-only plugins when possible. Tool
  arguments are not passed when the base decision is deny.
- **Availability:** plugins on the critical path can block everything; timeouts
  are bounded and fail closed. `/health`-style liveness is out of scope; plugin
  failure is observable as `PLUGIN_FAILED` in receipts/logs.
- **Startup:** invalid manifest/entry digest/config aborts `wrap` before serving.
- **No shell:** `spawn(..., {shell:false})`; command args are literal; no URL or
  remote loader.
- **No result hook in v1:** plugins cannot rewrite tool results or responses.
- **No weakening:** by construction, only deny/escalate; base deny always wins.
- **Logging:** plugin stderr is captured (bounded) and not echoed to MCP stdout.

## 9. Compatibility and rollout

- New CLI flags: repeatable `--plugin <manifest.json>` and `--plugin-config
  <file>`; existing `wrap`, `verify`, `approve`, `pending`, `keygen`, `demo`
  flags unchanged.
- Without `--plugin`, evidence has no `plugins` field and behavior is unchanged
  (verifier adds `checks.plugins: null`).
- Version: TrustGate 0.5.0 (preview, unaudited). Plugin API v1 is experimental;
  breaking changes require a new `apiVersion` and a new format string.
- Reference SDK/plugins/conformance live in the separate
  [`trustgate-middleware`](https://github.com/jiangyilun666/trustgate-middleware)
  repository (`v0.1.0`), so plugin authors do not depend on TrustGate internals.

## 10. Acceptance criteria (covered by `test/plugin.test.mjs`)

1. Manifest validation rejects bad apiVersion, unknown capability, fail-open,
   path escape, malformed digest, duplicate names; bad entry digest fails startup.
2. `tools/list` quarantine filters the tool and records `toolsList`; no
   quarantine leaks; guard meta tool is appended after plugins.
3. Call deny → `PLUGIN_BLOCKED` layer 7, not forwarded, receipt records verdict;
   Node and Python verifiers accept and replay; `tools/list` + calls intact.
4. `approval_required` → `APPROVAL_REQUIRED` layer 5 with signed-approval flow;
   valid approval allows and is recorded; base redline deny skips plugins.
5. Timeout, crash, malformed result, and `tools/list` crash all fail closed
   (`PLUGIN_FAILED`; `tools/list` returns an error, no tools).
6. Capability enforcement: without `args:read` the plugin does not receive args.
7. Tampering with a recorded plugin verdict (and recomputing the receipt chain,
   removing the signature) is rejected by both verifiers.
8. No `--plugin`: existing 42-test suite behavior unchanged.

## 11. Open questions / future

- Plugin re-execution in a sandboxed verifier (`verify --run-plugins`) with
  pinned plugin artifacts; until then recorded-composition is the boundary.
- `result:read` / `result:redact` hook with a separate threat model.
- Plugin signature/trust store (manifest signing) integrated with release
  attestations.
- Structured `PLUGIN_BLOCKED` reason codes per plugin (currently free-form
  reason bounded to 500 chars).
