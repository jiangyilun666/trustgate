# TrustGate Protocol — v0.1 (draft specification)

Status: **draft / reference implementation**, not a standard, not audited, may change before 1.0.
This document is the normative companion to the code. Where code and spec differ, the code + tests are the
current truth; please open an issue.

## 1. Scope

TrustGate sits between an MCP **client** and an MCP **server** on a stdio transport and:

1. filters `tools/list` to the policy catalog;
2. decides every `tools/call` before it is forwarded (fixed order, first hit wins);
3. never forwards a call that is denied or waiting for approval;
4. records a hash-chained receipt for every call and, with an issuer key, a signed evidence bundle;
5. supports signed human approvals bound to the exact call arguments;
6. provides a deterministic verifier that replays every decision from the evidence.

Transport in v0.1: newline-delimited JSON-RPC 2.0 over stdin/stdout (**stdio only**). Streamable HTTP and SSE are
out of scope. Other MCP surfaces (`resources/*`, `prompts/*`, `initialize`, notifications) are forwarded
unmodified; only `tools/list` and `tools/call` are policed.

**Catalog keys are the wrapped server's exact MCP tool names.** `policy.tools` is not a normalized or renamed
namespace: the official filesystem server's tools are `read_file`, `write_file`, `read_multiple_files`, …, not
`filesystem.read`. A tool whose name is absent from `policy.tools` is hidden from `tools/list` (when
`exposeOnlyListed !== false`) and any direct `tools/call` for it is denied with `TOOL_NOT_ALLOWED` at L2
(fail-closed). `exposeOnlyListed: false` only stops the hiding — the L2 denial stays. Tool names, argument names
and the number of tools differ between server implementations and versions; policies must be written from the
server's own `tools/list` (see `policies/filesystem-official.json` and `demo/real-filesystem/`).

## 2. Wire behaviour (gateway)

`trustgate wrap --policy <file> [options] -- <server command...>`

- For every client message with `method == "tools/list"`: forward; when the matching response arrives and
  `policy.exposeOnlyListed !== false`, keep only `result.tools[]` whose `name` is a key of `policy.tools`.
- For every client message with `method == "tools/call"`:
  - `tool = params.name`, `args = params.arguments ?? {}`.
  - compute `paramsFingerprint = sha256(canonical(args))` (see §3).
  - evaluate §4 with the session state (taints, current kill switch, current approval ledger, `now`).
  - record a receipt (§6) and an audit line (§7) and update the evidence snapshot.
  - if decision is `allow`: forward the **original** request line to the server.
  - otherwise: do **not** forward; reply to the client with a JSON-RPC error:
    `{"jsonrpc":"2.0","id":<id>,"error":{"code":-32050,"message":"<CODE>","data":{"gateway":"trustgate","code":"<CODE>","decision":"...","layer":N,"reason":"...","tool":"...","paramsFingerprint":"...","policyDigest":"...","approvalId?":"apr_...","requestId?":"apr_...","hint?":"..."}}}`
    (`approvalId` / `requestId` are present when the decision is `approval_required`).
  - `approval_required` adds a request to the pending ledger (deduplicated by `approvalId`).
- Other messages are forwarded verbatim in both directions. Malformed server lines are forwarded as-is.
- Errors while evaluating a call are answered with JSON-RPC `-32051` `TRUSTGATE_ERROR` and never forwarded
  (fail closed).
- A gateway process is one session: `audit` and `evidence` files are overwritten at start; `approvals` and
  `pending` ledgers persist (append-only).
- Kill switch: the file named by `--kill-file` (or `policy.killSwitch.file`) is tested before every call (and
  recorded per call as `killSwitch: true|false`).

## 3. Canonical JSON v1

`canonical(value)` (used for fingerprints, digests, signing payloads):

- objects: keys sorted by UTF-16 code units; no whitespace; keys with `undefined` values omitted;
- arrays: order preserved;
- strings: JSON escaping, non-ASCII emitted as UTF-8 (no `\u` escaping of non-ASCII);
- integers: plain decimal (`-0` → `0`); floats: ECMAScript `Number::toString` in JS. **Cross-language
  verification is guaranteed for integers only**; the Python verifier rejects floats. Avoid floats in signed data.
- `NaN`, `Infinity`, functions, symbols, bigints: error.

Implementations: `src/canonical.mjs`, `verifiers/verify.py::canonical`.

## 4. Evaluation (fixed order, first hit wins)

Inputs: `policy`, `tool`, `args`, `paramsFingerprint`, `policyDigest`, session `taints` (set of strings), current
`killSwitch` (boolean), eligible approvals, `now` (Unix seconds).

| layer | condition | decision | code |
| --- | --- | --- | --- |
| L1 | `killSwitch === true` | deny | `E_STOP` |
| L2 | `tool` not a key of `policy.tools` | deny | `TOOL_NOT_ALLOWED` |
| L3 | any `tools[tool].deny[]` rule matches | deny | `RED_LINE_DENIED` |
| L4 | any `policy.sequence[]` rule: `after ∩ taints ≠ ∅` and `denyTags ∩ tags(tool) ≠ ∅` | deny | rule `code` (default `SEC_SEQUENCE_BLOCKED`) |
| L5 | tool requires approval and no eligible valid approval | `approval_required` | `APPROVAL_REQUIRED` |
| L5 | eligible approval exists but fails verification | deny | `APPROVAL_INVALID` / `APPROVAL_EXPIRED` / `APPROVAL_UNKNOWN_APPROVER` / `APPR_PARAMS_CHANGED` |
| L6 | otherwise | allow | `ALLOW` |

**Deny rules** (`tools[tool].deny[]`): `{ "arg": "path", "glob"|"regex"|"equals": ... }` exactly one matcher.
`arg` is a dotted path into `args` (arrays use numeric indices). The matched value is stringified (strings used
as-is, other values canonicalized).

- `glob`: path glob after lexical normalization: `\` → `/`, `.`/`..` folded, leading `~` preserved.
  `**` matches any characters (incl. `/`), `**/` matches zero or more directories, `*` matches any characters
  except `/`, `?` one character except `/`. Anchored at both ends.
- `regex`: JavaScript RegExp syntax (searched anywhere). Rules should stay within the common subset shared with
  Python `re` (used by the Python verifier).
- `equals`: strict equality.

**Array-valued arguments** (e.g. official `read_multiple_files.paths`) are canonicalized to JSON text and matched
as that text. Use `regex` for arrays (`"arg": "paths", "regex": "\\\\.ssh|..."`); a `glob` is a path matcher and
is not a reliable fit for a JSON array. `glob` on a single string argument is normalized as described above.

**Approval requirement**: a tool requires approval if `approval === "required"`, or if `approval` is absent and
`risk !== "low"` (omitted `risk` is treated as `"high"`, fail closed). `approval: "auto"` opts out explicitly.
Default `risk` is `"high"`.

**Taints**: after an `allow` decision, `taints ∪= tools[tool].tags`. Denied / approval-required calls never add
taints. Taints live for the gateway session.

### 4.1 Approvals

- `approvalId = "apr_" + sha256(tool + "\n" + paramsFingerprint + "\n" + policyDigest)[:24]` (hex).
- An approval record:

```json
{
  "approvalId": "apr_…", "tool": "filesystem.write", "paramsFingerprint": "…",
  "policyDigest": "…", "approver": "operator",
  "issuedAt": "2026-12-20T08:11:44.133Z", "expiresAt": "2026-12-20T08:21:44.133Z",
  "signature": "<base64url Ed25519 over canonical({approvalId,tool,paramsFingerprint,policyDigest,approver,issuedAt,expiresAt})>"
}
```

- Trust: `policy.approvals.approvers[] = { name, publicKey }` — the approver list is part of the policy snapshot
  and therefore covered by `policyDigest` and the evidence signature.
- Eligibility at evaluation time `now`: the record's `issuedAt <= now` and `now <= expiresAt`; signature valid;
  approver known; record fields equal the call's `tool` / `paramsFingerprint` / `policyDigest`.
  Records issued after the call are invisible to it — this is what makes replay deterministic when the ledger
  grows between calls.
- Ledger is append-only JSONL; **the last eligible record** for an `approvalId` wins (re-approval after expiry).
- An approval is **reusable while valid**: once eligible, it authorizes any number of calls with the same
  `(tool, args, policyDigest)` until `expiresAt`. It is **not single-use** in v0.1 (there is no consumed flag).
  Use a short TTL and/or a dedicated approver key if you need tighter limits.
- The gateway re-reads the approvals ledger before every call.
- CLI `approve` signs with the approver's private key and appends the record (no approval is ever auto-created).

## 5. Fingerprints and digests

- `paramsFingerprint = sha256(canonical(arguments))`
- `policyDigest = sha256(canonical(policy.raw))`
- `receipt.hash = sha256(canonical(receipt without "hash"))`; first receipt `prevHash = "0"*64`; `chainHead` =
  last receipt hash.
- `evidence.signature.value = Ed25519(canonical(evidence without "signature"))` using the issuer key; raw
  32-byte public key is base64url in `signature.publicKey`; `keyId = "sha256:" + sha256(rawPublicKey)`.

## 6. Evidence bundle — `trustgate.evidence/v1`

```jsonc
{
  "format": "trustgate.evidence/v1",
  "version": 1,
  "issuer": "Aether_J (demo issuer)",
  "sessionId": "<32 hex>",
  "startedAt": "<ISO-8601>",
  "policy": { "name": "trustgate/agent-default", "digest": "<64 hex>", "raw": { /* validated policy */ } },
  "calls": [ { "seq": 1, "ts": "<ISO>", "tool": "…", "arguments": { }, "paramsFingerprint": "…", "killSwitch": false } ],
  "receipts": [ {
      "seq": 1, "ts": "…", "tool": "…", "paramsFingerprint": "…",
      "decision": "allow|deny|approval_required", "code": "ALLOW", "layer": 6, "reason": "…",
      "approvalId": null,          // set ONLY when an approval was actually used by an allow
      "requestId": null,           // set when an approvalId was requested / required
      "approver": null,            // set when an approval was used
      "policyDigest": "…", "prevHash": "…", "hash": "…"
  } ],
  "approvalsUsed": [ /* full approval records that were used */ ],
  "counts": { "calls": 11, "allow": 3, "deny": 6, "approvalRequired": 2 },
  "chainHead": "<last receipt hash>",
  "signature": { "alg": "Ed25519", "keyId": "sha256:…", "publicKey": "<b64url raw>", "value": "<b64url>", "signedAt": "<ISO>" }
}
```

`counts.allow + counts.deny + counts.approvalRequired == counts.calls`; `approval_required` counts as neither
allow nor deny.

## 7. Audit log (masked)

`--audit` is JSONL, one line per call, append-only, hash-chained independently of the evidence chain:

```json
{ "seq": 1, "ts": "…", "tool": "…", "arguments": { /* masked */ }, "paramsFingerprint": "…",
  "decision": "…", "code": "…", "layer": 6, "reason": "…", "approvalId": null, "requestId": null,
  "policyDigest": "…", "prevHash": "<audit chain>", "hash": "<sha256(canonical(entry without hash))>" }
```

Masking is key-based (`policy.audit.maskKeys` ∪ default: password, passwd, secret, token, apikey, api_key,
authorization, cookie, set-cookie, credential(s), privatekey, private_key, access_token, refresh_token,
session_token, x-api-key; case-insensitive substring match; value replaced by `"[REDACTED]"`).

`demo/out/audit.jsonl` is masked; `demo/out/evidence.json` is not (it holds raw arguments for replay). Treat the
evidence as sensitive. An integrity-only (redacted) evidence mode is not implemented in v0.1.

## 8. Verification algorithm

`verifyEvidence(bundle, { publicKey?, requireSignature = true })`:

1. **format**: `format == "trustgate.evidence/v1"` and `version == 1`
2. **policyDigest**: `sha256(canonical(bundle.policy.raw)) == bundle.policy.digest` (and policy shape basic checks)
3. **signature** (node + browser; and the Python verifier): if present, `publicKey` = pinned key or
   `signature.publicKey`. If a pinned key is given and differs → `E_KEY_MISMATCH`. Verify Ed25519 over
   `canonical(bundle without signature)` → otherwise `E_SIGNATURE`. Absent signature → `E_UNSIGNED` unless
   `requireSignature === false`.
4. **chain**: each receipt `prevHash` equals previous hash (genesis `"0"*64`), `hash` recomputes;
   `chainHead` equals last hash. Errors: `E_CHAIN`, `E_HASH`, `E_CHAIN_HEAD`.
5. **fingerprints**: `sha256(canonical(call.arguments ?? {}))` equals call + receipt `paramsFingerprint`;
   receipt `seq`/`tool`/`policyDigest` align with the call. Errors: `E_CANONICAL`, `E_FINGERPRINT`,
   `E_CALL_RECEIPT`; length mismatch → `E_COUNT`.
6. **approvals**: every `approvalsUsed[]` record verifies against the policy approver list at the time of the
   receipt that used it; every receipt with a non-null `approvalId` has its record present. Errors: approval
   codes, `E_APPROVAL_MISSING`.
7. **replay**: starting from `taints = []`, for each call in order evaluate §4 with
   `nowUnix = Date.parse(receipt.ts)/1000`, `approvals = approvalsUsed`, `killSwitch = call.killSwitch`,
   and compare `decision`, `code`, `layer`, `approvalId`, `requestId`. Errors: `E_REPLAY`, `E_REPLAY_ERROR`.
8. **counts**: `bundle.counts` equals the counts derived from receipts → else `E_COUNTS`.

`ok = (errors.length === 0)`. The verifier never contacts the gateway and never executes audited tools.

## 9. Known limitations (v0.1)

- stdio only; one gateway process = one session (no persistence/resume).
- `tools/list` filtering hides tools from the agent, but an agent that knows a tool name can still call it — the
  L2 check denies it (and records the attempt).
- Response content is **not** inspected (no DLP / no output filtering); only outgoing call arguments are policed.
- No rate limiting, quotas, multi-tenant separation, or policy hot-reload (policy is read once at start).
- Replay re-executes the same evaluation algorithm; it is not a formal proof and does not protect against bugs in
  the algorithm, the verifier, WebCrypto, or the Node runtime.
- Evidence contains raw arguments (see §7).
- Approvals are reusable for identical `(tool, args, policyDigest)` until they expire; no single-use consumption
  marker exists in v0.1.
- Policies are per-server and per-version: catalog keys must equal the server's actual tool names. A mismatched
  catalog fails closed for every unlisted tool (`TOOL_NOT_ALLOWED`); `exposeOnlyListed: false` does **not** relax
  the L2 check. Templates exist for the synthetic demo and the official filesystem server; other servers need a
  policy written from their `tools/list`. A newly added server tool stays hidden until the catalog is updated.
- `deny` rules match one argument at a time. Array arguments are matched against canonical JSON text, so use
  `regex` there; a rule on `path` does not automatically inspect `paths`/`source`/`destination` — list each
  argument explicitly.
- §5/§6/§7 formats may change before 1.0.

## 10. Verified guard binding (0.4.0)

`trustgate wrap --policy <file> --guard` enables the omni-guard 0.5.0 layer and **derives** its config deterministically from the policy snapshot (`deriveGuardConfig` in `src/guard-policy.mjs`; Python mirror `derive_guard_config` in `verifiers/guard_eval.py`): every `policy.tools[tool]` becomes a guard action (`risk=low` → low/reversible; anything else → high/irreversible; type/egress/destructive inferred from `tags` and tool name; the policy's tags are copied to `ActionDef.tags`); `policy.sequence` rules (`after`/`denyTags`) are re-expressed as guard sequence rules `{labels: after, appliesTo: {tags: denyTags}}`; `policy.guard.allowedRoots` supplies lexical roots; `policy.guard.actions[tool]` may override `type`/`riskLevel`/`reversibility`/`egress`/`destructive`; `policy.guard` may also carry `egressEnabled`, `permissions`, `connectedServices`, `eStop`, `rules`. Guard auto-approval rules are not derived from TrustGate policy. Guard's value-taint tracker is not fed; TrustGate passes its current tag taints to `TaintTracker.setSessionLabels` so the derived tag rules re-evaluate L4 semantics. `--guard-config <file>` remains supported as an explicit independent config (`source=file`). `--guard` and `--guard-config` are mutually exclusive.

For every `tools/call`, TrustGate evaluates its six layers, then `guard.evaluate(tool, arguments)` with the vendored omni-guard kernel. Guard evaluation uses a clock pinned to the receipt timestamp (gateway and replay), so time-based guard rules reproduce exactly. Composition (normative; `applyGuardVerdict` in `src/engine.mjs`):

1. base `deny` → final (earlier layer wins);
2. guard `block` → `deny` / `GUARD_BLOCKED` / layer 3;
3. guard `approve|confirm` over a base `allow` → `approval_required` (`APPROVAL_REQUIRED`, layer 5, approvalId = `apr_` + first 24 hex of sha256(tool + "\n" + paramsFingerprint + "\n" + policyDigest)) unless a valid signed approval for that ID exists, in which case `allow` with that approval recorded as used;
4. otherwise base decision.

When guard is active, `evidence.guard` is `{format:"omni-guard.binding/v1", version, source:"policy"|"file", config, configDigest, attestation:{contentDigest,bounded,overallOk}}`; `receipt.guard` is `{verdict, code, redline, sequence}` computed from the guard decision and covered by the receipt hash and signature. `configDigest = sha256(canonical(config))`. Attestation version/digest must equal the pinned value in `src/guard-attestation.mjs` (matching `vendor/omni-guard/verification-report.json`). For `source=policy`, verifiers re-derive `config` from `bundle.policy.raw` and reject any mismatch (`E_GUARD_POLICY_DRIFT`). Without a guard flag, evidence and decisions are unchanged (no `guard` field).

**MCP meta tool (when guard is active).** `tools/list` responses are filtered as before and then extended with exactly one gateway-owned read-only tool `trustgate_guard_attestation` (`{name, description, inputSchema}`); it is present only when guard is active and must not be forwarded. A `tools/call` for this name is answered locally with `{format:"trustgate.guard_attestation/v1", guardVersion, source, configDigest, verification:{contentDigest,bounded,overallOk,checkedStates,policyProperties,sequenceProperties,mutants,approvalInvariants,approvalSequences,negativeControls,scope}}` (the pinned attestation values); it does not enter the policy pipeline, is never forwarded to the upstream MCP server, is not written to audit/evidence and is not counted in `counts.calls`. When guard is inactive the tool is not listed and a direct call is an unknown tool (L2 `TOOL_NOT_ALLOWED`). It exposes no policy raw data or secrets (only digests/counts/scope).

Node and browser verifiers re-evaluate the vendored guard kernel per call (with session labels = TrustGate taints); the independent Python verifier (`verifiers/guard_eval.py`) re-implements the same pure `evaluate` decision path and re-evaluates every call too (same session labels); all three require the recomputed summary to equal `receipt.guard`, then replay `applyGuardVerdict` and compare the final decision. Conformance is pinned by `verifiers/guard-vectors.json` (72 cases generated from the vendored kernel; both implementations checked). The Python evaluator covers the pure decision path only: not guard approval state, audit/preview, the MCP server, or the value-taint tracker (TrustGate never feeds guard handler results, so that tracker is empty; the **tag** taint is shared and re-evaluated as above, while TrustGate's L4 evaluation remains the base authority). Guard sequences with custom tag rules and session labels are test-covered, not modeled symbolically. The formal guarantee remains omni-guard's bounded verification over its declared finite domain — not a universal proof about arbitrary MCP servers, policies, or guard configs.

## 11. External plugin layer (0.5.0)

`trustgate wrap --plugin <manifest.json>` (repeatable, max 8) enables out-of-process security plugins speaking `trustgate.plugins/v1`; `--plugin-config <file>` shallow-merges per-plugin config overrides. Design/threat model: `RFC-0001-pluggable-middleware.md`. Without `--plugin`, evidence and decisions are unchanged (verifier adds `checks.plugins: null`).

Each plugin has a manifest (`apiVersion:1`, `name`, `version`, `entry`, `entryDigest`, `command` argv array, `capabilities` subset of `tools:read`/`args:read`, optional `timeoutMs` 50–10000 default 1500, optional `failMode` which may only be `closed`, optional `config`). Startup verifies manifest shape, entry path inside the manifest directory, and `entryDigest = sha256(entry bytes)`; any violation aborts `wrap` before serving. The plugin is spawned without a shell with `cwd = manifest dir`, minimal env, JSON-lines stdin/stdout, stderr captured; responses over 512 KiB or malformed output are failures.

Hooks (v1):

- `tools.list` params include `tools` only when `tools:read` is granted; result `{blockedTools:[string], reason?}`. Blocked names are unioned across plugins and filtered from the response **before** `exposeOnlyListed` filtering and before the guard meta tool is appended. A plugin failure/timeout/malformed result returns a JSON-RPC `TRUSTGATE_ERROR` with `code: "PLUGIN_FAILED"` and lists no tools. Evidence records `plugins.toolsList[] = {seq, upstreamTools, ok, blocked, verdicts}`.
- `tool.call` runs only when the base decision (core L1–L6 + optional guard) is not deny; params include `tool.name`, `arguments` only with `args:read`, policy `{name,digest}`, session id, effective config. Result `{decision?: "allow"|"deny"|"approval_required", reason?}` (missing = allow). Every plugin is called in manifest order; failures become deny verdicts with code `PLUGIN_FAILED`.

Composition (`applyPluginVerdicts` in `src/engine.mjs`): base deny wins unchanged (plugins not invoked; `receipt.plugins = []`); any deny → deny layer **7** (`PLUGIN_BLOCKED`, or `PLUGIN_FAILED` if any deny is a failure), `pluginBlocked` = first denying plugin; any `approval_required` over base allow → `APPROVAL_REQUIRED` layer 5 unless a valid signed approval for `apr_` + first 24 hex of sha256(tool\n+fingerprint\n+policyDigest) exists, in which case allow with approval used (`pluginEscalated: true`); otherwise base. Reason truncated to 500 chars.

Evidence when active: `evidence.plugins = {format:"trustgate.plugins/v1", plugins:[{manifest, manifestDigest, entryDigest, config, configDigest}], toolsList:[...]}` (inside the signature); each receipt has `plugins: [{name, decision, code, reason?}]` in manifest order (inside the hash chain). `manifestDigest = sha256(canonical(manifest))`, `configDigest = sha256(canonical(effectiveConfig))`. Verifiers recompute both digests, validate manifest/verdict shape/order, and replay composition from recorded verdicts; they do **not** re-execute plugin processes. Plugin truth is deployment trust (like a policy file); for independently checkable claims ship plugin-specific evidence. `checks.plugins` is `null` when unused, `true` when binding + recorded composition verify; errors use `E_PLUGIN_*` / `E_PLUGINS_*`.
