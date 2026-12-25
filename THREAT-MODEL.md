# TrustGate threat model (v0.1)

This is a working threat model for a reference implementation. It is not a security audit.

## Assets

1. **Tool execution** — side effects of MCP tools (files, network, money, messages).
2. **Policy integrity** — the rule set that decides what may run.
3. **Approval integrity** — who approved which exact arguments, and whether an approval can be reused.
4. **Evidence / audit integrity** — receipts, hash chain, evidence bundle, audit log, signatures.
5. **Sensitive arguments** — the contents of tool calls (evidence contains them in v0.1).

## Adversaries and mitigations

| # | Adversary / attack | Mitigation in v0.1 | Residual risk |
| --- | --- | --- | --- |
| A1 | Malicious or poisoned MCP tool wants to exfiltrate / destroy | L2 catalog allowlist, L3 red lines on args (paths, commands, URLs), L4 read→egress sequence block, L5 approvals for high-risk tools. Denied / pending calls are **never forwarded**. | Policy gaps; response-side abuse (output not inspected); bypass via A6. |
| A2 | Prompt-injected agent tries risky calls | Same as A1. Unknown tools fail closed (`TOOL_NOT_ALLOWED`). | A convincing allowed call (e.g. writing a benign-looking file) can still be dangerous; the policy is the boundary. |
| A3 | TOCTOU: approve one thing, execute another | Approvals bind `sha256(tool + "\n" + paramsFingerprint + "\n" + policyDigest)`; one byte change → new fingerprint → new approval id; old approval cannot be reused. | If the policy / args serialization is ambiguous (e.g. semantically equal but byte-different JSON), results may differ from what a human expects. Review the exact arguments shown to the approver. |
| A4 | Forged / replayed / expired approval | Approvals are Ed25519-signed by keys listed **inside the policy snapshot** (covered by `policyDigest`); expiry and `issuedAt > now` are enforced; only the last eligible record wins. | Compromised approver key. An approval is **reusable** for identical `(tool, args, policyDigest)` until expiry (not single-use; no consumed flag in v0.1) — use short TTL / dedicated approver key if that matters. |
| A5 | Tampered audit log or evidence | Audit: hash-chained + masked. Evidence: hash-chained receipts, policy snapshot digest, Ed25519 signature. Verifier recomputes everything (chain, fingerprints, approvals, decisions, counts). 7 tamper cases are rejected by both Node and Python verifiers in the demo. | Without a **pinned** public key, an attacker who replaces both evidence and key can produce a self-consistent bundle: verifier warns; always pin `--public-key`. Deleting a suffix of the log is not detectable without an external anchor of `chainHead` / signature. |
| A6 | Agent bypasses TrustGate and talks to the server directly | Out of scope: the gateway can only police its own stdio channel. | Operator must make TrustGate the only route. There is no enforcement of that from inside the gateway. |
| A7 | Compromised gateway process (same user) | Nothing inside TrustGate defends the host from code running with the same privileges. | Use OS-level isolation; the gateway is not a sandbox. |
| A8 | Stolen issuer key | Evidence can be forged. | Key is a trust root. Demo keys in this repo are **not secrets** and must not be used in production; use HSM/KMS. |
| A9 | Replay / substitution of an old evidence bundle | Signature + chain + timestamps allow detecting edits; a full old bundle can be replayed as "the latest". | Bind `chainHead` / session id to an external anchor or timestamp if freshness matters (not implemented in v0.1). |
| A10 | Malicious server returns misleading results | Not addressed. TrustGate is a gate for outgoing calls; it does not validate responses or content. | Add output policy / DLP upstream. |
| A11 | DoS / resource exhaustion via large arguments | No size limits in v0.1. | Body size caps, rate limits, quotas are roadmap. |
| A12 | Privacy leak through evidence | `evidence.json` contains raw arguments; `audit.jsonl` is masked by key names. | Treat evidence as sensitive; masking by key name can miss unusual shapes; integrity-only mode not implemented. |
| A13 | Policy tampering at rest | Policy is embedded in evidence and hashed; operators must protect the live policy file. | Policy hot-reload / signatures on policy files are roadmap. |
| A14 | Policy drift: real server tool names / arguments / versions change; operator wraps a real server with a policy written for different tool names (e.g. the synthetic demo policy) | Catalog keys are exact MCP tool names; unlisted tools are hidden by `tools/list` (`exposeOnlyListed !== false`) and calls fail closed with `TOOL_NOT_ALLOWED`; `exposeOnlyListed: false` does not relax L2. Template for the official filesystem server + real-client validation in `demo/real-filesystem/`. | Operator must write/review the policy from the server's `tools/list` and update it on upgrades. A new server tool stays unavailable until listed (availability, not bypass). Array arguments (e.g. `read_multiple_files.paths`) need their own `regex` rule; a rule on `path` does not cover `paths`/`source`/`destination`. |

## Non-goals (explicit)

- Not a sandbox, VM, container, or OS-level enforcement mechanism.
- Not a prompt-injection detector, content filter, or DLP for tool results.
- Not a package / supply-chain scanner — use `agent-supply` before installation.
- Not a formal proof system; replay is deterministic re-execution of the same evaluation algorithm.
- Not multi-tenant; not a network service in v0.1 (stdio only).
- Not audited, not certified, not a standard.

## Trust roots & verification advice

1. **Pin the issuer key** when verifying (`--public-key keys/issuer.pub.json`); never rely on the key embedded in
   the bundle for trust decisions.
2. Protect the issuer and approver private keys; demo keys in `keys/` are committed on purpose for the
   reproducible demo and are not secrets.
3. Treat `evidence.json` as sensitive; share only what is needed.
4. Keep the policy file reviewed and version-controlled; the policy snapshot in evidence is only trustworthy if the
   pinned issuer key signed it.
5. Anchor `chainHead` or the whole bundle externally (ticket, git commit, transparency log) if you need to detect
   suffix truncation of an unsigned/old bundle.

## Verified guard layer (0.4.0)

- Assets: the integrity of the guard binding/attestation and the correctness of the composed decision.
- Trusted computing base: TrustGate's gateway/engine, the vendored omni-guard 0.5.0 kernel (commit pinned in `vendor/omni-guard/VENDORED.md`), the pinned verification report digest, and the issuer key for evidence signatures.
- What the guard layer adds: an independent deny-by-default/redline/approval-escalation decision over the same call arguments. It can only block or escalate relative to TrustGate's six layers; it cannot raise `allow` from a base deny.
- Limits: `--guard` derives the guard config from policy (verified by `E_GUARD_POLICY_DRIFT`); explicit `--guard-config` remains an independent input. **Shared tag-taint (omni-guard 0.5.0):** policy tags are copied to `ActionDef.tags`, `policy.sequence` is re-expressed as guard tag rules, and TrustGate's session taints are passed via `TaintTracker.setSessionLabels`; guard re-evaluates L4 tag taint with the same sequence engine, while **value-taint is still not fed** (the guard's value tracker is empty) and TrustGate's base L4 remains authoritative (guard can only tighten). Guard evaluation is pure and does not execute tools. Python re-evaluates the pure decision path (including session-label tag rules) via an independent implementation pinned by 72 conformance vectors; guard approval state, audit, MCP server and value-taint are not replayed. Guard sequences with custom tag rules/session labels are test-covered, not part of omni-guard's symbolic model. Bounded verification is not a proof for arbitrary guard configs or MCP servers; guard mode requires a local vendored kernel and is not a remote attestation of another process.
- Failure handling: missing/invalid attestation or guard config fails closed at gateway startup; replay mismatches fail verification; guard errors during a call are reported as `TRUSTGATE_ERROR` (E_EVALUATE) without forwarding.
- MCP meta tool `trustgate_guard_attestation`: only listed/answered when guard is active; read-only, gateway-local, not forwarded, no audit/evidence record, exposes only version/source/digests/counts/scope (no config/policy raw, no secrets). It intentionally bypasses the policy/approval pipeline; it cannot change state. When guard is inactive the name is an ordinary unknown tool (L2 fail-closed).

## External plugins (0.5.0)

- Trust boundary: an installed plugin is **deployment trust**, same as a local policy file or the wrapped server command; it is not a sandbox. A malicious plugin can block everything and read whatever its capabilities expose (`tools:read`, and full arguments including secrets with `args:read`). Review plugins; pin manifest/entry digests; grant the minimal capability set.
- Fail-closed controls: manifest/entryDigest validation at startup; no shell; minimal env; per-call timeout (50–10000 ms, default 1500); 512 KiB response cap; stdin/stdout only; any spawn error/timeout/crash/malformed output/decision → `PLUGIN_FAILED`; `tools/list` failure returns an error with no tools; `failMode: "open"` rejected.
- Monotonicity: plugins run only after base (core + guard) and cannot override deny; base deny skips plugin invocation and records `plugins: []`; plugin escalation requires a valid signed approval bound to args+policy; layer 7 `PLUGIN_BLOCKED`/`PLUGIN_FAILED`.
- Evidence/replay: manifest and effective config digests + all verdicts + toolsList events are signed; receipts are hash-chained. Verifiers recompute digests and replay the **recorded verdict composition**, but do not re-execute external plugins — a compromised gateway can lie about plugin output just as it can lie about core decisions; the signing key and core replay are the trust anchor. For independently verifiable claims ship plugin-side attestations.
- Privacy: effective config and plugin verdict reasons enter evidence; never put secrets in plugin config. `args:read` exposes full arguments to the plugin; arguments are not passed on base deny. No result-content hook in v1, so plugins cannot rewrite tool results.
- Availability: plugins sit on the critical path; failure is fail-closed (denial / tools/list error). No hot reload, no remote plugins, max 8 plugins.
