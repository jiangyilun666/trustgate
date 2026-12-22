## 0.2.0 — 2026-12-22

- **Verified guard layer (`--guard-config`)**: optional fail-closed omni-guard 0.4.0 layer over `tools/call`. Guard can block (`GUARD_BLOCKED`, layer 3), escalate a base allow to `APPROVAL_REQUIRED` (honouring a valid signed approval), or leave the base decision unchanged; base deny always wins. `evidence.guard` binds the guard config digest and the pinned bounded-verification attestation (`contentDigest 36bbdbb5…`); `receipt.guard` is hash-chained and signed. Node/browser verifier re-executes the vendored guard kernel; Python checks the binding/attestation and composes the recorded verdict (documented limit).
- **Vendored kernel**: compiled omni-guard 0.4.0 kernel under `vendor/omni-guard/` (source commit `d8ac5c7`, license Apache-2.0, provenance in `VENDORED.md`), pinned in `src/guard-attestation.mjs`.
- **Demo**: `demo/run-demo.mjs` now runs with `policies/verified-agent.guard.json`; the 11 demo decisions are unchanged, evidence gains guard verdicts, and both Node and Python verify the new fields. New `test/guard.test.mjs` covers normal layer, guard-only veto, escalation + approval, tamper rejection and Python agreement.
- **Docs**: README verified-guard section & limits, SPEC §15, THREAT-MODEL guard section, site rebuild (browser verifier re-evaluates the guard kernel too; `_site` includes vendor modules).
- Tests: 24 → 27; version 0.2.0. **Honest limit unchanged**: omni-guard's verification is bounded over its declared finite domain, not a universal proof; Python does not re-execute the JS kernel.

# Changelog

## Unreleased — real-client validation & real-tool policies

- **Real MCP client validation** (`demo/real-filesystem/`): standard stdio MCP client → `trustgate wrap` → official
  `@modelcontextprotocol/server-filesystem` (real disk I/O). Reproduced against 2.5.0 (18 tools) and 0.2.0
  (9 tools). Real calls: `read_file(README.md)` allowed with real content; `read_file(.ssh/id_rsa)` and
  `read_multiple_files([README.md, .ssh/id_rsa])` denied at L3 with gateway JSON-RPC `-32050` (not forwarded).
  Node + independent Python verifiers: `VERIFIED — 3/3 decisions reproduced`. Artifacts committed under
  `demo/real-filesystem/out/`; the `.ssh` key is a throw-away decoy and no local absolute path is recorded.
- **Real-tool policy template**: `policies/filesystem-official.json` keyed by the official server's real tool names
  (`read_file`, `write_file`, `read_multiple_files`, …; 0.2.0's 9 + 2.5.0's 18), with path red lines, array-argument
  `regex` rules and approvals for write/delete tools.
- **Docs**: README "第一个坑" callout + real-client section + working real-server config example; SPEC notes that
  catalog keys are exact MCP tool names, array-argument matching, and per-version policy drift; THREAT-MODEL A14;
  ARTICLE / LAUNCH / demo site updated; `test/policies.test.mjs` added (24 tests total).
- No changes to the TrustGate runtime (`src/`, `bin/`).

## 0.1.0 — 2026-12-20 (first public draft)

- **Gateway**: stdio MCP proxy (`trustgate wrap`) — `tools/list` filtering, `tools/call` decisions, denied/pending
  calls never forwarded, JSON-RPC `-32050` denials with structured `data`.
- **Policy engine**: fixed-order six-layer evaluation (kill switch → catalog → arg red lines (glob/regex/equals) →
  cross-call taint/sequence → signed approvals bound to exact arguments → allow); fail-closed defaults.
- **Approvals**: Ed25519-signed records bound to `(tool, paramsFingerprint, policyDigest, approver, issuedAt,
  expiresAt)`; append-only ledger, last eligible record wins, issue-time visibility for deterministic replay;
  CLI `approve` / `pending`.
- **Evidence**: `trustgate.evidence/v1` — policy snapshot, calls (full args), receipt hash chain, approvals used,
  counts, Ed25519 signature; masked hash-chained audit log.
- **Verifiers**: Node (`src/verify.mjs`, shared with the browser), independent Python stdlib verifier
  (`verifiers/verify.py`), and in-browser verification on the demo page.
- **Replay**: verifier re-evaluates every decision from the policy snapshot + calls + approvals and compares
  `decision / code / layer / approvalId / requestId`; 7 documented tamper cases rejected by both verifiers.
- **Demo**: synthetic MCP server (all tools simulated), scripted 11-call session, committed artifacts,
  tamper report, and a static site with live replay + in-browser tamper testing.
- **Tests**: 18 tests (engine unit tests, gateway end-to-end, cross-verifier replay/tamper).
- **Docs**: README, SPEC, THREAT-MODEL, ARTICLE, LAUNCH.

Known limitations are listed in SPEC.md §9 and the README "诚实边界" section. This is a reference implementation,
not audited, not production-ready.
