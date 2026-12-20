# Changelog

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
