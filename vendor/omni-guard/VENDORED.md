# Vendored omni-guard kernel

- Source: `https://github.com/jiangyilun666/omni-guard`, commit `592b326` (0.4.0)
- Build: `omni-guard` TypeScript sources compiled with TypeScript 5.9 (`--module NodeNext --target ES2022 --strict --rewriteRelativeImportExtensions`, out dir `_dist`), then copied here as `.js` (no source changes). `VENDORED.md`, `verification-report.json` and `LICENSE` are copied from the source repository.
- Verification report pinned by `src/guard-attestation.mjs` / `verifiers/verify.py`: `omni-guard 0.4.0`, content digest `36bbdbb5f0cc85d16cf350def366d850b956ae711818369a132c06f8798c569f`.
- This is **bounded verification** of the declared omni-guard finite domain (policy 92,160 states, 12,592 approval sequences), not a universal proof. The Node/browser TrustGate verifier re-evaluates this vendored kernel for every guarded call; the Python verifier checks the binding/attestation and composes the recorded verdict (it does not re-execute JavaScript).
- `guard_evaluate` in `omni-guard-mcp` and TrustGate's `--guard-config` layer use the same `guard.js` code. The vendored `mcp.js` is not used by TrustGate; the canonical MCP server lives in the omni-guard repository.
