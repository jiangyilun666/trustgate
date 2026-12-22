// Pinned expectation for the vendored omni-guard kernel. The verifier does not
// trust a digest supplied by the evidence bundle: it compares the bundle's
// guard attestation with this pin, which must match
// vendor/omni-guard/verification-report.json (tests assert that).
export const GUARD_ATTESTATION_PIN = Object.freeze({
  format: 'omni-guard.attestation/v1',
  version: '0.5.0',
  contentDigest: 'b62ab9d25846cf0c07a38f89d915a22b96b21bd902425073059c478f8d45e992',
  bounded: true,
  overallOk: true,
  checkedStates: 92160,
  policyProperties: [11, 11],
  sequenceProperties: [3, 3],
  mutants: [6, 6],
  approvalInvariants: [9, 9],
  approvalSequences: 12592,
  negativeControls: [3, 3],
});
