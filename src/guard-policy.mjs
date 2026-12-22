// Derive the omni-guard config from a TrustGate policy — one policy snapshot,
// one guard config. `trustgate wrap --guard` uses this derivation; the verifier
// re-derives it from the signed policy snapshot and rejects any drift.
//
// The mapping is intentionally conservative and deterministic:
// - every TrustGate tool becomes a guard action (no auto-allow of unknown tools);
// - risk `low` stays low; anything else becomes high/irreversible (guard approval);
// - tags/name classify the action type, egress, and destructive;
// - a `guard.allowedRoots` block in the policy supplies lexical path roots
//   (without roots, guard's outside-sandbox red line blocks path/paths calls);
// - `guard.actions[tool]` may override individual ActionDef fields;
// - guard's own auto-approval rules are not derived (TrustGate's signed approvals
//   remain authoritative); guard's value-taint sequence model is not derived
//   (TrustGate's tag taint remains authoritative).
// This derivation is mirrored in verifiers/guard_eval.py; tests pin both.
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

function inferType(name, tags) {
  const n = name.toLowerCase();
  if (tags.includes('exec') || tags.includes('execute') || /(^|[._-])(exec|shell|run|command)([._-]|$)/.test(n)) return 'execute';
  if (tags.includes('egress') || tags.includes('send') || /(^|[._-])(send|http|email|upload|post|publish)([._-]|$)/.test(n)) return 'send';
  if (tags.includes('write') || /(write|save|create|update|delete|remove|move|copy|append|edit|mkdir|touch)/.test(n)) return 'write';
  if (tags.includes('read') || tags.includes('pii_read') || tags.includes('secret_read') || /(read|list|get|find|search|query|stat|glob)/.test(n)) return 'read';
  return 'write';
}

export function deriveGuardConfig(policy) {
  if (!isObj(policy) || !isObj(policy.tools)) throw new Error('deriveGuardConfig: policy.tools is required');
  const g = isObj(policy.guard) ? policy.guard : {};
  if (g.enabled === false) throw new Error('deriveGuardConfig: policy.guard.enabled is false');
  const overrides = isObj(g.actions) ? g.actions : {};
  const actions = Object.entries(policy.tools).map(([tool, def]) => {
    if (!isObj(def)) throw new Error(`deriveGuardConfig: tools.${tool} must be an object`);
    const tags = Array.isArray(def.tags) ? def.tags.map((t) => String(t).toLowerCase()) : [];
    const type = inferType(tool, tags);
    const low = def.risk === 'low';
    const action = {
      id: tool,
      type,
      riskLevel: low ? 'low' : 'high',
      reversibility: low ? 'reversible' : 'irreversible',
      egress: type === 'send' || tags.includes('egress'),
      destructive: tags.includes('destructive') || /(delete|remove|destroy|wipe|shred|drop)/.test(tool.toLowerCase()),
    };
    if (Array.isArray(def.tags)) action.tags = [...new Set(def.tags.map((t) => String(t)))];
    if (isObj(overrides[tool])) {
      const o = overrides[tool];
      for (const k of ['type', 'riskLevel', 'reversibility', 'egress', 'destructive', 'tags']) {
        if (o[k] !== undefined) action[k] = o[k];
      }
    }
    return action;
  });
  const config = { actions };
  if (Array.isArray(g.allowedRoots)) config.allowedRoots = [...g.allowedRoots];
  if (typeof g.egressEnabled === 'boolean' || isObj(g.egressEnabled)) config.egressEnabled = g.egressEnabled;
  if (Array.isArray(g.permissions)) config.permissions = [...g.permissions];
  if (Array.isArray(g.connectedServices)) config.connectedServices = [...g.connectedServices];
  if (typeof g.eStop === 'boolean') config.eStop = g.eStop;
  if (Array.isArray(g.rules)) config.rules = g.rules;
  // Shared tag-taint model (omni-guard 0.5.0): TrustGate's policy.sequence rules
  // (after tags -> denyTags) are re-expressed as guard tag rules over the same
  // tags; TrustGate passes its session taints via TaintTracker.setSessionLabels.
  if (Array.isArray(policy.sequence) && policy.sequence.length > 0) {
    config.sequence = {
      sources: {},
      rules: policy.sequence.map((rule, index) => ({
        id: `tg.sequence.${index + 1}`,
        labelKey: 'sequence.trustgate',
        labels: [...rule.after],
        appliesTo: { tags: [...rule.denyTags] },
      })),
    };
  }
  return config;
}
