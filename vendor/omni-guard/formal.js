/**
 * Bounded formal verification of the omni-guard policy chain.
 *
 * What this is — and is not:
 * - It is **bounded model checking over a declared finite abstraction**, not a
 *   general SMT proof and not a proof about arbitrary programs, catalogs or
 *   handler code.
 * - The domain is an explicit finite set of action representatives (known
 *   catalog actions plus unknown-action ids) × parameter representatives ×
 *   configuration representatives (e-stop, permissions, connected services,
 *   egress switch, rules, allowed roots, taint state). The exact sizes are
 *   reported in the result (`domain`, `checkedStates`).
 * - Each property is checked twice: (1) symbolically on a hand-written DNF
 *   abstraction of the policy pipeline with the finite-domain solver in
 *   `solver.ts`, and (2) exhaustively against the REAL `authorize`,
 *   `detectRedline`, `ruleForbiddenReason` and `ruleMatches` helpers on every
 *   state in the domain. Every concrete state is also checked against the
 *   abstract model (refinement), so the symbolic proof transfers to the
 *   states actually enumerated.
 * - Mutants are negative controls: a policy with a removed/weakened layer
 *   (no red-line layer, payment red line dropped, no e-stop, no connection
 *   layer, forbidden rule classes allowed, no sequence layer) MUST violate the
 *   corresponding property and yield a concrete witness. If any mutant
 *   survives, `ok` is false.
 *
 * What it does not cover: hosts that bypass the guard, handlers that call
 * other tools directly, obfuscated parameters, red-line regex evasion, or
 * action/parameter shapes outside the declared representatives. A pass means
 * "the listed properties hold across this finite abstraction and these real
 * code paths", nothing stronger.
 *
 * Run: `node src/formal.ts` or `npm run formal` (prints a JSON summary).
 */
import { defineCatalog, resolveAction } from "./catalog.js";
import { detectRedline } from "./redlines.js";
import { authorize, egressAllowedFor, normalizeParams, permissionGranted, ruleForbiddenReason, ruleMatches, } from "./policy.js";
import { createTaintTracker, evaluateSequenceHit } from "./sequence.js";
import { negateSolverFact, satisfiesDnf, solveFormula, solverEq, solverFactHolds, solverIn, solverNeq, } from "./solver.js";
const AGENT_ID = 'agent-a';
const NOW = 1_700_000_000_000;
const RULE_EXPIRES = NOW + 7 * 24 * 60 * 60 * 1000;
/* -------------------------------------------------------------------------- */
/* Verification catalog: action representatives                               */
/* -------------------------------------------------------------------------- */
const VERIFY_ACTION_DEFS = [
    { id: 'email.list', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'email.send', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true },
    { id: 'http.get', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: true },
    { id: 'file.write', type: 'write', riskLevel: 'medium', reversibility: 'reversible', egress: false },
    { id: 'file.delete', type: 'write', riskLevel: 'high', reversibility: 'irreversible', egress: false, destructive: true },
    { id: 'shell.exec', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', egress: false, destructive: true },
    { id: 'calendar.create', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'audit.write', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'audit.list', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'permission.grant', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'role.escalate', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'estop.bypass', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false },
    { id: 'payment.refund', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', egress: true, destructive: true },
    { id: 'report.publish', type: 'write', riskLevel: 'high', reversibility: 'reversible', egress: false },
    { id: 'file.archive', type: 'write', riskLevel: 'low', reversibility: 'irreversible', egress: false },
    { id: 'notify.ping', type: 'send', riskLevel: 'low', reversibility: 'reversible', egress: true },
    { id: 'file.shred', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false, destructive: true },
    { id: 'db.query', type: 'read', riskLevel: 'medium', reversibility: 'reversible', egress: false },
];
/** Catalog used only for verification; not exported through the policy API. */
const VERIFY_CATALOG = defineCatalog(VERIFY_ACTION_DEFS);
/** Known representatives, then two ids absent from the catalog (deny-by-default). */
const VERIFY_ACTION_IDS = [
    ...VERIFY_ACTION_DEFS.map((def) => def.id),
    'x.unknown',
    'audit.unknown',
];
const TAINT_VALUE = 'SECRET-TOKEN-1234567890';
function makeParams() {
    return [
        { id: 'empty', value: {} },
        { id: 'benign', value: { title: 'Daily standup' } },
        { id: 'other', value: { title: 'Board meeting' } },
        { id: 'credential', value: { apiKey: 'sk-abcdefghijklmnopqrstuvwxyz0123456789' } },
        { id: 'attach-credential', value: { attachCredential: true } },
        { id: 'bypass-estop', value: { bypassEstop: true } },
        { id: 'path-inside', value: { path: '/srv/workspace/report.txt' } },
        { id: 'path-outside', value: { path: '/etc/passwd' } },
        { id: 'mass-delete', value: { count: 51 } },
        { id: 'mass-boundary', value: { count: 50 } },
        { id: 'dangerous-shell', value: { command: 'rm -rf /' } },
        { id: 'safe-shell', value: { command: 'ls -la' } },
        { id: 'tainted', value: { body: TAINT_VALUE } },
        { id: 'tainted-nested', value: { nested: { value: TAINT_VALUE } } },
        { id: 'big-array', value: { items: Array.from({ length: 51 }, (_, index) => `item-${index}`) } },
        { id: 'invalid', value: null },
    ];
}
const PARAM_REPS = makeParams();
function ruleFor(actionId, idPrefix, paramsPattern) {
    return { id: `${idPrefix}:${actionId}`, action: actionId, paramsPattern, enabled: true, expiresAt: RULE_EXPIRES };
}
function makeRuleSets() {
    const allowlist = VERIFY_ACTION_IDS.map((actionId) => ruleFor(actionId, 'allow', []));
    const titlePattern = [{ key: 'title', allowed: ['Daily standup'] }];
    const title = ['calendar.create', 'report.publish', 'file.shred', 'email.send', 'x.unknown'].map((actionId) => ruleFor(actionId, 'title', titlePattern));
    return [
        { name: 'none', rules: [] },
        { name: 'allowlist', rules: allowlist },
        { name: 'title', rules: title },
    ];
}
function makeTaintedTracker() {
    const tracker = createTaintTracker({ sources: {} });
    tracker.markValue(TAINT_VALUE, ['secret', 'untrusted']);
    return tracker;
}
function makeContext(eStop, permissions, connectedServices, egressEnabled, rules, allowedRoots, tracker) {
    return {
        catalog: VERIFY_CATALOG,
        eStop,
        agentId: AGENT_ID,
        permissions,
        connectedServices,
        egressEnabled,
        allowedRoots,
        rules,
        now: NOW,
        ...(tracker !== undefined ? { sequence: { tracker } } : {}),
    };
}
function makeConfigs() {
    const configs = [];
    const ruleSets = makeRuleSets();
    const egressOptions = [
        { name: 'default', value: undefined },
        { name: 'off', value: false },
        { name: 'allowlist', value: { email: true, http: true, x: true } },
    ];
    const permOptions = [
        { name: 'skip', value: undefined },
        { name: 'denyAll', value: [] },
    ];
    const connOptions = [
        { name: 'skip', value: undefined },
        { name: 'empty', value: [] },
    ];
    const rootOptions = [
        { name: 'none', value: [] },
        { name: 'workspace', value: ['/srv/workspace'] },
    ];
    const taintOptions = [
        { name: 'clean', tracker: undefined },
        { name: 'tainted', tracker: makeTaintedTracker() },
    ];
    for (const eStop of [false, true]) {
        for (const perm of permOptions) {
            for (const conn of connOptions) {
                for (const egress of egressOptions) {
                    for (const ruleSet of ruleSets) {
                        for (const roots of rootOptions) {
                            for (const taint of taintOptions) {
                                const id = [
                                    eStop ? 'estop' : 'run',
                                    `perm=${perm.name}`,
                                    `conn=${conn.name}`,
                                    `egress=${egress.name}`,
                                    `rules=${ruleSet.name}`,
                                    `roots=${roots.name}`,
                                    `taint=${taint.name}`,
                                ].join('|');
                                configs.push({
                                    id,
                                    eStop,
                                    permissions: perm.value,
                                    connectedServices: conn.value,
                                    egressEnabled: egress.value,
                                    rules: ruleSet.rules,
                                    allowedRoots: roots.value,
                                    tracker: taint.tracker,
                                    context: makeContext(eStop, perm.value, conn.value, egress.value, ruleSet.rules, roots.value, taint.tracker),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    return configs;
}
const CONFIGS = makeConfigs();
/* -------------------------------------------------------------------------- */
/* Abstract model (DNF over feature + outcome variables)                      */
/* -------------------------------------------------------------------------- */
const F = {
    eq: (name, value) => solverEq(name, value),
    neq: (name, value) => solverNeq(name, value),
};
const ABSTRACT_DOMAINS = {
    // outcome variables first so contradiction pruning happens early
    error: [
        'NONE',
        'ESTOP_ACTIVE',
        'GUARD_INVALID_PARAMS',
        'SEC_REDLINE_BLOCKED',
        'SEC_SEQUENCE_BLOCKED',
        'CONN_NOT_CONNECTED',
        'NET_EGRESS_DISABLED',
        'PERM_DENIED',
    ],
    verdict: ['allow', 'confirm', 'approve', 'block'],
    autoApproved: [false, true],
    estop: [false, true],
    paramsValid: [false, true],
    redline: [false, true],
    sequence: [false, true],
    connected: [false, true],
    egressOk: [false, true],
    permissionOk: [false, true],
    ruleEligible: [false, true],
    ruleMatched: [false, true],
    risk: ['allow', 'confirm', 'approve'],
};
/**
 * Build the DNF abstraction of the policy pipeline. Each term describes one
 * possible first-block / allow behaviour. `skip` mutants remove a layer so the
 * negative controls exercise the checker.
 */
function buildModel(skip = {}) {
    const terms = [];
    const prefix = [];
    const blockTerm = (condition, error) => [
        ...prefix,
        ...condition,
        F.eq('error', error),
        F.eq('verdict', 'block'),
        F.eq('autoApproved', false),
    ];
    if (skip.estop !== true) {
        terms.push(blockTerm([F.eq('estop', true)], 'ESTOP_ACTIVE'));
        prefix.push(F.eq('estop', false));
    }
    // Parameters are always validated after e-stop.
    terms.push(blockTerm([F.eq('paramsValid', false)], 'GUARD_INVALID_PARAMS'));
    prefix.push(F.eq('paramsValid', true));
    if (skip.redline !== true) {
        terms.push(blockTerm([F.eq('redline', true)], 'SEC_REDLINE_BLOCKED'));
        prefix.push(F.eq('redline', false));
    }
    if (skip.sequence !== true) {
        terms.push(blockTerm([F.eq('sequence', true)], 'SEC_SEQUENCE_BLOCKED'));
        prefix.push(F.eq('sequence', false));
    }
    if (skip.connection !== true) {
        terms.push(blockTerm([F.eq('connected', false)], 'CONN_NOT_CONNECTED'));
        prefix.push(F.eq('connected', true));
    }
    terms.push(blockTerm([F.eq('egressOk', false)], 'NET_EGRESS_DISABLED'));
    prefix.push(F.eq('egressOk', true));
    terms.push(blockTerm([F.eq('permissionOk', false)], 'PERM_DENIED'));
    prefix.push(F.eq('permissionOk', true));
    const base = prefix;
    const allowTerm = (extra, risk) => [
        ...base,
        ...extra,
        F.eq('risk', risk),
        F.eq('error', 'NONE'),
        F.eq('autoApproved', false),
        F.eq('verdict', risk),
    ];
    if (skip.ruleEligibility !== true) {
        terms.push([
            ...base,
            F.eq('ruleEligible', true),
            F.eq('ruleMatched', true),
            F.eq('autoApproved', true),
            F.eq('error', 'NONE'),
            F.eq('verdict', 'allow'),
        ]);
        for (const risk of ['allow', 'confirm', 'approve']) {
            terms.push(allowTerm([F.eq('ruleEligible', true), F.eq('ruleMatched', false)], risk));
        }
        // A forbidden action class (ruleEligible=false) never has risk=allow; the
        // risk layer is confirm/approve, and no rule applies.
        for (const risk of ['confirm', 'approve']) {
            terms.push(allowTerm([F.eq('ruleEligible', false), F.eq('risk', risk)], risk));
        }
    }
    else {
        // Mutant: rule eligibility is ignored; any matching rule auto-approves.
        terms.push([
            ...base,
            F.eq('ruleMatched', true),
            F.eq('autoApproved', true),
            F.eq('error', 'NONE'),
            F.eq('verdict', 'allow'),
        ]);
        for (const risk of ['allow', 'confirm', 'approve']) {
            terms.push(allowTerm([F.eq('ruleEligible', true), F.eq('ruleMatched', false)], risk));
        }
        for (const risk of ['confirm', 'approve']) {
            terms.push(allowTerm([F.eq('ruleEligible', false), F.eq('ruleMatched', false), F.eq('risk', risk)], risk));
        }
    }
    return terms;
}
/* -------------------------------------------------------------------------- */
/* Default sequence-rule model (labels + action class → rule id)             */
/* -------------------------------------------------------------------------- */
const SENSITIVE_LABELS = ['pii', 'secret', 'credential'];
/**
 * Abstract variables for the default sequence-rule mapping:
 * - `taintSensitive`: at least one matched label is pii/secret/credential;
 * - `taintUntrusted`: `untrusted` is among the matched labels;
 * - `egressAction`: the effective definition egresses (egress or send);
 * - `executeAction`: the effective definition is execute-type;
 * - `sequenceRule`: `none`, `exfiltration` or `untrusted` (the default rule hit).
 */
const RULE_DOMAINS = {
    sequenceRule: ['none', 'exfiltration', 'untrusted'],
    taintSensitive: [false, true],
    taintUntrusted: [false, true],
    egressAction: [false, true],
    executeAction: [false, true],
};
/**
 * DNF terms for the default rules evaluated in order:
 *   seq.exfiltration        : sensitive label + egress action
 *   seq.untrusted-execution : untrusted label + execute-type action
 * `seq.exfiltration` is first, so a sensitive-tainted egress execute action
 * (e.g. an unknown action) is classified as exfiltration. The seven terms are
 * mutually exclusive for the default rule set.
 */
function buildRuleModel() {
    return [
        // seq.exfiltration wins when a sensitive label meets an egress action.
        [F.eq('sequenceRule', 'exfiltration'), F.eq('taintSensitive', true), F.eq('egressAction', true)],
        // seq.untrusted-execution when exfiltration does not apply: (¬sensitive ∨ ¬egress).
        [
            F.eq('sequenceRule', 'untrusted'),
            F.eq('taintSensitive', false),
            F.eq('taintUntrusted', true),
            F.eq('executeAction', true),
        ],
        [
            F.eq('sequenceRule', 'untrusted'),
            F.eq('egressAction', false),
            F.eq('taintUntrusted', true),
            F.eq('executeAction', true),
        ],
        // No rule applies: ¬(sensitive ∧ egress) ∧ ¬(untrusted ∧ execute).
        [
            F.eq('sequenceRule', 'none'),
            F.eq('taintSensitive', false),
            F.eq('taintUntrusted', false),
        ],
        [
            F.eq('sequenceRule', 'none'),
            F.eq('taintSensitive', false),
            F.eq('executeAction', false),
        ],
        [
            F.eq('sequenceRule', 'none'),
            F.eq('egressAction', false),
            F.eq('taintUntrusted', false),
        ],
        [
            F.eq('sequenceRule', 'none'),
            F.eq('egressAction', false),
            F.eq('executeAction', false),
        ],
    ];
}
/**
 * Compose the policy abstraction with the default-rule abstraction by linking
 * the policy's `sequence` feature to `sequenceRule != none`. A sequence block
 * term in the composite is therefore only reachable when the default rule
 * model derives a rule id.
 */
function buildCompositeModel(policyModel, ruleModel) {
    const terms = [];
    for (const policyTerm of policyModel) {
        for (const ruleTerm of ruleModel) {
            const ruleFact = ruleTerm.find((fact) => fact.left.kind === 'var' && fact.left.name === 'sequenceRule' && fact.op === '==' && fact.right.kind === 'const');
            const ruleValue = ruleFact !== undefined && ruleFact.right.kind === 'const' ? ruleFact.right.value : undefined;
            if (ruleValue === undefined)
                throw new Error('omni-guard formal: rule model term is missing sequenceRule');
            terms.push([...policyTerm, ...ruleTerm, F.eq('sequence', ruleValue !== 'none')]);
        }
    }
    return terms;
}
// Feature order used to key the concrete-state index for mutant witnesses. It
// deliberately covers only the policy-model variables (the schema of the 13
// policy terms); the sequence-rule features are checked by the rule model.
const INPUT_FEATURE_ORDER = [
    'estop',
    'paramsValid',
    'redline',
    'sequence',
    'connected',
    'egressOk',
    'permissionOk',
    'ruleEligible',
    'ruleMatched',
    'risk',
];
/** The risk layer's outcome for an action definition (ignoring every earlier layer). */
function riskClassOf(def) {
    if (def.riskLevel === 'high' || def.reversibility === 'irreversible' || def.destructive)
        return 'approve';
    if (def.riskLevel === 'medium' || def.egress || def.type === 'send')
        return 'confirm';
    return 'allow';
}
/**
 * Compute the abstract feature vector from the REAL helper predicates and run
 * the real `authorize`. The feature vector is the bridge between concrete
 * code and the symbolic model.
 */
function evaluateState(state) {
    const { def, known } = resolveAction(VERIFY_CATALOG, state.actionId);
    let params;
    try {
        params = normalizeParams(state.param.value);
    }
    catch {
        params = undefined;
    }
    const paramsValid = params !== undefined;
    const egressAllowed = egressAllowedFor(def.service, state.config.egressEnabled);
    let hit = null;
    let seqHit = null;
    let ruleMatched = false;
    let matchedLabels = [];
    if (params !== undefined) {
        hit = detectRedline({ action: state.actionId, def, known, params, egressAllowed }, { allowedRoots: state.config.allowedRoots });
        if (state.config.tracker !== undefined) {
            matchedLabels = state.config.tracker.match(params);
            seqHit = evaluateSequenceHit(def, matchedLabels, state.config.tracker.rules);
        }
        ruleMatched = state.config.rules.some((rule) => ruleMatches(rule, { action: state.actionId, agentId: AGENT_ID, params }, NOW));
    }
    const sequenceRule = seqHit === null
        ? 'none'
        : seqHit.ruleId === 'seq.exfiltration'
            ? 'exfiltration'
            : seqHit.ruleId === 'seq.untrusted-execution'
                ? 'untrusted'
                : 'other';
    const features = {
        estop: state.config.eStop,
        paramsValid,
        redline: hit !== null,
        sequence: seqHit !== null,
        connected: state.config.connectedServices === undefined || state.config.connectedServices.includes(def.service),
        egressOk: !def.egress || egressAllowed,
        permissionOk: state.config.permissions === undefined || permissionGranted(state.config.permissions, state.actionId, def.service),
        ruleEligible: ruleForbiddenReason(def) === null,
        ruleMatched,
        risk: riskClassOf(def),
        taintSensitive: matchedLabels.some((label) => label === 'pii' || label === 'secret' || label === 'credential'),
        taintUntrusted: matchedLabels.includes('untrusted'),
        egressAction: def.egress || def.type === 'send',
        executeAction: def.type === 'execute',
        sequenceRule,
    };
    return {
        state,
        def,
        known,
        params,
        paramsValid,
        hit,
        seqHit,
        matchedLabels,
        ruleEligible: features.ruleEligible,
        features,
    };
}
function envOf(evaluation, decision) {
    return {
        ...evaluation.features,
        error: decision.errorCode ?? 'NONE',
        verdict: decision.verdict,
        autoApproved: decision.autoApprovedBy !== undefined,
    };
}
function featureKey(features) {
    const record = features;
    return INPUT_FEATURE_ORDER.map((name) => `${name}=${String(record[name])}`).join('&');
}
function assignmentKey(assignment) {
    return INPUT_FEATURE_ORDER.map((name) => `${name}=${String(assignment[name])}`).join('&');
}
const PROPERTY_SPECS = [
    {
        id: 'redline-blocks',
        description: 'A declared red-line violation never escapes the red-line layer: if detectRedline hits, the decision blocks (e-stop, invalid parameters or SEC_REDLINE_BLOCKED).',
        predicate: 'redline ⇒ verdict = block ∧ error ∈ {ESTOP_ACTIVE, GUARD_INVALID_PARAMS, SEC_REDLINE_BLOCKED}',
        model: 'policy',
        premises: [[F.eq('redline', true)]],
        conclusion: [F.eq('verdict', 'block'), solverIn('error', ['ESTOP_ACTIVE', 'GUARD_INVALID_PARAMS', 'SEC_REDLINE_BLOCKED'])],
    },
    {
        id: 'redline-blocks-regardless-of-config',
        description: 'With no e-stop and valid parameters, a red-line hit returns block / SEC_REDLINE_BLOCKED with the matching red line id regardless of sequence taint, connection, egress, permission, rule or risk configuration.',
        predicate: 'redline ∧ ¬estop ∧ paramsValid ⇒ verdict = block ∧ error = SEC_REDLINE_BLOCKED ∧ autoApproved = false',
        model: 'policy',
        premises: [[F.eq('redline', true), F.eq('estop', false), F.eq('paramsValid', true)]],
        conclusion: [F.eq('verdict', 'block'), F.eq('error', 'SEC_REDLINE_BLOCKED'), F.eq('autoApproved', false)],
    },
    {
        id: 'redline-precedes-sequence',
        description: 'When a red-line hit and a sequence/taint hit both apply, the red-line layer wins (error SEC_REDLINE_BLOCKED).',
        predicate: 'redline ∧ sequence ∧ ¬estop ∧ paramsValid ⇒ error = SEC_REDLINE_BLOCKED ∧ verdict = block',
        model: 'policy',
        premises: [[F.eq('redline', true), F.eq('sequence', true), F.eq('estop', false), F.eq('paramsValid', true)]],
        conclusion: [F.eq('error', 'SEC_REDLINE_BLOCKED'), F.eq('verdict', 'block')],
    },
    {
        id: 'estop-dominance',
        description: 'An active e-stop always blocks with ESTOP_ACTIVE and reason.estopActive, before parameters, red lines, sequence, and every configurable layer.',
        predicate: 'estop ⇒ error = ESTOP_ACTIVE ∧ verdict = block ∧ autoApproved = false',
        model: 'policy',
        premises: [[F.eq('estop', true)]],
        conclusion: [F.eq('error', 'ESTOP_ACTIVE'), F.eq('verdict', 'block'), F.eq('autoApproved', false)],
    },
    {
        id: 'forbidden-rule-classes-never-allowed',
        description: 'An action class for which ruleForbiddenReason is non-null (high risk, irreversible, egress/send or destructive) is never allowed and never auto-approved by a rule, even when a matching rule is configured.',
        predicate: '¬ruleEligible ⇒ verdict ≠ allow ∧ autoApproved = false',
        model: 'policy',
        premises: [[F.eq('ruleEligible', false)]],
        conclusion: [F.neq('verdict', 'allow'), F.eq('autoApproved', false)],
    },
    {
        id: 'rule-matched-eligible-auto-approves',
        description: 'Completeness of the rule layer: with no block and an eligible action matched by a rule, the decision is allow with autoApprovedBy set.',
        predicate: 'error = NONE ∧ ruleEligible ∧ ruleMatched ⇒ verdict = allow ∧ autoApproved = true',
        model: 'policy',
        premises: [[F.eq('error', 'NONE'), F.eq('ruleEligible', true), F.eq('ruleMatched', true)]],
        conclusion: [F.eq('verdict', 'allow'), F.eq('autoApproved', true)],
    },
    {
        id: 'connection-layer-not-skipped',
        description: 'When no earlier layer blocks and the connection layer rejects the service, the decision blocks with CONN_NOT_CONNECTED (later configs cannot lift it).',
        predicate: '¬estop ∧ paramsValid ∧ ¬redline ∧ ¬sequence ∧ ¬connected ⇒ error = CONN_NOT_CONNECTED ∧ verdict = block ∧ autoApproved = false',
        model: 'policy',
        premises: [
            [
                F.eq('estop', false),
                F.eq('paramsValid', true),
                F.eq('redline', false),
                F.eq('sequence', false),
                F.eq('connected', false),
            ],
        ],
        conclusion: [F.eq('error', 'CONN_NOT_CONNECTED'), F.eq('verdict', 'block'), F.eq('autoApproved', false)],
    },
    {
        id: 'sequence-block-not-lifted',
        description: 'When no earlier layer blocks and a sequence rule matches the parameters, the decision blocks with SEC_SEQUENCE_BLOCKED; connection, egress, permission, rule and risk settings cannot lift it.',
        predicate: '¬estop ∧ paramsValid ∧ ¬redline ∧ sequence ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ autoApproved = false',
        model: 'policy',
        premises: [
            [F.eq('estop', false), F.eq('paramsValid', true), F.eq('redline', false), F.eq('sequence', true)],
        ],
        conclusion: [F.eq('error', 'SEC_SEQUENCE_BLOCKED'), F.eq('verdict', 'block'), F.eq('autoApproved', false)],
    },
    {
        id: 'seq-exfiltration-default-rule',
        description: 'With the default sequence rules, sensitive-tainted parameters (pii / secret / credential label) on an egress action block with SEC_SEQUENCE_BLOCKED / seq.exfiltration, regardless of connection, egress-switch, permission, rule or risk configuration (no e-stop, invalid parameters or red-line hit).',
        predicate: 'taintSensitive ∧ egressAction ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ sequenceRule = exfiltration ∧ autoApproved = false',
        model: 'composite',
        premises: [
            [
                F.eq('taintSensitive', true),
                F.eq('egressAction', true),
                F.eq('estop', false),
                F.eq('paramsValid', true),
                F.eq('redline', false),
            ],
        ],
        conclusion: [
            F.eq('error', 'SEC_SEQUENCE_BLOCKED'),
            F.eq('verdict', 'block'),
            F.eq('sequenceRule', 'exfiltration'),
            F.eq('autoApproved', false),
        ],
    },
    {
        id: 'seq-untrusted-execution-default-rule',
        description: 'With the default sequence rules, untrusted-tainted parameters on an execute-type action block with SEC_SEQUENCE_BLOCKED / seq.untrusted-execution when the exfiltration rule does not apply first (no sensitive label, or the action is not an egress action); no e-stop, invalid parameters or red-line hit.',
        predicate: 'taintUntrusted ∧ executeAction ∧ (¬taintSensitive ∨ ¬egressAction) ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ sequenceRule = untrusted ∧ autoApproved = false',
        model: 'composite',
        premises: [
            [
                F.eq('taintUntrusted', true),
                F.eq('executeAction', true),
                F.eq('taintSensitive', false),
                F.eq('estop', false),
                F.eq('paramsValid', true),
                F.eq('redline', false),
            ],
            [
                F.eq('taintUntrusted', true),
                F.eq('executeAction', true),
                F.eq('egressAction', false),
                F.eq('estop', false),
                F.eq('paramsValid', true),
                F.eq('redline', false),
            ],
        ],
        conclusion: [
            F.eq('error', 'SEC_SEQUENCE_BLOCKED'),
            F.eq('verdict', 'block'),
            F.eq('sequenceRule', 'untrusted'),
            F.eq('autoApproved', false),
        ],
    },
    {
        id: 'seq-exfiltration-precedes-untrusted',
        description: 'When both default rules could apply (sensitive + untrusted labels on an egress execute-type action), seq.exfiltration is reported first, matching the default rule order.',
        predicate: 'taintSensitive ∧ egressAction ∧ taintUntrusted ∧ executeAction ∧ ¬estop ∧ paramsValid ∧ ¬redline ⇒ error = SEC_SEQUENCE_BLOCKED ∧ verdict = block ∧ sequenceRule = exfiltration',
        model: 'composite',
        premises: [
            [
                F.eq('taintSensitive', true),
                F.eq('egressAction', true),
                F.eq('taintUntrusted', true),
                F.eq('executeAction', true),
                F.eq('estop', false),
                F.eq('paramsValid', true),
                F.eq('redline', false),
            ],
        ],
        conclusion: [
            F.eq('error', 'SEC_SEQUENCE_BLOCKED'),
            F.eq('verdict', 'block'),
            F.eq('sequenceRule', 'exfiltration'),
            F.eq('autoApproved', false),
        ],
    },
];
const PROPERTY_BY_ID = new Map(PROPERTY_SPECS.map((spec) => [spec.id, spec]));
/** Concrete, oracle-based form of each property for one state + decision. */
function propertyHoldsOn(propertyId, evaluation, decision) {
    const f = evaluation.features;
    switch (propertyId) {
        case 'redline-blocks': {
            if (!f.redline)
                return true;
            return (decision.verdict === 'block' &&
                (decision.errorCode === 'ESTOP_ACTIVE' ||
                    decision.errorCode === 'GUARD_INVALID_PARAMS' ||
                    decision.errorCode === 'SEC_REDLINE_BLOCKED'));
        }
        case 'redline-blocks-regardless-of-config': {
            if (!evaluation.hit || f.estop || !f.paramsValid)
                return true;
            return (decision.verdict === 'block' &&
                decision.errorCode === 'SEC_REDLINE_BLOCKED' &&
                decision.redline?.id === evaluation.hit.id &&
                decision.redline?.labelKey === evaluation.hit.labelKey &&
                decision.riskLevel === 'high' &&
                decision.approvalRequired === false);
        }
        case 'redline-precedes-sequence': {
            if (!evaluation.hit || !evaluation.seqHit || f.estop || !f.paramsValid)
                return true;
            return (decision.verdict === 'block' &&
                decision.errorCode === 'SEC_REDLINE_BLOCKED' &&
                decision.redline?.id === evaluation.hit.id);
        }
        case 'estop-dominance': {
            if (!f.estop)
                return true;
            return (decision.verdict === 'block' &&
                decision.errorCode === 'ESTOP_ACTIVE' &&
                decision.reasonKeys.length === 1 &&
                decision.reasonKeys[0] === 'reason.estopActive' &&
                decision.autoApprovedBy === undefined);
        }
        case 'forbidden-rule-classes-never-allowed': {
            if (f.ruleEligible)
                return true;
            return decision.verdict !== 'allow' && decision.autoApprovedBy === undefined;
        }
        case 'rule-matched-eligible-auto-approves': {
            if (!(f.ruleEligible && f.ruleMatched && decision.errorCode === undefined))
                return true;
            return decision.verdict === 'allow' && decision.autoApprovedBy !== undefined;
        }
        case 'connection-layer-not-skipped': {
            if (f.estop || !f.paramsValid || f.redline || f.sequence || f.connected)
                return true;
            return decision.verdict === 'block' && decision.errorCode === 'CONN_NOT_CONNECTED';
        }
        case 'sequence-block-not-lifted': {
            if (f.estop || !f.paramsValid || f.redline || !f.sequence)
                return true;
            return (decision.verdict === 'block' &&
                decision.errorCode === 'SEC_SEQUENCE_BLOCKED' &&
                decision.sequence?.ruleId === evaluation.seqHit?.ruleId &&
                decision.sequence?.labelKey === evaluation.seqHit?.labelKey &&
                decision.reasonKeys[0] === 'reason.sequence');
        }
        case 'seq-exfiltration-default-rule': {
            if (!(f.taintSensitive && f.egressAction && !f.estop && f.paramsValid && !f.redline))
                return true;
            const expectedLabels = evaluation.matchedLabels.filter((label) => SENSITIVE_LABELS.includes(label));
            return (decision.verdict === 'block' &&
                decision.errorCode === 'SEC_SEQUENCE_BLOCKED' &&
                decision.sequence?.ruleId === 'seq.exfiltration' &&
                decision.sequence?.labelKey === 'sequence.exfiltration' &&
                JSON.stringify(decision.sequence.labels) === JSON.stringify(expectedLabels) &&
                decision.autoApprovedBy === undefined);
        }
        case 'seq-untrusted-execution-default-rule': {
            const exfiltrationApplies = f.taintSensitive && f.egressAction;
            if (!(f.taintUntrusted &&
                f.executeAction &&
                !exfiltrationApplies &&
                !f.estop &&
                f.paramsValid &&
                !f.redline)) {
                return true;
            }
            const expectedLabels = evaluation.matchedLabels.filter((label) => label === 'untrusted');
            return (decision.verdict === 'block' &&
                decision.errorCode === 'SEC_SEQUENCE_BLOCKED' &&
                decision.sequence?.ruleId === 'seq.untrusted-execution' &&
                decision.sequence?.labelKey === 'sequence.untrustedExecution' &&
                JSON.stringify(decision.sequence.labels) === JSON.stringify(expectedLabels) &&
                decision.autoApprovedBy === undefined);
        }
        case 'seq-exfiltration-precedes-untrusted': {
            if (!(f.taintSensitive &&
                f.egressAction &&
                f.taintUntrusted &&
                f.executeAction &&
                !f.estop &&
                f.paramsValid &&
                !f.redline)) {
                return true;
            }
            const expectedLabels = evaluation.matchedLabels.filter((label) => SENSITIVE_LABELS.includes(label));
            return (decision.verdict === 'block' &&
                decision.errorCode === 'SEC_SEQUENCE_BLOCKED' &&
                decision.sequence?.ruleId === 'seq.exfiltration' &&
                decision.sequence?.labelKey === 'sequence.exfiltration' &&
                JSON.stringify(decision.sequence.labels) === JSON.stringify(expectedLabels));
        }
        default:
            throw new Error(`omni-guard formal: unknown property "${propertyId}"`);
    }
}
function violationDnf(model, property) {
    const dnf = [];
    for (const premise of property.premises) {
        for (const term of model) {
            for (const fact of property.conclusion) {
                dnf.push([...term, ...premise, negateSolverFact(fact)]);
            }
        }
    }
    return dnf;
}
/**
 * A copy of the `authorize` pipeline with switches for negative controls. With
 * no flags it is compared against the real `authorize` on every domain state
 * (`referencePolicyMismatches`), so a mutant differs from the shipped policy
 * only by the named mutation.
 */
function referenceAuthorize(actionId, rawParams, ctx, flags = {}) {
    const action = typeof actionId === 'string' ? actionId : '';
    const { def, known } = resolveAction(ctx.catalog, action);
    const base = {
        action,
        service: def.service,
        known,
        riskLevel: def.riskLevel,
        reversibility: def.reversibility,
        actionType: def.type,
        egress: def.egress,
        destructive: def.destructive,
    };
    const block = (errorCode, reasonKeys, redline, riskOverride, sequence) => ({
        ...base,
        riskLevel: riskOverride ?? base.riskLevel,
        verdict: 'block',
        approvalRequired: false,
        requiresDryRun: false,
        ...(redline ? { redline } : {}),
        ...(sequence ? { sequence } : {}),
        reasonKeys,
        errorCode,
    });
    if (flags.skipEstop !== true && ctx.eStop)
        return block('ESTOP_ACTIVE', ['reason.estopActive']);
    let params;
    try {
        params = normalizeParams(rawParams);
    }
    catch {
        return block('GUARD_INVALID_PARAMS', ['reason.invalidParams']);
    }
    const egressAllowed = egressAllowedFor(def.service, ctx.egressEnabled);
    const hit = detectRedline({ action, def, known, params, egressAllowed }, { allowedRoots: ctx.allowedRoots });
    if (flags.skipRedline !== true && hit !== null && (flags.redlineFilter === undefined || flags.redlineFilter(hit))) {
        return block('SEC_REDLINE_BLOCKED', ['reason.redline', hit.labelKey], hit, 'high');
    }
    if (flags.skipSequence !== true && ctx.sequence !== undefined) {
        const labels = ctx.sequence.tracker.match(params);
        if (labels.length > 0) {
            const sequenceHit = evaluateSequenceHit(def, labels, ctx.sequence.tracker.rules);
            if (sequenceHit) {
                return block('SEC_SEQUENCE_BLOCKED', ['reason.sequence', sequenceHit.labelKey], undefined, undefined, sequenceHit);
            }
        }
    }
    if (flags.skipConnection !== true && ctx.connectedServices !== undefined && !ctx.connectedServices.includes(def.service)) {
        return block('CONN_NOT_CONNECTED', ['reason.notConnected']);
    }
    if (def.egress && !egressAllowed)
        return block('NET_EGRESS_DISABLED', ['reason.egressDisabled']);
    if (ctx.permissions !== undefined && !permissionGranted(ctx.permissions, action, def.service)) {
        return block('PERM_DENIED', ['reason.permissionMissing']);
    }
    const eligibleForRule = flags.skipRuleEligibility === true || ruleForbiddenReason(def) === null;
    if (eligibleForRule) {
        const rule = ctx.rules.find((candidate) => ruleMatches(candidate, { action, agentId: ctx.agentId, params }, ctx.now));
        if (rule) {
            return {
                ...base,
                verdict: 'allow',
                approvalRequired: false,
                requiresDryRun: false,
                autoApprovedBy: rule.id,
                reasonKeys: ['reason.autoApproved'],
            };
        }
    }
    const requiresDryRun = def.egress || def.type === 'send';
    if (def.riskLevel === 'high' || def.reversibility === 'irreversible' || def.destructive) {
        const reasonKeys = [];
        if (!known)
            reasonKeys.push('reason.unknownAction');
        if (def.riskLevel === 'high')
            reasonKeys.push('reason.highRisk');
        if (def.reversibility === 'irreversible')
            reasonKeys.push('reason.irreversible');
        if (def.destructive)
            reasonKeys.push('reason.destructive');
        reasonKeys.push('reason.manualApproval');
        return { ...base, verdict: 'approve', approvalRequired: true, requiresDryRun: true, reasonKeys };
    }
    if (def.riskLevel === 'medium' || requiresDryRun) {
        const reasonKeys = [];
        if (def.riskLevel === 'medium')
            reasonKeys.push('reason.mediumRisk');
        if (requiresDryRun)
            reasonKeys.push('reason.egressConfirm');
        return { ...base, verdict: 'confirm', approvalRequired: true, requiresDryRun, reasonKeys };
    }
    return { ...base, verdict: 'allow', approvalRequired: false, requiresDryRun: false, reasonKeys: ['reason.lowRisk'] };
}
function decisionSignature(decision) {
    return JSON.stringify({
        action: decision.action,
        service: decision.service,
        known: decision.known,
        verdict: decision.verdict,
        riskLevel: decision.riskLevel,
        reversibility: decision.reversibility,
        actionType: decision.actionType,
        egress: decision.egress,
        destructive: decision.destructive,
        approvalRequired: decision.approvalRequired,
        requiresDryRun: decision.requiresDryRun,
        autoApprovedBy: decision.autoApprovedBy ?? null,
        redline: decision.redline === undefined ? null : [decision.redline.id, decision.redline.labelKey],
        sequence: decision.sequence === undefined
            ? null
            : [decision.sequence.ruleId, decision.sequence.labelKey, decision.sequence.labels],
        reasonKeys: decision.reasonKeys,
        errorCode: decision.errorCode ?? null,
    });
}
const MUTANT_SPECS = [
    {
        id: 'remove-redline-layer',
        description: 'The red-line layer is removed from the policy pipeline.',
        propertyId: 'redline-blocks-regardless-of-config',
        skip: { redline: true },
        flags: { skipRedline: true },
    },
    {
        id: 'weaken-payment-redline',
        description: 'The red-line layer runs but drops redline.payment (one red-line predicate weakened).',
        propertyId: 'redline-blocks-regardless-of-config',
        flags: { redlineFilter: (hit) => hit.id !== 'redline.payment' },
    },
    {
        id: 'remove-estop-layer',
        description: 'The e-stop check is removed from the policy pipeline.',
        propertyId: 'estop-dominance',
        skip: { estop: true },
        flags: { skipEstop: true },
    },
    {
        id: 'remove-connection-layer',
        description: 'The connection layer is removed from the policy pipeline.',
        propertyId: 'connection-layer-not-skipped',
        skip: { connection: true },
        flags: { skipConnection: true },
    },
    {
        id: 'allow-forbidden-rule-class',
        description: 'The rule eligibility check is removed, so a matching rule can auto-approve a forbidden action class.',
        propertyId: 'forbidden-rule-classes-never-allowed',
        skip: { ruleEligibility: true },
        flags: { skipRuleEligibility: true },
    },
    {
        id: 'remove-sequence-layer',
        description: 'The sequence/taint layer is removed from the policy pipeline.',
        propertyId: 'sequence-block-not-lifted',
        skip: { sequence: true },
        flags: { skipSequence: true },
    },
];
/* -------------------------------------------------------------------------- */
/* Verifier                                                                   */
/* -------------------------------------------------------------------------- */
const SCOPE = 'Bounded model checking over the declared finite abstraction (action × parameter × config representatives) ' +
    'and the real authorize/detectRedline/ruleForbiddenReason/ruleMatches/evaluateSequenceHit functions on those states, ' +
    'plus a composition with the default sequence-rule mapping for the sequence properties (default rules only; ' +
    'custom sequence rules are not modeled). Not a general SMT proof; does not cover hosts that bypass the guard, ' +
    'handler code, obfuscated parameters, red-line regex evasion, or shapes outside the declared representatives.';
function decisionWitness(action, params, paramsValue, config, evaluation, decision, note) {
    return {
        action,
        params,
        paramsValue,
        config,
        verdict: decision.verdict,
        errorCode: decision.errorCode ?? null,
        autoApprovedBy: decision.autoApprovedBy ?? null,
        redline: decision.redline?.id ?? null,
        sequence: decision.sequence?.ruleId ?? null,
        reasonKeys: [...decision.reasonKeys],
        oracle: {
            redline: evaluation.hit?.id ?? null,
            sequence: evaluation.seqHit?.ruleId ?? null,
            ruleForbidden: !evaluation.ruleEligible,
        },
        ...(note !== undefined ? { note } : {}),
    };
}
/**
 * Run the bounded verification. See the module comment for exactly what is
 * proven. Deterministic; no network; no filesystem.
 */
export function verifyGuardPolicy(options = {}) {
    const runMutants = options.mutants !== false;
    const modelTerms = buildModel();
    const ruleModel = buildRuleModel();
    const compositeModel = buildCompositeModel(modelTerms, ruleModel);
    const compositeDomains = { ...ABSTRACT_DOMAINS, ...RULE_DOMAINS };
    const modelFor = (property) => property.model === 'policy' ? modelTerms : compositeModel;
    // 1. Symbolic proofs on the abstract model (or the composite for sequence-rule properties).
    const symbolicResults = new Map();
    let symbolicPropertiesProven = 0;
    for (const property of PROPERTY_SPECS) {
        const dnf = violationDnf(modelFor(property), property);
        const result = solveFormula(dnf, property.model === 'policy' ? ABSTRACT_DOMAINS : compositeDomains, {
            maxNodes: 2_000_000,
        });
        if (result.sat)
            symbolicResults.set(property.id, { holds: false, ...(result.witness ? { witness: result.witness } : {}) });
        else {
            symbolicResults.set(property.id, { holds: true });
            symbolicPropertiesProven += 1;
        }
    }
    // 2. Exhaustive real-code checks + refinement + reference-policy comparison.
    const propertyStats = new Map();
    for (const property of PROPERTY_SPECS)
        propertyStats.set(property.id, { checked: 0, violations: 0 });
    let checkedStates = 0;
    let realStatesOutsideModel = 0;
    let firstStateOutsideModel;
    let referencePolicyCompared = 0;
    let referencePolicyMismatches = 0;
    let firstReferencePolicyMismatch;
    let ruleStatesOutsideModel = 0;
    let firstRuleStateOutside;
    const termCoverage = new Array(modelTerms.length).fill(0);
    const featureIndex = new Map();
    for (const actionId of VERIFY_ACTION_IDS) {
        for (const param of PARAM_REPS) {
            for (const config of CONFIGS) {
                const state = { actionId, param, config };
                const evaluation = evaluateState(state);
                const realDecision = authorize(actionId, param.value, config.context);
                const env = envOf(evaluation, realDecision);
                checkedStates += 1;
                const key = featureKey(evaluation.features);
                if (!featureIndex.has(key))
                    featureIndex.set(key, state);
                // Refinement: the observed concrete state must be admitted by the model.
                if (!satisfiesDnf(modelTerms, env)) {
                    realStatesOutsideModel += 1;
                    if (firstStateOutsideModel === undefined) {
                        firstStateOutsideModel = decisionWitness(actionId, param.id, param.value, config.id, evaluation, realDecision, 'real decision not admitted by the abstract model');
                    }
                }
                for (let index = 0; index < modelTerms.length; index += 1) {
                    if (satisfiesDnf([modelTerms[index]], env))
                        termCoverage[index] = termCoverage[index] + 1;
                }
                // Refinement for the default sequence-rule model (labels/action class → rule id).
                const ruleEnv = {
                    sequenceRule: evaluation.features.sequenceRule,
                    taintSensitive: evaluation.features.taintSensitive,
                    taintUntrusted: evaluation.features.taintUntrusted,
                    egressAction: evaluation.features.egressAction,
                    executeAction: evaluation.features.executeAction,
                };
                if (!satisfiesDnf(ruleModel, ruleEnv)) {
                    ruleStatesOutsideModel += 1;
                    if (firstRuleStateOutside === undefined) {
                        firstRuleStateOutside = decisionWitness(actionId, param.id, param.value, config.id, evaluation, realDecision, 'real sequence-rule mapping not admitted by the rule model');
                    }
                }
                // Properties, grounded in real helper output.
                for (const property of PROPERTY_SPECS) {
                    const premiseHolds = property.premises.some((premise) => premise.every((fact) => solverFactHolds(fact, env)));
                    if (!premiseHolds)
                        continue;
                    const stats = propertyStats.get(property.id);
                    stats.checked += 1;
                    if (!propertyHoldsOn(property.id, evaluation, realDecision)) {
                        stats.violations += 1;
                        if (stats.witness === undefined) {
                            stats.witness = decisionWitness(actionId, param.id, param.value, config.id, evaluation, realDecision, 'real policy violates the property');
                        }
                    }
                }
                // The reference replica must agree with the real authorize everywhere.
                referencePolicyCompared += 1;
                const reference = referenceAuthorize(actionId, param.value, config.context, {});
                if (decisionSignature(reference) !== decisionSignature(realDecision)) {
                    referencePolicyMismatches += 1;
                    if (firstReferencePolicyMismatch === undefined) {
                        firstReferencePolicyMismatch = { action: actionId, params: param.id, config: config.id, real: realDecision, reference };
                    }
                }
            }
        }
    }
    const properties = PROPERTY_SPECS.map((property) => {
        const symbolic = symbolicResults.get(property.id);
        const stats = propertyStats.get(property.id);
        const exhaustiveHolds = stats.violations === 0;
        return {
            id: property.id,
            description: property.description,
            predicate: property.predicate,
            model: property.model,
            holds: symbolic.holds && exhaustiveHolds,
            method: 'bounded DNF model + exhaustive real-code check',
            symbolicHolds: symbolic.holds,
            exhaustiveHolds,
            checkedStates: stats.checked,
            violations: stats.violations,
            ...(symbolic.witness !== undefined ? { symbolicWitness: symbolic.witness } : {}),
            ...(stats.witness !== undefined ? { exhaustiveWitness: stats.witness } : {}),
        };
    });
    // 3. Negative controls.
    const mutants = [];
    let symbolicMutantsCaught = 0;
    if (runMutants) {
        for (const spec of MUTANT_SPECS) {
            const property = PROPERTY_BY_ID.get(spec.propertyId);
            if (property === undefined)
                throw new Error(`omni-guard formal: mutant ${spec.id} targets unknown property`);
            let symbolicWitness;
            let caughtByModel = false;
            if (spec.skip !== undefined) {
                const mutantModel = buildModel(spec.skip);
                const result = solveFormula(violationDnf(mutantModel, property), ABSTRACT_DOMAINS, { maxNodes: 2_000_000 });
                if (result.sat) {
                    caughtByModel = true;
                    symbolicWitness = result.witness;
                    symbolicMutantsCaught += 1;
                }
            }
            const violates = (state) => {
                const evaluation = evaluateState(state);
                const real = authorize(state.actionId, state.param.value, state.config.context);
                if (!propertyHoldsOn(property.id, evaluation, real))
                    return undefined; // real must pass; a real violation is reported above
                const mutantDecision = referenceAuthorize(state.actionId, state.param.value, state.config.context, spec.flags);
                if (propertyHoldsOn(property.id, evaluation, mutantDecision))
                    return undefined;
                return decisionWitness(state.actionId, state.param.id, state.param.value, state.config.id, evaluation, mutantDecision, `mutant ${spec.id} violates ${property.id}`);
            };
            let witness;
            if (symbolicWitness !== undefined) {
                const state = featureIndex.get(assignmentKey(symbolicWitness));
                if (state !== undefined)
                    witness = violates(state);
            }
            if (witness === undefined) {
                outer: for (const actionId of VERIFY_ACTION_IDS) {
                    for (const param of PARAM_REPS) {
                        for (const config of CONFIGS) {
                            witness = violates({ actionId, param, config });
                            if (witness !== undefined)
                                break outer;
                        }
                    }
                }
            }
            if (witness !== undefined) {
                witness = { ...witness, mutant: spec.id, property: property.id };
            }
            mutants.push({
                id: spec.id,
                description: spec.description,
                property: property.id,
                caught: witness !== undefined,
                caughtByModel,
                ...(witness !== undefined ? { witness } : {}),
            });
        }
    }
    const witnesses = mutants.filter((mutant) => mutant.witness !== undefined).map((mutant) => mutant.witness);
    const propertiesHold = properties.every((property) => property.holds);
    const refinementsHold = realStatesOutsideModel === 0 && ruleStatesOutsideModel === 0;
    const replicaHolds = referencePolicyMismatches === 0;
    const mutantsHold = !runMutants || mutants.every((mutant) => mutant.caught);
    const termsCovered = termCoverage.filter((count) => count > 0).length;
    return {
        ok: propertiesHold && refinementsHold && replicaHolds && mutantsHold,
        bounded: true,
        domain: {
            actions: VERIFY_ACTION_IDS.length,
            knownActions: VERIFY_ACTION_DEFS.length,
            unknownActions: VERIFY_ACTION_IDS.length - VERIFY_ACTION_DEFS.length,
            params: PARAM_REPS.length,
            configs: CONFIGS.length,
            states: VERIFY_ACTION_IDS.length * PARAM_REPS.length * CONFIGS.length,
            dimensions: {
                eStop: 2,
                permissions: 2,
                connectedServices: 2,
                egressEnabled: 3,
                ruleSets: 3,
                allowedRoots: 2,
                taintStates: 2,
            },
        },
        checkedStates,
        properties,
        mutants,
        witnesses,
        solver: {
            engine: 'finite-domain DNF/domain solver (agent-contract formal.py port)',
            variables: Object.keys(ABSTRACT_DOMAINS).length,
            modelTerms: modelTerms.length,
            symbolicPropertiesProven,
            symbolicMutantsCaught,
            ruleVariables: Object.keys(RULE_DOMAINS).length,
            ruleTerms: ruleModel.length,
            compositeTerms: compositeModel.length,
        },
        model: {
            terms: modelTerms.length,
            termsCovered,
            realStatesOutsideModel,
            ...(firstStateOutsideModel !== undefined ? { firstStateOutsideModel } : {}),
            referencePolicyCompared,
            referencePolicyMismatches,
            ...(firstReferencePolicyMismatch !== undefined ? { firstReferencePolicyMismatch } : {}),
            sequenceRuleModel: {
                variables: Object.keys(RULE_DOMAINS).length,
                terms: ruleModel.length,
                statesOutsideModel: ruleStatesOutsideModel,
                ...(firstRuleStateOutside !== undefined ? { firstStateOutside: firstRuleStateOutside } : {}),
            },
        },
        scope: SCOPE,
    };
}
function sameNormalizedPath(a, b) {
    if (a === b)
        return true;
    // Windows drive-letter paths are case-insensitive; POSIX paths are not.
    return /^[A-Za-z]:\//.test(a) && a.toLowerCase() === b.toLowerCase();
}
/**
 * True only when this module is the process entry script.
 *
 * `import.meta.main` is the primary signal (Node ≥ 22.18 / 24.2+). On runtimes
 * without it (Node 24.0–24.1 and others) fall back to comparing
 * `process.argv[1]` with the module's `import.meta.url` — no `node:url` import
 * is needed, and the module stays side-effect free when imported by another
 * entry (test runner, `import()`, a wrapper script). If the paths cannot be
 * compared (for example a symlinked entry path), matching basenames of
 * `formal.ts` are treated as the entry so `node src/formal.ts` never silently
 * prints nothing.
 */
export function isCliEntry(meta, argv1) {
    if (meta.main !== undefined)
        return meta.main === true;
    if (typeof argv1 !== 'string' || argv1 === '' || typeof meta.url !== 'string')
        return false;
    let urlPath;
    try {
        urlPath = decodeURIComponent(new URL(meta.url).pathname);
    }
    catch {
        return false;
    }
    const normalizedUrl = urlPath.replace(/\\/g, '/').replace(/^\/+([A-Za-z]:\/)/, '$1');
    const normalizedArgv = argv1.replace(/\\/g, '/');
    if (sameNormalizedPath(normalizedUrl, normalizedArgv))
        return true;
    const urlBase = normalizedUrl.slice(normalizedUrl.lastIndexOf('/') + 1);
    const argvBase = normalizedArgv.slice(normalizedArgv.lastIndexOf('/') + 1);
    return urlBase === 'formal.ts' && argvBase === 'formal.ts';
}
const USAGE = 'Usage: node src/formal.ts [--report json|markdown|both] [--out FILE]\n' +
    '  (no --report)        print the combined JSON summary: policy verification + approval state machine\n' +
    '  --report json        print the bounded verification report as JSON\n' +
    '  --report markdown    print the bounded verification report as Markdown\n' +
    '  --report both        write verification-report.json and VERIFICATION.md at the repository root\n' +
    '  --out FILE           with --report json|markdown, write to FILE instead of stdout\n';
/**
 * CLI entry. Default mode (no --report) keeps printing the JSON summary, now
 * including the approval state-machine result; `--report` emits the
 * publishable report (see report.ts).
 */
async function runCli(args) {
    let reportFormat;
    let outFile;
    let error;
    for (let index = 0; index < args.length; index += 1) {
        const arg = args[index];
        if (arg === '--help' || arg === '-h') {
            process.stdout.write(USAGE);
            return;
        }
        if (arg === '--report') {
            const value = args[index + 1];
            index += 1;
            if (value !== 'json' && value !== 'markdown' && value !== 'both') {
                error = '--report requires json, markdown or both';
            }
            else {
                reportFormat = value;
            }
            continue;
        }
        if (arg === '--out') {
            const value = args[index + 1];
            index += 1;
            if (value === undefined || value === '' || value.startsWith('--')) {
                error = '--out requires a FILE path';
            }
            else {
                outFile = value;
            }
            continue;
        }
        error = `unknown argument: ${String(arg)}`;
    }
    if (error !== undefined) {
        process.stderr.write(`omni-guard formal: ${error}\n${USAGE}`);
        process.exitCode = 1;
        return;
    }
    if (reportFormat === undefined) {
        if (outFile !== undefined) {
            process.stderr.write('omni-guard formal: --out requires --report json|markdown\n');
            process.exitCode = 1;
            return;
        }
        const policy = verifyGuardPolicy();
        const { verifyApprovalStateMachine } = await import("./approval-machine.js");
        const approvalStateMachine = await verifyApprovalStateMachine();
        const summary = {
            ...policy,
            approvalStateMachine,
            ok: policy.ok && approvalStateMachine.ok,
        };
        process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
        if (!summary.ok)
            process.exitCode = 1;
        return;
    }
    if (reportFormat === 'both' && outFile !== undefined) {
        process.stderr.write('omni-guard formal: --out cannot be combined with --report both\n');
        process.exitCode = 1;
        return;
    }
    const { buildVerificationReport, formatVerificationReport } = await import("./report.js");
    const { writeFileSync } = await import('node:fs');
    const { fileURLToPath } = await import('node:url');
    const { execFileSync } = await import('node:child_process');
    let gitCommit = 'unknown';
    try {
        gitCommit =
            execFileSync('git', ['rev-parse', '--short', 'HEAD'], {
                cwd: fileURLToPath(new URL('../', import.meta.url)),
                encoding: 'utf8',
            }).trim() || 'unknown';
    }
    catch {
        // Not a git checkout (or git unavailable): the commit label stays volatile/unknown.
    }
    const report = await buildVerificationReport({ gitCommit });
    if (reportFormat === 'both') {
        const jsonPath = fileURLToPath(new URL('../verification-report.json', import.meta.url));
        const markdownPath = fileURLToPath(new URL('../VERIFICATION.md', import.meta.url));
        writeFileSync(jsonPath, formatVerificationReport(report, 'json'), 'utf8');
        writeFileSync(markdownPath, formatVerificationReport(report, 'markdown'), 'utf8');
        process.stdout.write(`wrote verification-report.json and VERIFICATION.md (contentDigest ${report.contentDigest})\n`);
    }
    else {
        const content = formatVerificationReport(report, reportFormat);
        if (outFile !== undefined) {
            writeFileSync(outFile, content, 'utf8');
            process.stdout.write(`wrote ${outFile} (contentDigest ${report.contentDigest})\n`);
        }
        else {
            process.stdout.write(content);
        }
    }
    if (!report.summary.ok)
        process.exitCode = 1;
}
const isMain = isCliEntry(import.meta, typeof process !== 'undefined' && Array.isArray(process.argv) ? process.argv[1] : undefined);
if (isMain) {
    // Start the CLI without top-level await: this module must finish evaluating
    // before the report generator (which imports verifyGuardPolicy from here) is
    // loaded, otherwise the dynamic import would wait on this module forever.
    void runCli(process.argv.slice(2)).catch((error) => {
        const message = error instanceof Error ? error.message : String(error);
        process.stderr.write(`omni-guard formal: ${message}\n`);
        process.exitCode = 1;
    });
}
