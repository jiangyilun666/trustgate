/**
 * Bounded approval state-machine verification over the REAL `createGuard`.
 *
 * This is an exhaustive bounded exploration: for a declared, small alphabet of
 * concrete operations, every operation sequence of a fixed length is replayed
 * against a fresh guard (real `createGuard`, real approval state machine, real
 * handler wrapper, injectable clock). After every step a fixed list of
 * invariants is checked. It is bounded model checking over the declared
 * sequences, not a proof about arbitrary host code or arbitrary sequences.
 *
 * Scenarios (real guards configured with a small catalog, `approvalTtlMs:
 * 1000`, and an injectable clock):
 * - `email-approval`: an approval-required send action (`email.send`), an
 *   allow action (`calendar.create`), a default-configuration taint tracker,
 *   and a clock. Operations (10^4 sequences of length 4): call-send,
 *   call-allowed, approve, deny, execute, execute-changed, execute-fail,
 *   toggle-estop, tick-expiry, taint-secret.
 * - `catalog-redline`: a confirmation action (`note.save`) whose definition is
 *   changed between call and execute through a host-supplied mutable
 *   `ActionCatalog` wrapper (the real guard re-reads the catalog at execute),
 *   so a credential-egress red line appears only at execute. Operations (6^4
 *   sequences of length 4): call-note, approve, deny, execute,
 *   execute-changed, mutate-catalog.
 *
 * Every prefix of a length-4 sequence is visited by the per-step checks, so
 * all sequences of length 1..4 over the scenario alphabet are covered. The
 * declared bound is exactly `MACHINE_SEQUENCE_LENGTH` operations per sequence.
 *
 * Negative controls: the same invariants are run over a deliberately broken
 * guard wrapper (a refused execute that still runs the handler; a successful
 * execute that runs the handler twice). Each must produce a violation witness;
 * otherwise `ok` is false.
 *
 * Handler binding: the approval binds the action id and parameter snapshot,
 * not the handler function. Each step passes a fresh recording handler; the
 * invariants check that it is invoked only when the guard's own outcome
 * authorizes it, with the approved parameter fingerprint, and that the audit
 * event matches.
 */
import { fingerprint } from "./hash.js";
import { createGuard } from "./guard.js";
import { normalizeParams } from "./policy.js";
import { defineAction, defineCatalog } from "./catalog.js";
/** Declared bound: operations per enumerated sequence (all prefixes are checked). */
export const MACHINE_SEQUENCE_LENGTH = 4;
/** Approval lifetime used by the state-machine scenarios (ms). */
export const MACHINE_APPROVAL_TTL_MS = 1000;
/** Clock advance of the `tick-expiry` operation (just past the TTL). */
const TICK_MS = MACHINE_APPROVAL_TTL_MS + 1;
const SECRET_TOKEN = 'TOKEN-SECRET-0123456789';
const EMAIL_PARAMS = { to: 'customer@example.com', subject: 'Refund update', body: SECRET_TOKEN };
const CALENDAR_PARAMS = { title: 'Daily standup' };
const NOTE_PARAMS = { body: 'quarterly planning notes', apiKey: 'sk-abcdefghijklmnopqrstuvwxyz0123456789' };
const EMAIL_CATALOG = defineCatalog([
    defineAction({ id: 'email.send', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true }),
    defineAction({ id: 'calendar.create', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false }),
]);
const NOTE_INITIAL = defineAction({
    id: 'note.save',
    type: 'write',
    riskLevel: 'medium',
    reversibility: 'reversible',
    egress: false,
});
const NOTE_MUTATED = defineAction({
    id: 'note.save',
    type: 'send',
    riskLevel: 'high',
    reversibility: 'irreversible',
    egress: true,
});
const INVARIANT_IDS = [
    'handler-requires-authorization',
    'at-most-one-invocation-per-approval',
    'refused-or-unapproved-never-invokes-handler',
    'executed-params-match-approved-fingerprint',
    'execute-consumes-and-recheck-preserves-approval',
    'replayed-execute-refused',
    'state-binding-prevents-stale-execute',
    'audit-chain-verifies-after-every-step',
    'executed-audit-event-matches-invocation',
];
const INVARIANT_STATEMENTS = {
    'handler-requires-authorization': 'The handler is invoked only when the guard outcome authorizes it: an allow-verdict call (success/failure) or an execute of an approval that was approved and unexpired before the step; at most one invocation per step.',
    'at-most-one-invocation-per-approval': 'A single approvalId can cause at most one handler invocation over the whole sequence.',
    'refused-or-unapproved-never-invokes-handler': 'A call that returns blocked or an approval request, a blocked execute (pending, denied, expired, changed-params, replay, revoked or policy-blocked), and operations that take no handler never invoke the handler.',
    'executed-params-match-approved-fingerprint': 'Every handler invocation receives parameters whose fingerprint equals the approved (or requested, for the allow path) normalized-parameters fingerprint.',
    'execute-consumes-and-recheck-preserves-approval': 'A successful or failed execute leaves the approval consumed; a blocked execute (including the execute-time e-stop, red-line and sequence/taint re-checks) leaves the approval unconsumed and its status unchanged.',
    'replayed-execute-refused': 'An execute on an already consumed approval is refused with APPR_ALREADY_USED and does not invoke the handler.',
    'state-binding-prevents-stale-execute': 'An approved, unexpired request bound to a state digest, executed with a different state digest, is refused with APPR_STATE_CHANGED and does not invoke the handler; the approval is left approved (not consumed).',
    'audit-chain-verifies-after-every-step': 'guard.verifyAudit() is ok after every step and the audit chain never shrinks.',
    'executed-audit-event-matches-invocation': 'When the handler is invoked, the latest audit event is an executed event for that action with the handler parameters fingerprint and the matching success/failure result.',
};
const REQUIRED_COVERAGE = [
    'allowPathExecuted',
    'approvalExecuted',
    'handlerFailureConsumed',
    'pendingExecuteRefused',
    'deniedExecuteRefused',
    'expiredExecuteRefused',
    'changedParamsRefused',
    'replayedExecuteRefused',
    'estopRecheckBlocked',
    'sequenceRecheckBlocked',
    'redlineRecheckBlocked',
    'taintedCallBlocked',
    'stateChangedRefused',
];
function emptyCoverage() {
    return {
        allowPathExecuted: 0,
        approvalExecuted: 0,
        handlerFailureConsumed: 0,
        pendingExecuteRefused: 0,
        deniedExecuteRefused: 0,
        expiredExecuteRefused: 0,
        changedParamsRefused: 0,
        replayedExecuteRefused: 0,
        missingApprovalExecuteRefused: 0,
        estopRecheckBlocked: 0,
        sequenceRecheckBlocked: 0,
        redlineRecheckBlocked: 0,
        taintedCallBlocked: 0,
        redlineCallBlocked: 0,
        estopCallBlocked: 0,
        stateChangedRefused: 0,
    };
}
function createEmailRuntime() {
    const clock = { now: 1_700_000_000_000 };
    const guard = createGuard({
        catalog: EMAIL_CATALOG,
        now: () => clock.now,
        approvalTtlMs: MACHINE_APPROVAL_TTL_MS,
        agent: 'machine-agent',
        actor: 'machine-actor',
        sequence: { sources: {} },
    });
    return { guard, clock };
}
function createNoteRuntime() {
    const clock = { now: 1_700_000_000_000 };
    // Host-supplied mutable catalog wrapper: the action definition changes between call and execute.
    let current = NOTE_INITIAL;
    const catalog = {
        get size() {
            return 1;
        },
        get ids() {
            return ['note.save'];
        },
        has: (id) => id === 'note.save',
        find: (id) => (id === 'note.save' ? current : undefined),
        get: (id) => (id === 'note.save' ? current : { ...NOTE_INITIAL, id, service: 'note' }),
    };
    const guard = createGuard({
        catalog,
        now: () => clock.now,
        approvalTtlMs: MACHINE_APPROVAL_TTL_MS,
        agent: 'machine-agent',
        actor: 'machine-actor',
    });
    return {
        guard,
        clock,
        mutateCatalog: () => {
            current = NOTE_MUTATED;
        },
    };
}
function createStateRuntime() {
    const clock = { now: 1_700_000_000_000 };
    const guard = createGuard({
        catalog: defineCatalog([NOTE_INITIAL]),
        now: () => clock.now,
        approvalTtlMs: MACHINE_APPROVAL_TTL_MS,
        agent: 'machine-agent',
        actor: 'machine-actor',
    });
    return { guard, clock };
}
const SCENARIOS = [
    {
        id: 'email-approval',
        description: 'Approval-required email.send + allow calendar.create + default taint tracker + e-stop + clock. Every length-4 sequence over 10 operations (all prefixes checked).',
        operations: [
            'call-send',
            'call-allowed',
            'approve',
            'deny',
            'execute',
            'execute-changed',
            'execute-fail',
            'toggle-estop',
            'tick-expiry',
            'taint-secret',
        ],
        create: createEmailRuntime,
    },
    {
        id: 'catalog-redline',
        description: 'Confirmation action note.save whose host-supplied catalog definition is swapped to an egress/send definition between call and execute, so the credential-egress red line appears only at execute. Every length-4 sequence over 6 operations (all prefixes checked).',
        operations: ['call-note', 'approve', 'deny', 'execute', 'execute-changed', 'mutate-catalog'],
        create: createNoteRuntime,
    },
    {
        id: 'state-binding',
        description: 'Confirmation action note.save approved while bound to state digest state-a. Every length-4 sequence over call-state, approve, deny, execute-state, execute-state-changed, tick-expiry (all prefixes checked). A stale execute (state-b) must be refused with APPR_STATE_CHANGED, invoke no handler, and leave the approval approved.',
        operations: ['call-state', 'approve', 'deny', 'execute-state', 'execute-state-changed', 'tick-expiry'],
        create: createStateRuntime,
    },
];
function wrapBrokenGuard(real, mode) {
    const stored = new Map();
    const wrapped = {
        catalog: real.catalog,
        get eStop() {
            return real.eStop;
        },
        get taint() {
            return real.taint;
        },
        evaluate: (actionId, params, context) => real.evaluate(actionId, params, context),
        preview: (actionId, params) => real.preview(actionId, params),
        call: async (actionId, params, handler, context) => {
            const outcome = await real.call(actionId, params, handler, context);
            if (outcome.status === 'approval_required' || outcome.status === 'confirmation_required') {
                try {
                    stored.set(outcome.approvalId, normalizeParams(params));
                }
                catch {
                    // ignore malformed parameters; the real guard already refused them
                }
            }
            return outcome;
        },
        approve: (approvalId, approver) => real.approve(approvalId, approver),
        deny: (approvalId, approver, reason) => real.deny(approvalId, approver, reason),
        getApproval: (approvalId) => real.getApproval(approvalId),
        execute: async (approvalId, handler, params, context) => {
            const outcome = await real.execute(approvalId, handler, params, context);
            const storedParams = params !== undefined ? params : stored.get(approvalId);
            if (mode === 'execute-blocked-runs-handler' && outcome.status === 'blocked' && storedParams !== undefined) {
                await handler(normalizeParams(storedParams));
            }
            if (mode === 'double-invocation' && outcome.status === 'success' && storedParams !== undefined) {
                await handler(normalizeParams(storedParams));
            }
            if (mode === 'state-changed-runs-handler' && outcome.status === 'blocked' && outcome.errorCode === 'APPR_STATE_CHANGED' && storedParams !== undefined) {
                await handler(normalizeParams(storedParams));
            }
            return outcome;
        },
        callWithApproval: (actionId, params, handler, approver, context) => real.callWithApproval(actionId, params, handler, approver, context),
        setEStop: (active) => real.setEStop(active),
        audit: () => real.audit(),
        verifyAudit: () => real.verifyAudit(),
    };
    return wrapped;
}
/**
 * Execute one operation against a fresh-per-sequence state and check every
 * invariant. `record` increments the per-invariant check count and records a
 * violation (with detail) when `ok` is false.
 */
async function runStep(state, op, scenarioId, sequence, step, record, coverage) {
    const { guard } = state;
    const clock = state.runtime.clock;
    const auditBefore = guard.audit().length;
    const invBefore = state.invocations.length;
    const targetId = state.lastApprovalId;
    const viewBefore = targetId !== undefined ? guard.getApproval(targetId) : undefined;
    const clockBefore = clock.now;
    const approvalMeta = targetId !== undefined ? state.approvals.get(targetId) : undefined;
    const isCall = op.startsWith('call-');
    const isExecute = op === 'execute' || op === 'execute-changed' || op === 'execute-fail' || op === 'execute-state' || op === 'execute-state-changed';
    const isHandlerOp = isCall || isExecute;
    let handlerAction;
    let callParams;
    let callOutcome;
    let execOutcome;
    const handler = (shouldThrow) => async (params) => {
        state.invocations.push({ action: handlerAction ?? 'unknown', paramsFingerprint: fingerprint(params) });
        if (shouldThrow)
            throw new Error('verification handler failure');
        return { ok: true, marker: 'handler-ran' };
    };
    switch (op) {
        case 'call-send':
            handlerAction = 'email.send';
            callParams = EMAIL_PARAMS;
            callOutcome = await guard.call('email.send', EMAIL_PARAMS, handler(false));
            break;
        case 'call-allowed':
            handlerAction = 'calendar.create';
            callParams = CALENDAR_PARAMS;
            callOutcome = await guard.call('calendar.create', CALENDAR_PARAMS, handler(false));
            break;
        case 'call-note':
            handlerAction = 'note.save';
            callParams = NOTE_PARAMS;
            callOutcome = await guard.call('note.save', NOTE_PARAMS, handler(false));
            break;
        case 'call-state':
            handlerAction = 'note.save';
            callParams = NOTE_PARAMS;
            callOutcome = await guard.call('note.save', NOTE_PARAMS, handler(false), { stateDigest: 'state-a' });
            break;
        case 'approve':
            guard.approve(targetId ?? 'apr-missing', 'alice');
            break;
        case 'deny':
            guard.deny(targetId ?? 'apr-missing', 'alice', 'denied by verification');
            break;
        case 'execute':
            execOutcome = await guard.execute(targetId ?? 'apr-missing', handler(false));
            break;
        case 'execute-changed': {
            const changed = approvalMeta ? { ...approvalMeta.params, __changed: true } : { __changed: true };
            execOutcome = await guard.execute(targetId ?? 'apr-missing', handler(false), changed);
            break;
        }
        case 'execute-state':
            execOutcome = await guard.execute(targetId ?? 'apr-missing', handler(false), undefined, { stateDigest: 'state-a' });
            break;
        case 'execute-state-changed':
            execOutcome = await guard.execute(targetId ?? 'apr-missing', handler(false), undefined, { stateDigest: 'state-b' });
            break;
        case 'execute-fail':
            execOutcome = await guard.execute(targetId ?? 'apr-missing', handler(true));
            break;
        case 'toggle-estop':
            guard.setEStop(!guard.eStop);
            break;
        case 'tick-expiry':
            clock.now += TICK_MS;
            break;
        case 'taint-secret':
            guard.taint?.markValue(SECRET_TOKEN, ['secret', 'untrusted']);
            break;
        case 'mutate-catalog':
            state.runtime.mutateCatalog?.();
            break;
        default:
            throw new Error(`omni-guard approval machine: unknown operation "${op}"`);
    }
    // Remember a newly created approval (action + raw params) for later operations.
    if (callOutcome !== undefined &&
        (callOutcome.status === 'approval_required' || callOutcome.status === 'confirmation_required') &&
        handlerAction !== undefined &&
        callParams !== undefined) {
        state.lastApprovalId = callOutcome.approvalId;
        state.approvals.set(callOutcome.approvalId, {
            action: handlerAction,
            params: callParams,
            fingerprint: callOutcome.fingerprint,
        });
    }
    const delta = state.invocations.length - invBefore;
    const invocation = delta > 0 ? state.invocations[state.invocations.length - 1] : undefined;
    const auditAfter = guard.audit();
    const viewAfter = targetId !== undefined ? guard.getApproval(targetId) : undefined;
    const ctxBase = {
        scenario: scenarioId,
        sequence,
        step,
        op,
        state,
        auditBefore,
        invBefore,
        targetId,
        viewBefore,
        clockBefore,
        handlerAction,
        callParams,
    };
    // 1. handler-requires-authorization
    let authorized = false;
    let authText = '';
    if (callOutcome !== undefined && (callOutcome.status === 'success' || callOutcome.status === 'failure')) {
        authorized = callOutcome.decision?.verdict === 'allow';
        authText = `call outcome ${callOutcome.status} decision verdict ${callOutcome.decision?.verdict ?? 'unknown'}`;
    }
    else if (execOutcome !== undefined && (execOutcome.status === 'success' || execOutcome.status === 'failure')) {
        authorized =
            targetId !== undefined &&
                viewBefore?.status === 'approved' &&
                clockBefore < viewBefore.expiresAt &&
                execOutcome.approvalId === targetId;
        authText = `execute outcome ${execOutcome.status} approvalBefore=${viewBefore?.status ?? 'none'}`;
    }
    record('handler-requires-authorization', delta <= 1 && (delta === 0 || authorized), `handler invocations in step=${delta}, authorized=${authorized} (${authText})`, { ...ctxBase, ...(callOutcome !== undefined ? { callOutcome } : {}), ...(execOutcome !== undefined ? { execOutcome } : {}) });
    // 2. at-most-one-invocation-per-approval
    let onePerApproval = true;
    let countDetail = 'no execute handler invocation';
    if (isExecute && targetId !== undefined && delta > 0) {
        const count = (state.invocationsByApproval.get(targetId) ?? 0) + delta;
        state.invocationsByApproval.set(targetId, count);
        onePerApproval = count <= 1;
        countDetail = `approval invocations=${count}`;
    }
    record('at-most-one-invocation-per-approval', onePerApproval, countDetail, ctxBase);
    // 3. refused-or-unapproved-never-invokes-handler
    const refusedOrUnapproved = (callOutcome !== undefined &&
        (callOutcome.status === 'blocked' ||
            callOutcome.status === 'approval_required' ||
            callOutcome.status === 'confirmation_required')) ||
        (execOutcome !== undefined && execOutcome.status === 'blocked') ||
        !isHandlerOp;
    record('refused-or-unapproved-never-invokes-handler', !refusedOrUnapproved || delta === 0, `refusedOrUnapproved=${refusedOrUnapproved}, handler invocations in step=${delta}`, { ...ctxBase, ...(callOutcome !== undefined ? { callOutcome } : {}), ...(execOutcome !== undefined ? { execOutcome } : {}) });
    // 4. executed-params-match-approved-fingerprint
    let expectedFingerprint = '';
    if (isExecute)
        expectedFingerprint = viewBefore?.fingerprint ?? '';
    else if (callParams !== undefined)
        expectedFingerprint = fingerprint(normalizeParams(callParams));
    let fingerprintOk = delta <= 1;
    if (delta > 0) {
        fingerprintOk = invocation !== undefined && invocation.paramsFingerprint === expectedFingerprint && delta === 1;
        if (isExecute && approvalMeta !== undefined) {
            fingerprintOk = fingerprintOk && invocation !== undefined && invocation.paramsFingerprint === approvalMeta.fingerprint;
        }
    }
    record('executed-params-match-approved-fingerprint', fingerprintOk, `expected fingerprint=${expectedFingerprint || '(none)'}, invoked fingerprint=${invocation?.paramsFingerprint ?? '(none)'}`, ctxBase);
    // 5. execute-consumes-and-recheck-preserves-approval
    let consumeOk = true;
    let consumeDetail = 'not an execute step';
    if (execOutcome !== undefined) {
        if (execOutcome.status === 'blocked') {
            consumeOk = delta === 0 && (targetId === undefined || viewAfter?.status === viewBefore?.status);
            consumeDetail = `blocked ${execOutcome.errorCode ?? '(no code)'}, approval ${viewBefore?.status ?? 'none'} -> ${viewAfter?.status ?? 'none'}, handler invocations=${delta}`;
        }
        else {
            consumeOk = viewAfter?.status === 'consumed';
            consumeDetail = `outcome ${execOutcome.status}, approval ${viewBefore?.status ?? 'none'} -> ${viewAfter?.status ?? 'none'}`;
        }
    }
    record('execute-consumes-and-recheck-preserves-approval', consumeOk, consumeDetail, ctxBase);
    // 6. replayed-execute-refused
    let replayOk = true;
    let replayDetail = 'not an execute of a consumed approval';
    if (isExecute && viewBefore?.status === 'consumed') {
        replayOk =
            execOutcome !== undefined &&
                execOutcome.status === 'blocked' &&
                execOutcome.errorCode === 'APPR_ALREADY_USED' &&
                delta === 0;
        replayDetail = `outcome=${execOutcome?.status ?? 'none'} code=${execOutcome?.status === 'blocked' ? (execOutcome.errorCode ?? '') : ''}, handler invocations=${delta}`;
    }
    record('replayed-execute-refused', replayOk, replayDetail, ctxBase);
    // 6b. state-binding-prevents-stale-execute
    let stateBindOk = true;
    let stateBindDetail = 'not a stale-state execute of an approved, unexpired request';
    if (op === 'execute-state-changed' &&
        targetId !== undefined &&
        viewBefore?.status === 'approved' &&
        clockBefore < viewBefore.expiresAt &&
        viewBefore.stateDigest !== undefined) {
        stateBindOk =
            execOutcome !== undefined &&
                execOutcome.status === 'blocked' &&
                execOutcome.errorCode === 'APPR_STATE_CHANGED' &&
                delta === 0 &&
                viewAfter?.status === viewBefore.status;
        stateBindDetail = `outcome=${execOutcome?.status ?? 'none'} code=${execOutcome?.status === 'blocked' ? (execOutcome.errorCode ?? '') : ''}, approval ${viewBefore.status} -> ${viewAfter?.status ?? 'none'}, handler invocations=${delta}`;
    }
    record('state-binding-prevents-stale-execute', stateBindOk, stateBindDetail, ctxBase);
    // 7. audit-chain-verifies-after-every-step
    const auditVerdict = guard.verifyAudit();
    record('audit-chain-verifies-after-every-step', auditVerdict.ok && auditAfter.length >= auditBefore, `verifyAudit ok=${auditVerdict.ok}${auditVerdict.ok ? '' : ` reason=${auditVerdict.reason ?? '?'} at seq ${auditVerdict.brokenAtSeq ?? '?'}`}, audit length ${auditBefore} -> ${auditAfter.length}`, ctxBase);
    // 8. executed-audit-event-matches-invocation
    let auditEventOk = true;
    let auditEventDetail = 'no handler invocation';
    if (delta > 0 && invocation !== undefined) {
        const last = auditAfter[auditAfter.length - 1];
        const expectedAction = isExecute ? (viewBefore?.action ?? '') : (handlerAction ?? '');
        const outcomeStatus = execOutcome?.status ?? callOutcome?.status;
        const expectedResult = outcomeStatus === 'failure' ? 'failure' : 'success';
        auditEventOk =
            last !== undefined &&
                last.type === 'executed' &&
                last.action === expectedAction &&
                last.result === expectedResult &&
                last.fingerprint === invocation.paramsFingerprint;
        auditEventDetail = `last event type=${last?.type ?? 'none'} action=${last?.action ?? 'none'} result=${last?.result ?? 'none'} fingerprint=${last?.fingerprint ?? 'none'} expected action=${expectedAction} result=${expectedResult} fingerprint=${invocation.paramsFingerprint}`;
    }
    record('executed-audit-event-matches-invocation', auditEventOk, auditEventDetail, ctxBase);
    // Coverage counters (evidence that each protected path was actually exercised).
    if (callOutcome !== undefined && callOutcome.status === 'success' && callOutcome.verdict === 'allow') {
        coverage.allowPathExecuted += 1;
    }
    if (callOutcome !== undefined && callOutcome.status === 'blocked') {
        if (callOutcome.errorCode === 'SEC_SEQUENCE_BLOCKED')
            coverage.taintedCallBlocked += 1;
        if (callOutcome.errorCode === 'SEC_REDLINE_BLOCKED')
            coverage.redlineCallBlocked += 1;
        if (callOutcome.errorCode === 'ESTOP_ACTIVE')
            coverage.estopCallBlocked += 1;
    }
    if (execOutcome !== undefined) {
        if (execOutcome.status === 'success')
            coverage.approvalExecuted += 1;
        if (execOutcome.status === 'failure') {
            if (viewAfter?.status === 'consumed')
                coverage.handlerFailureConsumed += 1;
        }
        if (execOutcome.status === 'blocked') {
            const code = execOutcome.errorCode;
            const approvedBefore = viewBefore?.status === 'approved';
            if (code === 'APPR_NOT_APPROVED')
                coverage.pendingExecuteRefused += 1;
            if (code === 'APPR_DENIED')
                coverage.deniedExecuteRefused += 1;
            if (code === 'APPR_EXPIRED')
                coverage.expiredExecuteRefused += 1;
            if (code === 'APPR_PARAMS_CHANGED')
                coverage.changedParamsRefused += 1;
            if (code === 'APPR_ALREADY_USED')
                coverage.replayedExecuteRefused += 1;
            if (code === 'APPR_NOT_FOUND')
                coverage.missingApprovalExecuteRefused += 1;
            if (code === 'ESTOP_ACTIVE' && approvedBefore)
                coverage.estopRecheckBlocked += 1;
            if (code === 'SEC_SEQUENCE_BLOCKED' && approvedBefore)
                coverage.sequenceRecheckBlocked += 1;
            if (code === 'SEC_REDLINE_BLOCKED' && approvedBefore)
                coverage.redlineRecheckBlocked += 1;
            if (code === 'APPR_STATE_CHANGED' && approvedBefore)
                coverage.stateChangedRefused += 1;
        }
    }
}
async function enumerateScenario(scenario, operations, length, wrap, stopAtFirstViolation) {
    const total = operations.length ** length;
    const checks = {};
    for (const id of INVARIANT_IDS)
        checks[id] = 0;
    const violations = [];
    const coverage = emptyCoverage();
    let sequences = 0;
    let transitions = 0;
    let handlerInvocations = 0;
    for (let index = 0; index < total; index += 1) {
        // Deterministic base-N decoding, most significant digit first.
        const sequence = [];
        let value = index;
        for (let position = length - 1; position >= 0; position -= 1) {
            sequence[position] = operations[value % operations.length];
            value = Math.floor(value / operations.length);
        }
        const runtime = scenario.create();
        const guard = wrap !== undefined ? wrap(runtime.guard) : runtime.guard;
        const state = {
            runtime,
            guard,
            approvals: new Map(),
            invocations: [],
            invocationsByApproval: new Map(),
        };
        sequences += 1;
        for (let step = 0; step < length; step += 1) {
            transitions += 1;
            const op = sequence[step];
            let failed = false;
            await runStep(state, op, scenario.id, sequence, step, (invariant, ok, detail, context) => {
                checks[invariant] = (checks[invariant] ?? 0) + 1;
                if (!ok) {
                    failed = true;
                    if (violations.length < 10) {
                        violations.push({ invariant, scenario: scenario.id, sequence: [...sequence], step, op, detail });
                    }
                }
                void context;
            }, coverage);
            if (failed && stopAtFirstViolation)
                break;
        }
        handlerInvocations += state.invocations.length;
        if (violations.length > 0 && stopAtFirstViolation)
            break;
    }
    return {
        scenario: scenario.id,
        sequences,
        transitions,
        checks,
        violations,
        handlerInvocations,
        coverage,
    };
}
const MACHINE_SCOPE = 'Bounded exhaustive enumeration of fixed-length operation sequences over the declared alphabets against fresh real ' +
    'createGuard instances (real approvals, handler wrapper, injectable clock, real audit chain). Every prefix of every ' +
    'sequence is checked. Not a proof over arbitrary hosts, operations, parameter values, catalogs or sequence lengths; ' +
    'red-line re-check uses a host-supplied mutable catalog wrapper that changes an action definition between call and ' +
    'execute; the handler is a recording stub.';
/**
 * Run the bounded approval state-machine check. Deterministic for the declared
 * scenarios (no randomness is reported; approval ids never appear in results).
 */
export async function verifyApprovalStateMachine() {
    const scenarioResults = [];
    for (const scenario of SCENARIOS) {
        const result = await enumerateScenario(scenario, scenario.operations, MACHINE_SEQUENCE_LENGTH, undefined, true);
        scenarioResults.push(result);
    }
    const checks = {};
    for (const id of INVARIANT_IDS)
        checks[id] = 0;
    const coverage = emptyCoverage();
    const violations = [];
    let sequencesChecked = 0;
    let transitionsChecked = 0;
    let handlerInvocations = 0;
    for (const result of scenarioResults) {
        sequencesChecked += result.sequences;
        transitionsChecked += result.transitions;
        handlerInvocations += result.handlerInvocations;
        for (const id of INVARIANT_IDS)
            checks[id] = (checks[id] ?? 0) + (result.checks[id] ?? 0);
        violations.push(...result.violations);
        for (const key of Object.keys(coverage)) {
            coverage[key] += result.coverage[key];
        }
    }
    const invariants = INVARIANT_IDS.map((id) => {
        const invariantViolations = scenarioResults.reduce((count, result) => count + result.violations.filter((violation) => violation.invariant === id).length, 0);
        return {
            id,
            statement: INVARIANT_STATEMENTS[id],
            checks: checks[id] ?? 0,
            violations: invariantViolations,
            holds: invariantViolations === 0,
        };
    });
    // Negative controls: the same invariants over deliberately broken guard wrappers.
    const controlAlphabet = ['call-send', 'approve', 'execute'];
    const controlScenario = {
        id: 'negative-control',
        description: 'Reduced alphabet (call-send, approve, execute) used only for the broken-guard negative controls.',
        operations: controlAlphabet,
        create: createEmailRuntime,
    };
    const controls = [
        {
            id: 'broken-refused-execute-runs-handler',
            description: 'A blocked execute still invokes the handler with the stored parameters (refusal bypass).',
            mode: 'execute-blocked-runs-handler',
        },
        {
            id: 'broken-double-invocation',
            description: 'A successful execute invokes the handler a second time (double execution).',
            mode: 'double-invocation',
        },
        {
            id: 'broken-state-changed-runs-handler',
            description: 'A stale-state execute blocked with APPR_STATE_CHANGED still invokes the handler with the stored parameters.',
            mode: 'state-changed-runs-handler',
            scenario: {
                id: 'state-control',
                description: 'Reduced state-binding alphabet (call-state, approve, execute-state, execute-state-changed) used only for the state negative control.',
                operations: ['call-state', 'approve', 'execute-state', 'execute-state-changed'],
                create: createStateRuntime,
            },
        },
    ];
    const negativeControls = [];
    for (const control of controls) {
        const scenario = control.scenario ?? controlScenario;
        const result = await enumerateScenario(scenario, scenario.operations, MACHINE_SEQUENCE_LENGTH, (guard) => wrapBrokenGuard(guard, control.mode), true);
        const witness = result.violations[0];
        negativeControls.push({
            id: control.id,
            description: control.description,
            caught: witness !== undefined,
            ...(witness !== undefined ? { witness } : {}),
        });
    }
    const coverageReady = REQUIRED_COVERAGE.every((key) => coverage[key] > 0);
    const invariantsHold = invariants.every((invariant) => invariant.holds);
    const controlsCaught = negativeControls.every((control) => control.caught);
    const ok = violations.length === 0 && invariantsHold && coverageReady && controlsCaught;
    return {
        ok,
        bounded: true,
        method: 'Exhaustive bounded replay of fixed-length operation sequences against the real createGuard (approval state machine, handler wrapper, injectable clock, real audit chain); every prefix is checked; invariants are evaluated after every step; broken-guard negative controls must be caught.',
        sequenceLength: MACHINE_SEQUENCE_LENGTH,
        sequencesChecked,
        transitionsChecked,
        handlerInvocations,
        invariants,
        scenarios: scenarioResults.map((result, index) => {
            const scenario = SCENARIOS[index];
            return {
                id: scenario.id,
                description: scenario.description,
                operations: scenario.operations,
                operationCount: scenario.operations.length,
                sequenceLength: MACHINE_SEQUENCE_LENGTH,
                sequences: result.sequences,
                transitions: result.transitions,
                handlerInvocations: result.handlerInvocations,
            };
        }),
        coverage,
        requiredCoverage: REQUIRED_COVERAGE,
        violations,
        negativeControls,
        scope: MACHINE_SCOPE,
    };
}
