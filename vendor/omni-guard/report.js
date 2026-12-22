/**
 * Publishable bounded-verification report (JSON + Markdown).
 *
 * This is a **bounded verification report**, not a universal proof: it records
 * what was checked, over which declared finite domain, with which method, and
 * what is explicitly out of scope. `contentDigest` is
 * `sha256Hex(canonicalJson(report without { generatedAt, nodeVersion,
 * gitCommit, contentDigest }))`; `generatedAt`, `nodeVersion` and `gitCommit`
 * are the only volatile fields. `test/report.test.ts` regenerates the report
 * with the committed volatile values and asserts the committed JSON and
 * Markdown match exactly, so the committed report cannot drift.
 *
 * This module is pure and performs no I/O; the CLI in `formal.ts` writes the
 * files (`--report json|markdown|both`, `--out FILE`).
 */
import { canonicalJson, sha256Hex } from "./hash.js";
import { verifyGuardPolicy } from "./formal.js";
import { verifyApprovalStateMachine } from "./approval-machine.js";
import { OMNI_GUARD_VERSION } from "./version.js";
export const REPORT_SCHEMA_VERSION = 1;
export const REPORT_TITLE = 'omni-guard bounded verification report';
/** Fields excluded from `contentDigest` and treated as volatile (environment/time). */
export const REPORT_VOLATILE_FIELDS = ['generatedAt', 'nodeVersion', 'gitCommit', 'contentDigest'];
/**
 * sha256 of canonical JSON of the report without `generatedAt`, `nodeVersion`,
 * `gitCommit` and `contentDigest`. The same digest for the same non-volatile
 * content regardless of when/where it was generated.
 */
export function computeVerificationReportDigest(report) {
    const copy = { ...report };
    for (const field of REPORT_VOLATILE_FIELDS)
        delete copy[field];
    return sha256Hex(canonicalJson(copy));
}
const METHOD_OVERALL = 'Bounded verification: symbolic finite-domain DNF model checks plus exhaustive evaluation of the real policy ' +
    'helpers over a declared finite domain, a composed default sequence-rule model, mutant negative controls, and a ' +
    'bounded approval state-machine exploration over the real createGuard. It is not a universal proof.';
const METHOD_POLICY = 'Each property is checked twice: (1) a symbolic proof on a hand-written DNF abstraction of the policy pipeline ' +
    'using the finite-domain solver; (2) an exhaustive check of the real authorize/detectRedline/ruleForbiddenReason/' +
    'ruleMatches/evaluateSequenceHit helpers over every declared (action × parameter × config) state where the ' +
    'premise applies. Every concrete state is admitted by the abstraction (refinement); the reference pipeline used ' +
    'for mutants is compared field-by-field with the real authorize on every state. A property holds only if both ' +
    'checks pass with zero violations.';
const METHOD_SEQUENCE = 'The three default-rule properties are proven on the composition of the policy abstraction with a 5-variable, ' +
    '7-term abstraction of the default sequence-rule mapping (taintSensitive / taintUntrusted / egressAction / ' +
    'executeAction → sequenceRule), linked to the policy feature sequence = (sequenceRule != none). The rule model ' +
    'is refinement-checked against the real tracker and default rules on every state. Default rules only: custom ' +
    'sequence rules are not modeled.';
const SCOPE_STATEMENT = 'This is a bounded verification report, not a universal proof: it covers the declared finite domains and the real ' +
    'code paths exercised by the listed representatives and operation sequences. Properties that hold here are not ' +
    'claimed for arbitrary catalogs, action ids, parameter shapes, rule sets, hosts or handler code.';
const ASSUMPTIONS = [
    'The declared representatives are treated as the domain: 20 actions, 16 parameter representatives and 288 configurations for the policy check; 10-operation, 6-operation and 6-operation alphabets with sequences of length 4 for the approval state machine (the third alphabet covers state-bound approvals).',
    'The handler used by the approval state machine is a recording stub (it returns a marker object or throws when asked); handler binding is the host\'s job.',
    'The approval state machine uses a real createGuard with approvalTtlMs = 1000 ms and an injectable clock; the red-line re-check scenario uses a host-supplied mutable ActionCatalog wrapper that swaps one action definition between call and execute; the state-binding scenario binds a confirmation approval to state digest state-a and executes with state-a (matching) or state-b (stale).',
    'A red-line, sequence-rule or e-stop hit is allowed to take precedence over the layer under test; properties about a layer state that assumption explicitly in their premise.',
    'The reference pipeline used to demonstrate mutant non-vacuity is a copy of the authorize layer order with mutation switches; its unmutated output is compared with the real authorize on all 92,160 states (0 mismatches in the generated report).',
    'Default sequence rules (seq.exfiltration, seq.untrusted-execution) are the only sequence rules modeled symbolically; custom rules, session labels (TaintTracker.setSessionLabels) and tag-based rule conditions (appliesTo.tags) are exercised by tests, not by the rule model.',
];
const OUT_OF_SCOPE = [
    'Hosts that bypass the guard, call handlers directly, or invoke approve/execute from an untrusted path.',
    'Handler implementations, handler concurrency, process/thread races, persistence, key management, signatures, authentication of approvers, or external anchoring.',
    'Arbitrary catalogs, action ids, parameter shapes, sequence-rule sets, approval TTLs, or operation sequences longer than the declared bound.',
    'Obfuscated shell commands, symlink/junction path tricks, and regex evasion of red lines.',
    'Taint values that are transformed, encoded, hashed, split, longer than maxValueLength, or returned as non-strings.',
    'The soundness of the catalog\'s risk declarations or of the host\'s policy choices.',
];
const LIMITS = [
    'Bounded model checking over declared abstractions is not a general SMT proof and not a proof for all inputs.',
    'Passing these properties does not prove the absence of other bugs; the property list is a chosen set of safety invariants, not a full specification.',
    'The sequence/taint layer is heuristic value-based taint; the rule model covers the default rules only.',
    'The approval state machine explores fixed-length sequences over a declared operation alphabet; random approval ids are not reported and no randomness is part of the digest.',
    'The model and mutant reference pipeline are hand-written; the refinement checks and exhaustive real-code pass catch drift inside the declared domain only.',
    'No third-party audit; 0.3.x is a preview.',
];
function toPropertyEntry(property) {
    return {
        id: property.id,
        statement: property.description,
        predicate: property.predicate,
        model: property.model,
        method: property.method,
        symbolicHolds: property.symbolicHolds,
        exhaustiveHolds: property.exhaustiveHolds,
        holds: property.holds,
        checkedStates: property.checkedStates,
        violations: property.violations,
    };
}
function toMutantEntry(mutant) {
    const witness = mutant.witness;
    return {
        id: mutant.id,
        description: mutant.description,
        property: mutant.property,
        caught: mutant.caught,
        caughtByModel: mutant.caughtByModel,
        ...(witness !== undefined
            ? {
                witness: {
                    action: witness.action,
                    params: witness.params,
                    config: witness.config,
                    verdict: witness.verdict,
                    errorCode: witness.errorCode,
                    autoApprovedBy: witness.autoApprovedBy,
                    redline: witness.redline,
                    sequence: witness.sequence,
                },
            }
            : {}),
    };
}
function assembleReport(policy, machine, options) {
    const generatedAt = options.generatedAt ?? new Date().toISOString();
    const nodeVersion = options.nodeVersion ?? (typeof process !== 'undefined' ? process.version : 'unknown');
    const gitCommit = options.gitCommit ?? 'unknown';
    const properties = policy.properties.map(toPropertyEntry);
    const mutants = policy.mutants.map(toMutantEntry);
    const policyHolding = properties.filter((property) => property.holds).length;
    const sequenceProperties = properties.filter((property) => property.model === 'composite');
    const mutantsCaught = mutants.filter((mutant) => mutant.caught).length;
    const invariantsHolding = machine.invariants.filter((invariant) => invariant.holds).length;
    const controlsCaught = machine.negativeControls.filter((control) => control.caught).length;
    const reportWithoutDigest = {
        reportSchemaVersion: REPORT_SCHEMA_VERSION,
        tool: { name: 'omni-guard', version: OMNI_GUARD_VERSION, license: 'Apache-2.0' },
        title: REPORT_TITLE,
        kind: 'bounded-verification-report',
        generatedAt,
        nodeVersion,
        gitCommit,
        summary: {
            ok: policy.ok && machine.ok,
            bounded: true,
            policyPropertiesTotal: properties.length,
            policyPropertiesHolding: policyHolding,
            policyStatesChecked: policy.checkedStates,
            mutantsTotal: mutants.length,
            mutantsCaught,
            sequencePropertiesTotal: sequenceProperties.length,
            sequencePropertiesHolding: sequenceProperties.filter((property) => property.holds).length,
            approvalSequencesChecked: machine.sequencesChecked,
            approvalTransitionsChecked: machine.transitionsChecked,
            approvalInvariantsTotal: machine.invariants.length,
            approvalInvariantsHolding: invariantsHolding,
            approvalViolations: machine.violations.length,
            approvalNegativeControlsTotal: machine.negativeControls.length,
            approvalNegativeControlsCaught: controlsCaught,
            realStatesOutsidePolicyModel: policy.model.realStatesOutsideModel,
            realStatesOutsideRuleModel: policy.model.sequenceRuleModel.statesOutsideModel,
            referencePolicyMismatches: policy.model.referencePolicyMismatches,
        },
        method: {
            overall: METHOD_OVERALL,
            policy: METHOD_POLICY,
            sequence: METHOD_SEQUENCE,
            approvalStateMachine: machine.method,
        },
        scope: {
            statement: SCOPE_STATEMENT,
            assumptions: [...ASSUMPTIONS],
            outOfScope: [...OUT_OF_SCOPE],
            limits: [...LIMITS],
        },
        domain: {
            policy: policy.domain,
            sequenceRuleModel: policy.model.sequenceRuleModel,
            approvalStateMachine: {
                sequenceLength: machine.sequenceLength,
                scenarios: machine.scenarios,
            },
        },
        policy: {
            checkedStates: policy.checkedStates,
            solver: policy.solver,
            model: policy.model,
        },
        properties,
        mutants,
        approvalStateMachine: machine,
        reproduction: {
            commands: [
                'node --test',
                'npm run formal',
                'npm run formal:report',
                'node src/formal.ts --report json',
                'node src/formal.ts --report markdown',
                'node src/formal.ts --report json --out report.json',
            ],
            notes: [
                '`npm run formal` prints the combined JSON summary (policy verification + approval state machine) and exits non-zero when not ok.',
                '`npm run formal:report` rebuilds verification-report.json and VERIFICATION.md at the repository root.',
                'The committed report is checked by test/report.test.ts: regenerating the non-volatile content with the committed volatile values must reproduce both files exactly and the contentDigest must match.',
                'Only generatedAt, nodeVersion and gitCommit are volatile; they are excluded from contentDigest. Regenerating on another machine/time changes only those fields.',
            ],
        },
    };
    const contentDigest = computeVerificationReportDigest(reportWithoutDigest);
    return { ...reportWithoutDigest, contentDigest };
}
/**
 * Build the bounded verification report: runs the policy verification and the
 * approval state machine and returns the structured report (with
 * `contentDigest`). Deterministic except for the volatile fields.
 */
export async function buildVerificationReport(options = {}) {
    const policy = verifyGuardPolicy();
    const machine = await verifyApprovalStateMachine();
    return assembleReport(policy, machine, options);
}
function renderMarkdown(report) {
    const lines = [];
    const push = (line = '') => {
        lines.push(line);
    };
    push(`# ${report.title}`);
    push();
    push('> **Bounded verification report — not a universal proof.** This report records what was checked, over which');
    push('> declared finite domains, with which method, and what is out of scope. A pass is not a claim about arbitrary');
    push('> catalogs, parameters, hosts or handler code. See the scope, assumptions and limits below.');
    push();
    push(`- Tool: \`${report.tool.name}\` ${report.tool.version} (${report.tool.license})`);
    push(`- Report schema version: ${report.reportSchemaVersion}`);
    push(`- Content digest: \`${report.contentDigest}\``);
    push(`- Generated at (volatile): ${report.generatedAt}`);
    push(`- Node version (volatile): ${report.nodeVersion}`);
    push(`- Git commit (volatile): ${report.gitCommit}`);
    push();
    push('`contentDigest` is `sha256Hex(canonicalJson(report))` with the four volatile fields `generatedAt`, `nodeVersion`, `gitCommit` and `contentDigest` removed. The same non-volatile content always yields the same digest.');
    push();
    push('## Summary');
    push();
    push('| metric | value |');
    push('| --- | --- |');
    const s = report.summary;
    push(`| overall ok | ${s.ok} |`);
    push(`| bounded | ${s.bounded} |`);
    push(`| policy properties holding | ${s.policyPropertiesHolding} / ${s.policyPropertiesTotal} |`);
    push(`| sequence/taint properties holding | ${s.sequencePropertiesHolding} / ${s.sequencePropertiesTotal} |`);
    push(`| declared policy states checked | ${s.policyStatesChecked} |`);
    push(`| mutants caught | ${s.mutantsCaught} / ${s.mutantsTotal} |`);
    push(`| approval state-machine sequences checked | ${s.approvalSequencesChecked} |`);
    push(`| approval state-machine transitions checked | ${s.approvalTransitionsChecked} |`);
    push(`| approval invariants holding | ${s.approvalInvariantsHolding} / ${s.approvalInvariantsTotal} |`);
    push(`| approval invariant violations | ${s.approvalViolations} |`);
    push(`| broken-guard negative controls caught | ${s.approvalNegativeControlsCaught} / ${s.approvalNegativeControlsTotal} |`);
    push(`| real states outside policy model | ${s.realStatesOutsidePolicyModel} |`);
    push(`| real states outside sequence-rule model | ${s.realStatesOutsideRuleModel} |`);
    push(`| reference-pipeline mismatches vs real authorize | ${s.referencePolicyMismatches} |`);
    push();
    push('## Scope and honest limits');
    push();
    push(report.scope.statement);
    push();
    push('### Assumptions');
    push();
    for (const item of report.scope.assumptions)
        push(`- ${item}`);
    push();
    push('### Out of scope');
    push();
    for (const item of report.scope.outOfScope)
        push(`- ${item}`);
    push();
    push('### Limits');
    push();
    for (const item of report.scope.limits)
        push(`- ${item}`);
    push();
    push('## Declared domain');
    push();
    const d = report.domain.policy;
    push(`Policy verification: ${d.actions} actions (${d.knownActions} known representatives + ${d.unknownActions} unknown-action ids) × ${d.params} parameter representatives × ${d.configs} configurations = **${d.states} states**.`);
    push();
    push('Configuration dimensions: ' + Object.entries(d.dimensions).map(([name, count]) => `\`${name}\` × ${count}`).join(', ') + '.');
    push();
    push(`Sequence-rule model: ${report.domain.sequenceRuleModel.variables} variables, ${report.domain.sequenceRuleModel.terms} terms; ${report.domain.sequenceRuleModel.statesOutsideModel} real states outside the model.`);
    push();
    push(`Approval state machine: ${report.domain.approvalStateMachine.scenarios.length} scenarios, sequence length ${report.domain.approvalStateMachine.sequenceLength} (every prefix of every sequence is checked).`);
    for (const scenario of report.domain.approvalStateMachine.scenarios) {
        push();
        push(`- \`${scenario.id}\`: ${scenario.operationCount} operations, ${scenario.sequences} sequences, ${scenario.transitions} step transitions, ${scenario.handlerInvocations} handler invocations, ${scenario.sequenceLength} operations per sequence.`);
        push(`  - Operations: ${scenario.operations.map((operation) => `\`${operation}\``).join(', ')}.`);
        push(`  - ${scenario.description}`);
    }
    push();
    push('## Method');
    push();
    push(`**Overall.** ${report.method.overall}`);
    push();
    push(`**Policy.** ${report.method.policy}`);
    push();
    push(`**Sequence/taint.** ${report.method.sequence}`);
    push();
    push(`**Approval state machine.** ${report.method.approvalStateMachine}`);
    push();
    push('## Policy properties');
    push();
    for (const property of report.properties) {
        push(`### \`${property.id}\``);
        push();
        push(`- Statement: ${property.statement}`);
        push(`- Predicate: \`${property.predicate}\``);
        push(`- Symbolic model: ${property.model}`);
        push(`- Method: ${property.method}`);
        push(`- Symbolic holds: ${property.symbolicHolds}; exhaustive holds: ${property.exhaustiveHolds}; overall: ${property.holds}`);
        push(`- Premise-applicable states checked against real code: ${property.checkedStates}; violations: ${property.violations}`);
        push();
    }
    push('## Mutants (negative controls)');
    push();
    for (const mutant of report.mutants) {
        push(`- \`${mutant.id}\` — ${mutant.caught ? 'CAUGHT' : 'NOT CAUGHT'}; property \`${mutant.property}\`; caught by symbolic model: ${mutant.caughtByModel}. ${mutant.description}`);
        if (mutant.witness !== undefined) {
            push(`  - Concrete witness: action \`${mutant.witness.action}\`, params \`${mutant.witness.params}\`, config \`${mutant.witness.config}\`; mutant result verdict \`${mutant.witness.verdict}\`, errorCode \`${String(mutant.witness.errorCode)}\`, autoApprovedBy \`${String(mutant.witness.autoApprovedBy)}\`, redline \`${String(mutant.witness.redline)}\`, sequence \`${String(mutant.witness.sequence)}\`.`);
        }
    }
    push();
    push('## Approval state machine');
    push();
    push(`Sequences checked: ${report.approvalStateMachine.sequencesChecked}; step transitions: ${report.approvalStateMachine.transitionsChecked}; handler invocations: ${report.approvalStateMachine.handlerInvocations}; bounded: ${report.approvalStateMachine.bounded}.`);
    push();
    push('### Invariants');
    push();
    push('| invariant | checks | violations | holds |');
    push('| --- | --- | --- | --- |');
    for (const invariant of report.approvalStateMachine.invariants) {
        push(`| \`${invariant.id}\` | ${invariant.checks} | ${invariant.violations} | ${invariant.holds} |`);
    }
    push();
    for (const invariant of report.approvalStateMachine.invariants) {
        push(`- \`${invariant.id}\`: ${invariant.statement}`);
    }
    push();
    push('### Coverage (paths actually exercised)');
    push();
    push('| path | count |');
    push('| --- | --- |');
    for (const [name, count] of Object.entries(report.approvalStateMachine.coverage)) {
        push(`| \`${name}\` | ${count} |`);
    }
    push();
    push('Required coverage keys (must all be > 0 for ok): ' + report.approvalStateMachine.requiredCoverage.map((key) => `\`${key}\``).join(', ') + '.');
    push();
    push('### Broken-guard negative controls');
    push();
    for (const control of report.approvalStateMachine.negativeControls) {
        push(`- \`${control.id}\` — ${control.caught ? 'CAUGHT' : 'NOT CAUGHT'}; ${control.description}`);
        if (control.witness !== undefined) {
            push(`  - Witness: invariant \`${control.witness.invariant}\`, sequence ${control.witness.sequence.map((operation) => `\`${operation}\``).join(' → ')}, step ${control.witness.step} (\`${control.witness.op}\`): ${control.witness.detail}`);
        }
    }
    push();
    push(`Machine scope: ${report.approvalStateMachine.scope}`);
    push();
    push('## Reproduction');
    push();
    push('```bash');
    for (const command of report.reproduction.commands)
        push(command);
    push('```');
    push();
    for (const note of report.reproduction.notes)
        push(`- ${note}`);
    push();
    push('## Freshness');
    push();
    push('The committed `verification-report.json` and `VERIFICATION.md` are regenerated by `npm run formal:report`. `test/report.test.ts` rebuilds the non-volatile content using the committed volatile values and asserts the JSON, Markdown and `contentDigest` match the committed files; changing the verifier, the properties, the models or the scope text without regenerating the report fails the test.');
    push();
    return `${lines.join('\n')}`;
}
/** Format a report as pretty JSON (with trailing newline) or deterministic Markdown. */
export function formatVerificationReport(report, format) {
    if (format === 'markdown')
        return renderMarkdown(report);
    return `${JSON.stringify(report, null, 2)}\n`;
}
/**
 * Generate the report in the requested format. Async because the approval
 * state machine replays the real async `createGuard` API.
 */
export async function generateVerificationReport(options = {}) {
    const { format = 'json', ...buildOptions } = options;
    const report = await buildVerificationReport(buildOptions);
    return {
        format,
        content: formatVerificationReport(report, format),
        report,
        contentDigest: report.contentDigest,
    };
}
