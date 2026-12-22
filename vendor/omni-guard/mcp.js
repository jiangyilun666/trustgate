/**
 * Minimal MCP stdio server for omni-guard (newline-delimited JSON-RPC 2.0).
 *
 * This is the protocol-level exposure of the guard kernel: an MCP client can
 * ask the guard to evaluate a proposed action (`guard_evaluate`) and can read
 * the bounded verification attestation (`guard_verify`) that is pinned to the
 * checked-in verification report. The server is read-only with respect to
 * host tools: it never invokes a handler and never approves anything. It is
 * the same `createGuard`/`evaluate` code path the formal report covers.
 *
 * Transport: stdin/stdout, one JSON-RPC message per line (MCP stdio framing).
 * No third-party dependencies.
 */
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createGuard } from "./guard.js";
import { fingerprint } from "./hash.js";
import { normalizeParams } from "./policy.js";
import { OMNI_GUARD_VERSION } from "./version.js";
function readAttestation() {
    const reportUrl = new URL('../verification-report.json', import.meta.url);
    const report = JSON.parse(readFileSync(fileURLToPath(reportUrl), 'utf8'));
    const s = (report.summary ?? {});
    return {
        format: 'omni-guard.attestation/v1',
        version: OMNI_GUARD_VERSION,
        contentDigest: String(report.contentDigest ?? ''),
        bounded: s.bounded === true,
        overallOk: s.ok === true,
        checkedStates: Number(s.policyStatesChecked ?? 0),
        policyProperties: { total: Number(s.policyPropertiesTotal ?? 0), holding: Number(s.policyPropertiesHolding ?? 0) },
        sequenceProperties: { total: Number(s.sequencePropertiesTotal ?? 0), holding: Number(s.sequencePropertiesHolding ?? 0) },
        mutants: { total: Number(s.mutantsTotal ?? 0), caught: Number(s.mutantsCaught ?? 0) },
        approvalStateMachine: {
            invariantsTotal: Number(s.approvalInvariantsTotal ?? 0),
            invariantsHolding: Number(s.approvalInvariantsHolding ?? 0),
            sequencesChecked: Number(s.approvalSequencesChecked ?? 0),
        },
        negativeControls: {
            total: Number(s.approvalNegativeControlsTotal ?? 0),
            caught: Number(s.approvalNegativeControlsCaught ?? 0),
        },
        scope: String(report.scope?.statement ?? ''),
    };
}
const TOOLS = [
    {
        name: 'guard_evaluate',
        description: 'Evaluate one proposed action with the omni-guard kernel (deny-by-default, fixed-order policy, red lines, sequence/taint state, approvals in the sense of "would this require approval"). Pure: no handler runs, no approval is created, no audit is written.',
        inputSchema: {
            type: 'object',
            properties: {
                action: { type: 'string', description: 'Action id (service.verb), e.g. email.send' },
                params: { type: 'object', description: 'Action parameters (JSON object)' },
            },
            required: ['action'],
            additionalProperties: false,
        },
    },
    {
        name: 'guard_verify',
        description: 'Return the bounded verification attestation: content digest of the checked-in verification report, scope, holding properties, mutant/negative-control counts and approval state-machine numbers. Bounded verification only — not a universal proof.',
        inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    },
];
/** Build a guard from a JSON config (validated by createGuard). */
export function createMcpGuard(config) {
    const options = {};
    if (config.actions !== undefined)
        options.actions = config.actions;
    if (config.permissions !== undefined)
        options.permissions = config.permissions;
    if (config.connectedServices !== undefined)
        options.connectedServices = config.connectedServices;
    if (config.egressEnabled !== undefined)
        options.egressEnabled = config.egressEnabled;
    if (config.allowedRoots !== undefined)
        options.allowedRoots = config.allowedRoots;
    if (config.rules !== undefined)
        options.rules = config.rules;
    if (config.eStop !== undefined)
        options.eStop = config.eStop;
    if (config.sequence !== undefined)
        options.sequence = config.sequence;
    return createGuard(options);
}
function textResult(payload, isError = false) {
    return {
        content: [{ type: 'text', text: JSON.stringify(payload) }],
        structuredContent: payload,
        ...(isError ? { isError: true } : {}),
    };
}
function evaluateTool(guard, args) {
    const action = typeof args.action === 'string' ? args.action : '';
    const rawParams = args.params === undefined ? {} : args.params;
    let fp;
    try {
        fp = fingerprint(normalizeParams(rawParams));
    }
    catch {
        fp = undefined;
    }
    const decision = guard.evaluate(action, rawParams);
    return { action, ...(fp !== undefined ? { fingerprint: fp } : {}), decision };
}
/**
 * Handle one JSON-RPC message. Exported for tests and for embedders that
 * already own a stdio loop.
 */
export function handleMcpMessage(guard, attestation, msg) {
    if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
        return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
    }
    const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
    const id = msg.id === undefined ? null : msg.id;
    const method = typeof msg.method === 'string' ? msg.method : '';
    // JSON-RPC notifications (no id) never receive a response.
    const reply = (result) => hasId ? { jsonrpc: '2.0', id, result } : undefined;
    if (method === 'notifications/initialized' || method === 'notifications/cancelled')
        return undefined;
    if (method === 'initialize') {
        return reply({
            protocolVersion: '2025-06-18',
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: 'omni-guard-mcp', version: OMNI_GUARD_VERSION },
            instructions: 'omni-guard MCP server: guard_evaluate is a pure, deny-by-default decision; guard_verify returns the bounded verification attestation. This server does not execute tools or create approvals.',
        });
    }
    if (method === 'ping')
        return reply({});
    if (method === 'tools/list')
        return reply({ tools: TOOLS });
    if (method === 'tools/call') {
        const params = msg.params && typeof msg.params === 'object' ? msg.params : {};
        const name = typeof params.name === 'string' ? params.name : '';
        const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments)
            ? params.arguments
            : {};
        if (name === 'guard_evaluate') {
            if (typeof args.action !== 'string' || args.action.length === 0) {
                return reply(textResult({ error: 'guard_evaluate requires a non-empty string "action"' }, true));
            }
            return reply(textResult({ tool: 'guard_evaluate', ...evaluateTool(guard, args) }));
        }
        if (name === 'guard_verify') {
            return reply(textResult({ tool: 'guard_verify', attestation }));
        }
        return reply(textResult({ error: `unknown tool: ${name || '(missing)'}` }, true));
    }
    if (hasId) {
        return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${method || '(missing)'}` } };
    }
    return undefined;
}
/**
 * Run the stdio MCP server until stdin closes. Resolves when the input stream ends.
 */
export async function startMcpServer(config, io = {}) {
    const guard = createMcpGuard(config);
    const attestation = readAttestation();
    const input = io.input ?? process.stdin;
    const output = io.output ?? process.stdout;
    const rl = createInterface({ input, crlfDelay: Infinity });
    for await (const line of rl) {
        const trimmed = line.trim();
        if (!trimmed)
            continue;
        let parsed;
        try {
            parsed = JSON.parse(trimmed);
        }
        catch {
            output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
            continue;
        }
        let response;
        try {
            response = handleMcpMessage(guard, attestation, parsed);
        }
        catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            response = parsed && Object.prototype.hasOwnProperty.call(parsed, 'id')
                ? { jsonrpc: '2.0', id: parsed.id ?? null, error: { code: -32603, message: `Internal error: ${message}` } }
                : undefined;
        }
        if (response !== undefined)
            output.write(`${JSON.stringify(response)}\n`);
    }
}
export function parseMcpConfig(path) {
    const parsed = JSON.parse(readFileSync(path, 'utf8'));
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('omni-guard MCP config must be a JSON object');
    }
    return parsed;
}
export { TOOLS as MCP_TOOLS };
