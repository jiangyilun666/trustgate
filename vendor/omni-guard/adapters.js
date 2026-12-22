/**
 * Lightweight adapters for existing tool-call loops.
 *
 * These helpers contain no policy of their own: every call still goes through
 * `guard.call`. They only translate shapes (OpenAI `arguments` JSON strings,
 * Anthropic / MCP `input` objects, a per-action handler map) and turn malformed
 * tool calls into structured outcomes instead of exceptions.
 */
import { redactSecretShapes } from "./mask.js";
import { normalizeParams } from "./policy.js";
function note(text) {
    const cleaned = redactSecretShapes(text);
    return cleaned.length > 200 ? `${cleaned.slice(0, 199)}…` : cleaned;
}
/**
 * Parse tool arguments from a JSON string (OpenAI style), an object (Anthropic /
 * MCP style) or `undefined` (treated as `{}`). The result is always a JSON
 * object; anything else (invalid JSON, arrays, null, primitives) fails closed
 * with `GUARD_INVALID_ARGUMENTS`. Never throws.
 */
export function parseToolArguments(input) {
    let value = input;
    if (typeof input === 'string') {
        if (input.trim() === '') {
            return { ok: false, errorCode: 'GUARD_INVALID_ARGUMENTS', message: 'Tool arguments string is empty.' };
        }
        try {
            value = JSON.parse(input);
        }
        catch {
            return { ok: false, errorCode: 'GUARD_INVALID_ARGUMENTS', message: 'Tool arguments are not valid JSON.' };
        }
    }
    else if (input === undefined) {
        value = {};
    }
    try {
        return { ok: true, value: normalizeParams(value) };
    }
    catch {
        return { ok: false, errorCode: 'GUARD_INVALID_ARGUMENTS', message: 'Tool arguments must be a JSON object.' };
    }
}
/**
 * Wrap one handler so calling it goes through the guard:
 *
 *   const sendEmail = guardTool(guard, 'email.send', sendEmailImpl);
 *   const outcome = await sendEmail(params); // success | failure | blocked | approval_required | confirmation_required
 */
export function guardTool(guard, actionId, handler) {
    if (typeof handler !== 'function')
        throw new TypeError('omni-guard: handler must be a function');
    return (params, context) => guard.call(actionId, params, handler, context);
}
/**
 * Build a dispatcher for an existing tool-call loop. It accepts an
 * OpenAI / Anthropic / MCP style call `{ name, arguments | input }`:
 *
 * - `arguments` (JSON string or object) takes precedence over `input`;
 * - a missing/blank `name` returns a structured failure (`GUARD_INVALID_TOOL_CALL`);
 * - a tool with no registered handler returns a structured failure
 *   (`GUARD_NO_HANDLER`) without touching the guard or any handler;
 * - malformed arguments are routed through `guard.call` as invalid parameters,
 *   so the refusal is audited as a blocked call (`GUARD_INVALID_PARAMS`) and no
 *   handler runs.
 */
export function createToolDispatcher(guard, handlers) {
    return async (call, context) => {
        if (!call || typeof call !== 'object' || typeof call.name !== 'string' || call.name.trim() === '') {
            return {
                status: 'failure',
                action: '',
                errorCode: 'GUARD_INVALID_TOOL_CALL',
                message: 'Tool call must be an object with a non-empty name.',
            };
        }
        const name = call.name;
        // Own properties only: never resolve handlers through the prototype chain.
        const handler = Object.prototype.hasOwnProperty.call(handlers, name) ? handlers[name] : undefined;
        if (typeof handler !== 'function') {
            return {
                status: 'failure',
                action: name,
                errorCode: 'GUARD_NO_HANDLER',
                message: `No handler is registered for tool "${note(name)}".`,
            };
        }
        const rawArguments = call.arguments !== undefined ? call.arguments : call.input;
        const parsed = parseToolArguments(rawArguments);
        if (!parsed.ok) {
            // Hand the malformed payload to the guard as invalid parameters: the policy
            // layer fails closed with GUARD_INVALID_PARAMS and records a blocked event.
            return guard.call(name, rawArguments, handler, context);
        }
        return guard.call(name, parsed.value, handler, context);
    };
}
