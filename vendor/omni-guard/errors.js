/**
 * Errors thrown for programming or configuration mistakes.
 *
 * Policy refusals are NOT exceptions: `evaluate` returns a decision with
 * `verdict: 'block'`, and `call` / `execute` return a structured
 * `{ status: 'blocked' }` outcome. These classes are only for invalid setup:
 * a malformed action definition, an unreadable audit seed, a broken clock, a
 * non-function handler, and similar mistakes by the integrating host.
 */
export class GuardError extends Error {
    code;
    constructor(code, message) {
        super(message);
        this.name = 'GuardError';
        this.code = code;
    }
}
export class GuardConfigError extends GuardError {
    issues;
    constructor(code, message, issues = []) {
        super(code, message);
        this.name = 'GuardConfigError';
        this.issues = issues;
    }
}
