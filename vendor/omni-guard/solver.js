/**
 * Small finite-domain DNF solver.
 *
 * Adapted from **agent-contract**'s `src/agent_contract/formal.py` (Apache-2.0),
 * where conditions are converted to disjunctive normal form and checked with a
 * small domain solver. The ported part is the domain-consistency reasoning:
 * per-variable equality / disequality / allowed set / lower-upper bounds /
 * truthiness and variable-variable comparisons (`conjunctionSatisfiable`).
 *
 * Differences from the Python original:
 * - there is no expression parser or Python AST; callers build `Fact`s
 *   directly (`solverEq`, `solverIn`, ...);
 * - satisfiability is decided over **explicit finite domains** and returns a
 *   complete witness assignment (`solveFormula`); a node budget bounds search;
 * - unsupported / unconstrained input fails loudly (`SolverUnsupportedError`)
 *   instead of being silently treated as satisfiable, so a caller cannot
 *   mistake a gap for a proof.
 *
 * A formula is a DNF: an array of terms, each term a conjunction of facts.
 * The empty DNF is false; a term with no facts is true. Facts are comparisons
 * of a variable or constant against a constant, a set (`in` / `not in`) or
 * another variable. Ordering is defined for two numbers or two strings.
 *
 * This is bounded reasoning over a declared finite abstraction, not a general
 * SMT proof: only the fragment above is supported.
 */
/** Raised for anything outside the supported fragment or the node budget. */
export class SolverUnsupportedError extends Error {
    constructor(message) {
        super(message);
        this.name = 'SolverUnsupportedError';
    }
}
export function solverVar(name) {
    return { kind: 'var', name };
}
export function solverConst(value) {
    return { kind: 'const', value };
}
export function solverSet(values) {
    return { kind: 'set', values };
}
export function solverFact(left, op, right) {
    return { left, op, right };
}
export function solverEq(name, value) {
    return solverFact(solverVar(name), '==', solverConst(value));
}
export function solverNeq(name, value) {
    return solverFact(solverVar(name), '!=', solverConst(value));
}
export function solverLt(name, value) {
    return solverFact(solverVar(name), '<', solverConst(value));
}
export function solverLte(name, value) {
    return solverFact(solverVar(name), '<=', solverConst(value));
}
export function solverGt(name, value) {
    return solverFact(solverVar(name), '>', solverConst(value));
}
export function solverGte(name, value) {
    return solverFact(solverVar(name), '>=', solverConst(value));
}
export function solverIn(name, values) {
    return solverFact(solverVar(name), 'in', solverSet(values));
}
export function solverNotIn(name, values) {
    return solverFact(solverVar(name), 'not in', solverSet(values));
}
export function solverTruthy(name) {
    return solverFact(solverVar(name), 'truthy:true', solverConst(true));
}
export function solverFalsy(name) {
    return solverFact(solverVar(name), 'truthy:false', solverConst(true));
}
const OPPOSITE = {
    '==': '!=',
    '!=': '==',
    '<': '>=',
    '<=': '>',
    '>': '<=',
    '>=': '<',
    in: 'not in',
    'not in': 'in',
    'truthy:true': 'truthy:false',
    'truthy:false': 'truthy:true',
};
const FLIPPED = {
    '==': '==',
    '!=': '!=',
    '<': '>',
    '<=': '>=',
    '>': '<',
    '>=': '<=',
    in: 'not in',
    'not in': 'in',
    'truthy:true': 'truthy:true',
    'truthy:false': 'truthy:false',
};
/** Logical negation of one fact (De Morgan for the supported comparisons). */
export function negateSolverFact(fact) {
    return { left: fact.left, op: OPPOSITE[fact.op], right: fact.right };
}
/** Swap operands, flipping the comparison (`a < b` → `b > a`). */
export function flipSolverFact(fact) {
    return { left: fact.right, op: FLIPPED[fact.op], right: fact.left };
}
function operandValue(operand, env) {
    if (operand.kind === 'const')
        return operand.value;
    if (operand.kind === 'var') {
        if (!Object.prototype.hasOwnProperty.call(env, operand.name)) {
            throw new SolverUnsupportedError(`solver: variable "${operand.name}" has no value in this assignment`);
        }
        return env[operand.name];
    }
    throw new SolverUnsupportedError('solver: a set operand cannot be used as a value');
}
function compareOrdered(left, right) {
    if (typeof left === 'number' && typeof right === 'number')
        return left < right ? -1 : left > right ? 1 : 0;
    if (typeof left === 'string' && typeof right === 'string')
        return left < right ? -1 : left > right ? 1 : 0;
    return null;
}
/** Evaluate one fact under an assignment. Ordering facts of mixed types are false. */
export function solverFactHolds(fact, env) {
    if (fact.op === 'in' || fact.op === 'not in') {
        if (fact.right.kind !== 'set')
            throw new SolverUnsupportedError(`solver: "${fact.op}" requires a set on the right`);
        const left = operandValue(fact.left, env);
        const present = fact.right.values.some((value) => value === left);
        return fact.op === 'in' ? present : !present;
    }
    if (fact.op === 'truthy:true' || fact.op === 'truthy:false') {
        const value = operandValue(fact.left, env);
        return Boolean(value) === (fact.op === 'truthy:true');
    }
    const left = operandValue(fact.left, env);
    const right = operandValue(fact.right, env);
    if (fact.op === '==')
        return left === right;
    if (fact.op === '!=')
        return left !== right;
    const order = compareOrdered(left, right);
    if (order === null)
        return false;
    if (fact.op === '<')
        return order < 0;
    if (fact.op === '<=')
        return order <= 0;
    if (fact.op === '>')
        return order > 0;
    return order >= 0;
}
function addEqual(domain, value) {
    if (domain.eq.length > 0)
        return domain.eq[0] === value;
    domain.eq.push(value);
    return true;
}
function addNotEqual(domain, value) {
    if (domain.eq.some((existing) => existing === value))
        return false;
    domain.neq.push(value);
    return true;
}
function addAllowed(domain, values) {
    domain.allowed =
        domain.allowed === undefined
            ? [...values]
            : domain.allowed.filter((value) => values.some((other) => other === value));
    return domain.allowed.length > 0;
}
function addLower(domain, value, strict) {
    if (domain.lower === undefined || value > domain.lower.value)
        domain.lower = { value, strict };
    else if (value === domain.lower.value)
        domain.lower = { value, strict: domain.lower.strict || strict };
}
function addUpper(domain, value, strict) {
    if (domain.upper === undefined || value < domain.upper.value)
        domain.upper = { value, strict };
    else if (value === domain.upper.value)
        domain.upper = { value, strict: domain.upper.strict || strict };
}
function domainSatisfiable(domain) {
    const eq = domain.eq[0];
    if (eq !== undefined) {
        if (domain.neq.some((value) => value === eq))
            return false;
        if (domain.allowed !== undefined && !domain.allowed.some((value) => value === eq))
            return false;
        if (domain.truthy !== undefined && Boolean(eq) !== domain.truthy)
            return false;
        if (typeof eq === 'number') {
            if (domain.lower && (eq < domain.lower.value || (eq === domain.lower.value && domain.lower.strict)))
                return false;
            if (domain.upper && (eq > domain.upper.value || (eq === domain.upper.value && domain.upper.strict)))
                return false;
        }
    }
    if (domain.allowed !== undefined) {
        if (domain.allowed.length === 0)
            return false;
        const remaining = domain.allowed.filter((value) => !domain.neq.some((other) => other === value));
        if (remaining.length === 0)
            return false;
        if (domain.truthy !== undefined && !remaining.some((value) => Boolean(value) === domain.truthy))
            return false;
        if (domain.lower !== undefined || domain.upper !== undefined) {
            const within = remaining.filter((value) => {
                if (typeof value !== 'number')
                    return false;
                if (domain.lower && (value < domain.lower.value || (value === domain.lower.value && domain.lower.strict)))
                    return false;
                if (domain.upper && (value > domain.upper.value || (value === domain.upper.value && domain.upper.strict)))
                    return false;
                return true;
            });
            if (within.length === 0)
                return false;
        }
    }
    if (domain.lower !== undefined && domain.upper !== undefined) {
        if (domain.lower.value > domain.upper.value)
            return false;
        if (domain.lower.value === domain.upper.value && (domain.lower.strict || domain.upper.strict))
            return false;
    }
    return true;
}
/**
 * Conservative domain-consistency check for one conjunction, ported from
 * agent-contract's `conjunction_satisfiable`: returns `false` only when the
 * facts are provably unsatisfiable over the (unbounded) value space; `true`
 * means "not shown to be contradictory" (transitive variable relations and
 * disjunctions are outside the fragment).
 */
export function conjunctionSatisfiable(facts) {
    const domains = new Map();
    const relations = new Set();
    for (const raw of facts) {
        if (raw.left.kind === 'set')
            continue; // malformed; caller's problem
        let fact = raw;
        if (fact.left.kind === 'const' && fact.right.kind === 'var') {
            if (fact.op === 'in' || fact.op === 'not in' || fact.op.startsWith('truthy:'))
                continue;
            fact = flipSolverFact(fact);
        }
        if (fact.left.kind === 'const' && fact.right.kind === 'const') {
            try {
                if (!solverFactHolds(fact, {}))
                    return false;
            }
            catch {
                // Unsupported constant comparison: stay conservative.
            }
            continue;
        }
        if (fact.left.kind === 'var' && fact.right.kind === 'var') {
            if (fact.op === 'in' || fact.op === 'not in' || fact.op.startsWith('truthy:'))
                continue;
            let left = fact.left.name;
            let right = fact.right.name;
            let op = fact.op;
            if (left > right) {
                [left, right] = [right, left];
                op = FLIPPED[op];
            }
            const key = `${left}\u0000${right}\u0000${op}`;
            const opposite = `${left}\u0000${right}\u0000${OPPOSITE[op]}`;
            if (relations.has(opposite))
                return false;
            relations.add(key);
            continue;
        }
        if (fact.left.kind !== 'var')
            continue;
        let domain = domains.get(fact.left.name);
        if (domain === undefined) {
            domain = { eq: [], neq: [] };
            domains.set(fact.left.name, domain);
        }
        if (fact.right.kind === 'set') {
            if (fact.op === 'in') {
                if (!addAllowed(domain, fact.right.values))
                    return false;
            }
            else if (fact.op === 'not in') {
                for (const value of fact.right.values) {
                    if (!addNotEqual(domain, value))
                        return false;
                }
            }
            continue;
        }
        if (fact.right.kind !== 'const')
            continue;
        if (fact.op === 'in' || fact.op === 'not in')
            continue;
        if (fact.op.startsWith('truthy:')) {
            const expected = fact.op === 'truthy:true';
            if (domain.truthy !== undefined && domain.truthy !== expected)
                return false;
            domain.truthy = expected;
            continue;
        }
        const value = fact.right.value;
        if (fact.op === '==') {
            if (!addEqual(domain, value))
                return false;
        }
        else if (fact.op === '!=') {
            if (!addNotEqual(domain, value))
                return false;
        }
        else {
            if (typeof value !== 'number')
                continue; // ordering is only reasoned about for numbers
            if (fact.op === '<')
                addUpper(domain, value, true);
            else if (fact.op === '<=')
                addUpper(domain, value, false);
            else if (fact.op === '>')
                addLower(domain, value, true);
            else
                addLower(domain, value, false);
        }
    }
    for (const domain of domains.values()) {
        if (!domainSatisfiable(domain))
            return false;
    }
    return true;
}
/**
 * Decide satisfiability of a DNF formula over declared finite domains.
 * Every variable referenced in a term must have a declared, non-empty finite
 * domain; the returned witness assigns every declared variable (unreferenced
 * ones take their first domain value). Deterministic: domains are tried in
 * declaration order and values in array order.
 */
export function solveFormula(dnf, domains, options = {}) {
    const maxNodes = options.maxNodes ?? 1_000_000;
    const names = Object.keys(domains);
    for (const name of names) {
        const domain = domains[name];
        if (!Array.isArray(domain) || domain.length === 0) {
            throw new SolverUnsupportedError(`solver: variable "${name}" needs a non-empty finite domain`);
        }
    }
    let nodes = 0;
    const fill = (partial) => {
        const complete = { ...partial };
        for (const name of names) {
            if (!Object.prototype.hasOwnProperty.call(complete, name))
                complete[name] = domains[name][0];
        }
        return complete;
    };
    for (const term of dnf) {
        const used = new Set();
        for (const fact of term) {
            for (const operand of [fact.left, fact.right]) {
                if (operand.kind !== 'var')
                    continue;
                if (!Object.prototype.hasOwnProperty.call(domains, operand.name)) {
                    throw new SolverUnsupportedError(`solver: variable "${operand.name}" has no declared finite domain`);
                }
                used.add(operand.name);
            }
        }
        const ordered = names.filter((name) => used.has(name));
        if (ordered.length === 0) {
            if (term.every((fact) => solverFactHolds(fact, {})))
                return { sat: true, witness: fill({}), explored: nodes };
            continue;
        }
        if (!conjunctionSatisfiable(term))
            continue;
        const indexOf = new Map(ordered.map((name, index) => [name, index]));
        const factMax = term.map((fact) => {
            let max = -1;
            for (const operand of [fact.left, fact.right]) {
                if (operand.kind === 'var')
                    max = Math.max(max, indexOf.get(operand.name));
            }
            return max;
        });
        const env = {};
        let found = false;
        const search = (index) => {
            if (index === ordered.length)
                return term.every((fact) => solverFactHolds(fact, env));
            const name = ordered[index];
            for (const value of domains[name]) {
                nodes += 1;
                if (nodes > maxNodes)
                    throw new SolverUnsupportedError('solver: finite-domain search exceeded the node budget');
                env[name] = value;
                let consistent = true;
                for (let factIndex = 0; factIndex < term.length; factIndex += 1) {
                    if (factMax[factIndex] <= index && !solverFactHolds(term[factIndex], env)) {
                        consistent = false;
                        break;
                    }
                }
                if (consistent && search(index + 1))
                    return true;
                delete env[name];
            }
            return false;
        };
        found = search(0);
        if (found)
            return { sat: true, witness: fill(env), explored: nodes };
    }
    return { sat: false, explored: nodes };
}
/**
 * True when some term of the DNF is fully satisfied by `assignment` (every
 * variable referenced in a term must be assigned). Used to check that an
 * observed state is admitted by an abstract model.
 */
export function satisfiesDnf(dnf, assignment) {
    return dnf.some((term) => term.every((fact) => solverFactHolds(fact, assignment)));
}
