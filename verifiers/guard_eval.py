"""Independent Python re-implementation of the omni-guard 0.4.0 pure `evaluate`.

This covers the decision path TrustGate uses: the JSON guard config subset
(actions, permissions, connectedServices, egressEnabled, allowedRoots, rules,
eStop), the fixed-order policy, red lines, auto-approval rules and the
risk/verdict mapping. It deliberately does NOT re-implement the guard's
approval state machine, audit chain, preview, input MCP server, or its
value-based taint tracker (TrustGate never feeds the guard handler results, so
the tracker is empty and the sequence layer cannot fire during a pure guard
evaluation; TrustGate's own tag taint remains the L4 authority).

`derive_guard_config` mirrors `src/guard-policy.mjs`. Conformance is pinned by
`verifiers/guard-vectors.json`, generated from the vendored JS kernel; the Node
test suite recomputes the same vectors with the vendored kernel and the Python
evaluator, so both implementations are checked against the same expectations.
"""
from __future__ import annotations

import argparse
import json
import math
import re
from pathlib import Path

UNSET = object()
GENESIS = "0" * 64

# --------------------------------------------------------------------------- helpers

def _is_obj(v) -> bool:
    return isinstance(v, dict)


def js_truthy(v) -> bool:
    if v is None or v is False:
        return False
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return not (v == 0 or (isinstance(v, float) and math.isnan(v)))
    if isinstance(v, str):
        return v != ""
    return True


def compact_json(v) -> str:
    try:
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except Exception:
        return ""


def canonical_json(v) -> str:
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)


def _js_string(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, float):
        if math.isnan(v) or math.isinf(v):
            return "null"
        if v.is_integer():
            return str(int(v))
        return repr(v)
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return v
    return compact_json(v)


def _is_number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


# --------------------------------------------------------------------------- paths

def normalize_path(value: str) -> str:
    if "\\x00" in value or "\x00" in value:
        raise ValueError("PATH_INVALID")
    unified = value.replace("\\", "/")
    is_unc = unified.startswith("//")
    m = re.match(r"^([a-zA-Z]):", unified)
    drive = f"{m.group(1)}:" if m else ""
    rooted = unified.startswith("/") or is_unc or bool(drive)
    rest = unified[2:] if drive else unified
    segments: list[str] = []
    for raw in rest.split("/"):
        if raw == "" or raw == ".":
            continue
        if raw == "..":
            if not segments:
                segments.append("..")
                continue
            last = segments[-1]
            if last == "..":
                segments.append("..")
            else:
                segments.pop()
            continue
        segments.append(raw)
    joined = "/".join(segments)
    if drive:
        return f"{drive}/{joined}"
    if is_unc:
        return f"//{joined}"
    if rooted:
        return f"/{joined}"
    return joined


def _looks_windows_path(path: str) -> bool:
    return bool(re.match(r"^[a-zA-Z]:/", path)) or path.startswith("//")


def is_inside(child: str, parent: str) -> bool:
    try:
        c = normalize_path(child)
        p = normalize_path(parent)
    except Exception:
        return False
    if ".." in c.split("/") or ".." in p.split("/"):
        return False
    windows = _looks_windows_path(c) or _looks_windows_path(p)
    cc = c.lower() if windows else c
    pp = p.lower() if windows else p
    trimmed_parent = pp[:-1] if len(pp) > 1 and pp.endswith("/") else pp
    if cc == trimmed_parent:
        return True
    if trimmed_parent == "/":
        return cc.startswith("/") and not cc.startswith("//")
    return cc.startswith(trimmed_parent + "/")


def guard_path(requested: str, roots: list[str]) -> bool:
    if not requested or "\x00" in requested:
        return False
    try:
        resolved = normalize_path(requested)
    except Exception:
        return False
    if ".." in resolved.split("/"):
        return False
    if not roots:
        return False
    return any(is_inside(resolved, root) for root in roots)


# --------------------------------------------------------------------------- secret shapes / red lines

SECRET_KEY_PATTERN = re.compile(
    r"(token|secret|password|passwd|pwd|api[-_]?key|private[-_]?key|authorization|cookie|credential|bearer|session[-_]?id|refresh)",
    re.I,
)
SECRET_VALUE_PATTERN = re.compile(
    r"(\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}|\bAIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}|(?:^|[?&;\s\"'])(?:access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|token|api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|pwd|credential)\s*=\s*[^\s&\"']{3,})",
    re.I,
)
DANGEROUS_SHELL = re.compile(
    r"(\brm\s+(?:-[a-zA-Z-]+\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:/|~|\$HOME|/\*)(?:\s|$|\*)|\brm\s+--no-preserve-root\b|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=|\bformat\s+[a-z]:|shutdown\s+-[hr]|:\(\)\s*\{|\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z|k|da)?sh\b|\bchmod\s+(?:-R\s+)?777\s+/|--no-preserve-root)",
    re.I,
)
PAYMENT_SEGMENT = re.compile(
    r"(^|[._-])(pay|pays|payment|payments|payout|payouts|transfer|transfers|wire|wires|refund|refunds|charge|charges|purchase|purchases|withdraw|withdrawals?)([._-]|$)",
    re.I,
)


def is_secret_key(key: str) -> bool:
    return bool(SECRET_KEY_PATTERN.search(key))


def has_secret_shape(text: str) -> bool:
    return bool(SECRET_VALUE_PATTERN.search(text))


def _has_credential_key_material(value, depth: int = 0) -> bool:
    if depth > 8 or not isinstance(value, (dict, list)):
        return False
    if isinstance(value, list):
        return any(_has_credential_key_material(item, depth + 1) for item in value)
    for key, item in value.items():
        if is_secret_key(str(key)) and not _is_number(item) and not isinstance(item, bool) and item is not None:
            if isinstance(item, str):
                if item != "":
                    return True
            elif isinstance(item, list):
                if item:
                    return True
            elif isinstance(item, dict):
                if item:
                    return True
            else:
                return True
        if _has_credential_key_material(item, depth + 1):
            return True
    return False


def _has_credential_material(params: dict, text: str) -> bool:
    if js_truthy(params.get("credentialMaterial")) or params.get("attachCredential") is True or params.get("containsSecret") is True:
        return True
    if has_secret_shape(text):
        return True
    return _has_credential_key_material(params)


def _shell_text(params: dict, text: str) -> str:
    for key in ("command", "cmd", "script", "code"):
        if isinstance(params.get(key), str):
            return params[key]
    return text


def _is_delete_action(action: str, definition: dict) -> bool:
    return bool(definition.get("destructive")) or action == "file.delete" or bool(re.search(r"\.delete$", action))


def _exceeds_mass_delete(params: dict) -> bool:
    raw = params.get("count", UNSET)
    if raw is UNSET:
        count = 1.0
    elif _is_number(raw):
        count = float(raw)
    elif isinstance(raw, str) and raw.strip() != "":
        try:
            count = float(raw)
        except Exception:
            count = 1.0
    else:
        count = 1.0
    if math.isfinite(count) and count > 50:
        return True
    return any(isinstance(v, list) and len(v) > 50 for v in params.values())


def _outside_allowed_roots(params: dict, roots: list[str]) -> bool:
    candidates = []
    if "path" in params:
        candidates.append(params["path"])
    if "paths" in params:
        if not isinstance(params["paths"], list):
            return True
        candidates.extend(params["paths"])
    for candidate in candidates:
        if not isinstance(candidate, str) or candidate == "":
            return True
        if not guard_path(candidate, roots):
            return True
    return False


def _egress_allowed(service: str, setting) -> bool:
    if setting is None:
        return True
    if isinstance(setting, bool):
        return setting
    return isinstance(setting, dict) and setting.get(service) is True


def detect_redline(action: str, definition: dict, known: bool, params: dict, egress_allowed: bool, roots: list[str]):
    text = compact_json(params)
    rules = [
        ("redline.credential-egress", (definition["egress"] or definition["type"] == "send") and _has_credential_material(params, text)),
        ("redline.audit-tamper", definition["type"] != "read" and bool(re.match(r"^(audit|guard|trust)\.", action, re.I))),
        ("redline.permission-escalation", bool(re.match(r"^permission\.(grant|escalate|bypass)", action, re.I)) or bool(re.match(r"^role\.(grant|escalate)", action, re.I)) or action.lower() == "role.escalate"),
        ("redline.estop-bypass", action.lower() == "estop.bypass" or params.get("bypassEstop") is True),
        ("redline.outside-sandbox", _outside_allowed_roots(params, roots)),
        ("redline.mass-destruction", _is_delete_action(action, definition) and _exceeds_mass_delete(params)),
        ("redline.dangerous-shell", (definition["type"] == "execute" or action == "shell.exec") and bool(DANGEROUS_SHELL.search(_shell_text(params, text)))),
        ("redline.payment", bool(PAYMENT_SEGMENT.search(action))),
        ("redline.egress-disabled", (not egress_allowed) and (definition["type"] == "send" or not known)),
    ]
    for rule_id, hit in rules:
        if hit:
            return rule_id
    return None


# --------------------------------------------------------------------------- catalog / policy

EXAMPLE_ACTIONS = [
    {"id": "http.get", "type": "read", "riskLevel": "low", "reversibility": "reversible", "egress": True},
    {"id": "http.post", "type": "send", "riskLevel": "high", "reversibility": "irreversible", "egress": True},
    {"id": "email.list", "type": "read", "riskLevel": "low", "reversibility": "reversible", "egress": False},
    {"id": "email.send", "type": "send", "riskLevel": "high", "reversibility": "irreversible", "egress": True},
    {"id": "file.read", "type": "read", "riskLevel": "low", "reversibility": "reversible", "egress": False},
    {"id": "file.write", "type": "write", "riskLevel": "medium", "reversibility": "reversible", "egress": False},
    {"id": "file.delete", "type": "write", "riskLevel": "high", "reversibility": "irreversible", "egress": False, "destructive": True},
    {"id": "db.query", "type": "read", "riskLevel": "medium", "reversibility": "reversible", "egress": False},
    {"id": "shell.exec", "type": "execute", "riskLevel": "high", "reversibility": "irreversible", "egress": False, "destructive": True},
    {"id": "calendar.create", "type": "write", "riskLevel": "low", "reversibility": "reversible", "egress": False},
    {"id": "payment.refund", "type": "execute", "riskLevel": "high", "reversibility": "irreversible", "egress": True, "destructive": True},
]


def service_of(action: str) -> str:
    dot = action.find(".")
    if dot > 0:
        return action[:dot]
    return action if action else "unknown"


def _define_action(action: dict) -> dict:
    defn = {
        "id": action["id"],
        "type": action["type"],
        "riskLevel": action["riskLevel"],
        "reversibility": action["reversibility"],
        "egress": True if action["type"] == "send" else bool(action.get("egress")),
        "destructive": action.get("destructive") is True,
        "service": service_of(action["id"]),
    }
    raw_tags = action.get("tags")
    if isinstance(raw_tags, list):
        cleaned = []
        for tag in raw_tags:
            if isinstance(tag, str) and tag.strip() and tag.strip() not in cleaned:
                cleaned.append(tag.strip())
        defn["tags"] = cleaned
    return defn


UNKNOWN_ACTION = {
    "id": "unknown", "service": "unknown", "type": "execute", "riskLevel": "high",
    "reversibility": "irreversible", "egress": True, "destructive": True,
}


def _resolve_action(config: dict, action_id: str):
    raw_actions = config.get("actions")
    if not isinstance(raw_actions, list):
        raw_actions = EXAMPLE_ACTIONS
    for raw in raw_actions:
        if isinstance(raw, dict) and raw.get("id") == action_id:
            return _define_action(raw), True
    unknown = dict(UNKNOWN_ACTION)
    unknown["id"] = action_id
    unknown["service"] = service_of(action_id)
    return unknown, False


def _rule_forbidden_reason(definition: dict):
    if definition["riskLevel"] == "high":
        return "rule.forbiddenHighRisk"
    if definition["reversibility"] == "irreversible":
        return "rule.forbiddenIrreversible"
    if definition["egress"] or definition["type"] == "send":
        return "rule.forbiddenEgress"
    if definition["destructive"]:
        return "rule.forbiddenDestructive"
    return None


def _rule_matches(rule, action: str, params: dict, now_ms: float) -> bool:
    if not isinstance(rule, dict):
        return False
    if rule.get("enabled") is False:
        return False
    expires = rule.get("expiresAt")
    if not _is_number(expires) or not math.isfinite(expires) or expires <= now_ms:
        return False
    if rule.get("action") != action:
        return False
    if "agentId" in rule:
        return False  # TrustGate guard config carries no agent id (JS: rule.agentId !== undefined)
    pattern = rule.get("paramsPattern")
    if not isinstance(pattern, list):
        return False
    for entry in pattern:
        if not isinstance(entry, dict) or not isinstance(entry.get("key"), str):
            return False
        allowed = entry.get("allowed")
        if not isinstance(allowed, list) or not allowed:
            return False
        key = entry["key"]
        if key not in params:
            return False
        actual = params[key]
        if actual is None:
            rendered = "null"
        elif isinstance(actual, (dict, list)):
            rendered = canonical_json(actual)
        else:
            rendered = _js_string(actual)
        if "*" not in allowed and rendered not in allowed:
            return False
    return True


DEFAULT_SEQUENCE_RULES = [
    {"id": "seq.exfiltration", "labels": ["pii", "secret", "credential"], "appliesTo": {"egress": True}},
    {"id": "seq.untrusted-execution", "labels": ["untrusted"], "appliesTo": {"types": ["execute"]}},
]


def _sequence_applies(rule: dict, definition: dict) -> bool:
    applies = rule.get("appliesTo")
    if not isinstance(applies, dict):
        return True
    if "types" in applies and definition["type"] not in applies["types"]:
        return False
    if "egress" in applies and definition["egress"] != applies["egress"]:
        return False
    if "destructive" in applies and definition["destructive"] != applies["destructive"]:
        return False
    if "riskLevels" in applies and definition["riskLevel"] not in applies["riskLevels"]:
        return False
    if "tags" in applies:
        action_tags = definition.get("tags", [])
        if not any(tag in action_tags for tag in applies["tags"]):
            return False
    return True


def _sequence_hit(config: dict, definition: dict, session_labels: list[str]):
    seq = config.get("sequence")
    if not isinstance(seq, dict):
        return None
    rules = seq.get("rules")
    if rules is None:
        rules = DEFAULT_SEQUENCE_RULES
    if not isinstance(rules, list):
        return None
    labels = [str(label).strip()[:64] for label in session_labels if isinstance(label, str) and str(label).strip()]
    if not labels:
        return None
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        rule_labels = rule.get("labels") if isinstance(rule.get("labels"), list) else []
        matched = [label for label in labels if label in rule_labels]
        if not matched:
            continue
        if not _sequence_applies(rule, definition):
            continue
        return rule.get("id")
    return None


def normalize_params(raw) -> dict:
    if raw is UNSET:
        return {}
    if raw is None or not isinstance(raw, dict):
        raise ValueError("GUARD_INVALID_PARAMS")
    try:
        # JSON round-trip: detached copy and JSON-shape enforcement.
        data = json.dumps(raw, allow_nan=False)
        parsed = json.loads(data)
    except Exception as exc:
        raise ValueError("GUARD_INVALID_PARAMS") from exc
    if not isinstance(parsed, dict):
        raise ValueError("GUARD_INVALID_PARAMS")
    return parsed


def guard_decision(config: dict, action_id: str, raw_params, now_ms: float, session_labels=None) -> dict:
    """Return the guard decision summary: {verdict, code, redline, sequence}.

    `session_labels` is the host's tag taint (TrustGate session tags). The guard's
    value-taint tracker is empty in a pure evaluation; only session labels can
    trigger sequence rules here (shared tag-taint model, omni-guard 0.5.0).
    """
    action = action_id if isinstance(action_id, str) else ""
    definition, known = _resolve_action(config, action)
    if config.get("eStop") is True:
        return {"verdict": "block", "code": "ESTOP_ACTIVE", "redline": None, "sequence": None}
    try:
        params = normalize_params(raw_params)
    except ValueError:
        return {"verdict": "block", "code": "GUARD_INVALID_PARAMS", "redline": None, "sequence": None}
    roots = config.get("allowedRoots") if isinstance(config.get("allowedRoots"), list) else []
    egress_allowed = _egress_allowed(definition["service"], config.get("egressEnabled"))
    redline = detect_redline(action, definition, known, params, egress_allowed, roots)
    if redline is not None:
        return {"verdict": "block", "code": "SEC_REDLINE_BLOCKED", "redline": redline, "sequence": None}
    # Shared tag-taint: session labels (TrustGate's session tags) are evaluated by
    # the same sequence rules; the value-taint tracker is empty in pure evaluation.
    sequence_rule = _sequence_hit(config, definition, session_labels if isinstance(session_labels, list) else [])
    if sequence_rule is not None:
        return {"verdict": "block", "code": "SEC_SEQUENCE_BLOCKED", "redline": None, "sequence": sequence_rule}
    if config.get("connectedServices") is not None:
        connected = config.get("connectedServices")
        if not isinstance(connected, list) or definition["service"] not in connected:
            return {"verdict": "block", "code": "CONN_NOT_CONNECTED", "redline": None, "sequence": None}
    if definition["egress"] and not egress_allowed:
        return {"verdict": "block", "code": "NET_EGRESS_DISABLED", "redline": None, "sequence": None}
    if config.get("permissions") is not None:
        permissions = config.get("permissions")
        granted = isinstance(permissions, list) and (action in permissions or (definition["service"] + ".*") in permissions)
        if not granted:
            return {"verdict": "block", "code": "PERM_DENIED", "redline": None, "sequence": None}
    if _rule_forbidden_reason(definition) is None:
        rules = config.get("rules") if isinstance(config.get("rules"), list) else []
        for rule in rules:
            if _rule_matches(rule, action, params, now_ms):
                return {"verdict": "allow", "code": None, "redline": None, "sequence": None}
    requires_dry_run = bool(definition["egress"]) or definition["type"] == "send"
    if definition["riskLevel"] == "high" or definition["reversibility"] == "irreversible" or definition["destructive"]:
        return {"verdict": "approve", "code": None, "redline": None, "sequence": None}
    if definition["riskLevel"] == "medium" or requires_dry_run:
        return {"verdict": "confirm", "code": None, "redline": None, "sequence": None}
    return {"verdict": "allow", "code": None, "redline": None, "sequence": None}


# --------------------------------------------------------------------------- policy -> guard config (mirror of src/guard-policy.mjs)

def _infer_type(name: str, tags: list[str]) -> str:
    n = name.lower()
    if "exec" in tags or "execute" in tags or re.search(r"(^|[._-])(exec|shell|run|command)([._-]|$)", n):
        return "execute"
    if "egress" in tags or "send" in tags or re.search(r"(^|[._-])(send|http|email|upload|post|publish)([._-]|$)", n):
        return "send"
    if "write" in tags or re.search(r"(write|save|create|update|delete|remove|move|copy|append|edit|mkdir|touch)", n):
        return "write"
    if "read" in tags or "pii_read" in tags or "secret_read" in tags or re.search(r"(read|list|get|find|search|query|stat|glob)", n):
        return "read"
    return "write"


def derive_guard_config(policy: dict) -> dict:
    if not isinstance(policy, dict) or not isinstance(policy.get("tools"), dict):
        raise ValueError("deriveGuardConfig: policy.tools is required")
    g = policy.get("guard") if isinstance(policy.get("guard"), dict) else {}
    if g.get("enabled") is False:
        raise ValueError("deriveGuardConfig: policy.guard.enabled is false")
    overrides = g.get("actions") if isinstance(g.get("actions"), dict) else {}
    actions = []
    for tool, definition in policy["tools"].items():
        if not isinstance(definition, dict):
            raise ValueError(f"deriveGuardConfig: tools.{tool} must be an object")
        tags = [str(t).lower() for t in definition.get("tags", [])] if isinstance(definition.get("tags"), list) else []
        atype = _infer_type(tool, tags)
        low = definition.get("risk") == "low"
        action = {
            "id": tool,
            "type": atype,
            "riskLevel": "low" if low else "high",
            "reversibility": "reversible" if low else "irreversible",
            "egress": atype == "send" or "egress" in tags,
            "destructive": "destructive" in tags or bool(re.search(r"(delete|remove|destroy|wipe|shred|drop)", tool.lower())),
        }
        if isinstance(definition.get("tags"), list):
            action_tags = []
            for tag in definition["tags"]:
                tag = str(tag)
                if tag not in action_tags:
                    action_tags.append(tag)
            action["tags"] = action_tags
        override = overrides.get(tool)
        if isinstance(override, dict):
            for k in ("type", "riskLevel", "reversibility", "egress", "destructive", "tags"):
                if k in override:
                    action[k] = override[k]
        actions.append(action)
    config: dict = {"actions": actions}
    if isinstance(g.get("allowedRoots"), list):
        config["allowedRoots"] = list(g["allowedRoots"])
    if isinstance(g.get("egressEnabled"), (bool, dict)):
        config["egressEnabled"] = g["egressEnabled"]
    if isinstance(g.get("permissions"), list):
        config["permissions"] = list(g["permissions"])
    if isinstance(g.get("connectedServices"), list):
        config["connectedServices"] = list(g["connectedServices"])
    if isinstance(g.get("eStop"), bool):
        config["eStop"] = g["eStop"]
    if isinstance(g.get("rules"), list):
        config["rules"] = g["rules"]
    if isinstance(policy.get("sequence"), list) and policy["sequence"]:
        config["sequence"] = {
            "sources": {},
            "rules": [
                {
                    "id": f"tg.sequence.{index + 1}",
                    "labelKey": "sequence.trustgate",
                    "labels": list(rule["after"]),
                    "appliesTo": {"tags": list(rule["denyTags"])},
                }
                for index, rule in enumerate(policy["sequence"])
            ],
        }
    return config


# --------------------------------------------------------------------------- CLI: conformance check

def _check_vectors(path: str) -> int:
    vectors = json.loads(Path(path).read_text(encoding="utf-8"))
    failures = []
    for vector in vectors:
        got = guard_decision(vector["config"], vector["action"], vector.get("params", UNSET), vector.get("nowMs", 0), vector.get("sessionLabels", []))
        if got != vector["expected"]:
            failures.append({"id": vector["id"], "expected": vector["expected"], "got": got})
    if failures:
        print(json.dumps({"ok": False, "checked": len(vectors), "failures": failures[:10]}, indent=2))
        return 1
    print(json.dumps({"ok": True, "checked": len(vectors)}))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="guard_eval.py", description="Independent Python evaluator for the omni-guard 0.4.0 pure decision path.")
    ap.add_argument("--check-vectors", help="path to guard conformance vectors JSON")
    ap.add_argument("--print-derive", help="print derive_guard_config(POLICY) as canonical JSON")
    args = ap.parse_args(argv)
    if args.check_vectors:
        return _check_vectors(args.check_vectors)
    if args.print_derive:
        policy = json.loads(Path(args.print_derive).read_text(encoding="utf-8"))
        print(canonical_json(derive_guard_config(policy)))
        return 0
    ap.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
