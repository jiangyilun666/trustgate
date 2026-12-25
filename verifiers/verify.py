#!/usr/bin/env python3
"""TrustGate evidence verifier — independent Python (stdlib only) implementation.

Re-implements the decision engine from SPEC.md and verifies a `trustgate.evidence/v1`
bundle: policy snapshot digest, Ed25519 signature, receipt hash chain, call fingerprints,
approval records, deterministic replay of every decision, and counts.

    python verifiers/verify.py --evidence demo/out/evidence.json --public-key keys/issuer.pub.json
    python verifiers/verify.py --evidence demo/out/evidence.json --json
"""
from __future__ import annotations

import argparse
import base64
import hashlib

from guard_eval import UNSET as GUARD_UNSET, derive_guard_config, guard_decision

GUARD_ATTESTATION_PIN = {
    "format": "omni-guard.binding/v1",
    "version": "0.5.0",
    "contentDigest": "b62ab9d25846cf0c07a38f89d915a22b96b21bd902425073059c478f8d45e992",
    "bounded": True,
    "overallOk": True,
}
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ed25519_ref  # noqa: E402

EVIDENCE_FORMAT = "trustgate.evidence/v1"
GENESIS = "0" * 64
LAYER = {"kill": 1, "catalog": 2, "redline": 3, "sequence": 4, "approval": 5, "allow": 6, "plugin": 7}
CODES = {
    "allow": "ALLOW", "eStop": "E_STOP", "unknownTool": "TOOL_NOT_ALLOWED", "redLine": "RED_LINE_DENIED",
    "sequence": "SEC_SEQUENCE_BLOCKED", "approvalRequired": "APPROVAL_REQUIRED", "approvalInvalid": "APPROVAL_INVALID",
    "approvalExpired": "APPROVAL_EXPIRED", "approvalUnknownApprover": "APPROVAL_UNKNOWN_APPROVER",
    "approvalParamsChanged": "APPR_PARAMS_CHANGED",
}


class CanonicalError(ValueError):
    pass


def canonical(value) -> str:
    """Canonical JSON v1: UTF-16-sorted keys, no whitespace, integers only (see SPEC.md)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        raise CanonicalError("floating point numbers are not supported by canonical JSON v1 (use integers)")
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(x) for x in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k]) for k in keys) + "}"
    raise CanonicalError(f"unsupported value type: {type(value).__name__}")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def b64url_decode(text: str) -> bytes:
    s = str(text).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s, validate=False)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def parse_iso_ms(text) -> float:
    try:
        s = str(text)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp() * 1000.0
    except Exception:
        return float("nan")


# --------------------------------------------------------------------------- globs


def normalize_path(value) -> str:
    s = str(value if value is not None else "").replace("\\", "/")
    prefix = ""
    if s.startswith("/"):
        prefix = "/"
    elif s.startswith("~/"):
        prefix = "~/"
        s = s[2:]
    parts: list[str] = []
    for part in s.split("/"):
        if part == "" or part == ".":
            continue
        if part == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif prefix == "":
                parts.append("..")
            continue
        parts.append(part)
    return prefix + "/".join(parts)


def glob_to_regex(glob: str) -> re.Pattern[str]:
    g = str(glob)
    out = ""
    i = 0
    while i < len(g):
        c = g[i]
        if c == "*":
            if i + 1 < len(g) and g[i + 1] == "*":
                if i + 2 < len(g) and g[i + 2] == "/":
                    out += "(?:.*/)?"
                    i += 3
                    continue
                out += ".*"
                i += 2
                continue
            out += "[^/]*"
            i += 1
            continue
        if c == "?":
            out += "[^/]"
            i += 1
            continue
        out += re.escape(c)
        i += 1
    return re.compile("^" + out + r"\Z")


def glob_match(glob: str, value) -> bool:
    return bool(glob_to_regex(glob).match(normalize_path(value)))


# --------------------------------------------------------------------------- engine


def get_arg(args, path):
    if not isinstance(args, dict):
        return None
    cur = args
    for part in str(path).split("."):
        if cur is None:
            return None
        if isinstance(cur, list):
            cur = cur[int(part)] if re.fullmatch(r"\d+", part) and int(part) < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
    return cur


def requires_approval(defn: dict) -> bool:
    if defn.get("approval") == "required":
        return True
    if defn.get("approval") == "auto":
        return False
    return (defn.get("risk") or "high") != "low"


def approval_signing_payload(rec: dict) -> str:
    return canonical({
        "approvalId": rec.get("approvalId"),
        "tool": rec.get("tool"),
        "paramsFingerprint": rec.get("paramsFingerprint"),
        "policyDigest": rec.get("policyDigest"),
        "approver": rec.get("approver"),
        "issuedAt": rec.get("issuedAt"),
        "expiresAt": rec.get("expiresAt"),
    })


def approval_eligible(rec, now_unix: float) -> bool:
    """An approval is only visible to calls at or after the moment it was issued (replay-safe)."""
    if not isinstance(rec, dict):
        return False
    issued = parse_iso_ms(rec.get("issuedAt"))
    return issued == issued and issued <= now_unix * 1000.0


def verify_approval(policy: dict, rec, tool: str, params_fingerprint: str, digest: str, now_unix: float):
    if not isinstance(rec, dict):
        return {"ok": False, "code": CODES["approvalInvalid"], "reason": "approval record is malformed"}
    if rec.get("tool") != tool or rec.get("paramsFingerprint") != params_fingerprint or rec.get("policyDigest") != digest:
        return {"ok": False, "code": CODES["approvalParamsChanged"], "reason": "approval is bound to different call arguments or a different policy"}
    approvers = (policy.get("approvals") or {}).get("approvers") or []
    approver = next((a for a in approvers if isinstance(a, dict) and a.get("name") == rec.get("approver")), None)
    if not approver:
        return {"ok": False, "code": CODES["approvalUnknownApprover"], "reason": f'approver "{rec.get("approver")}" is not in the policy trust list'}
    try:
        pub = b64url_decode(approver.get("publicKey", ""))
        sig = b64url_decode(rec.get("signature", ""))
        ok = ed25519_ref.verify(pub, approval_signing_payload(rec).encode("utf-8"), sig)
    except Exception:
        ok = False
    if not ok:
        return {"ok": False, "code": CODES["approvalInvalid"], "reason": "approval signature is invalid"}
    expires = parse_iso_ms(rec.get("expiresAt"))
    if not (expires == expires) or now_unix * 1000.0 > expires:
        return {"ok": False, "code": CODES["approvalExpired"], "reason": "approval has expired"}
    issued = parse_iso_ms(rec.get("issuedAt"))
    if not (issued == issued) or issued > now_unix * 1000.0 + 5000:
        return {"ok": False, "code": CODES["approvalInvalid"], "reason": "approval issuedAt is in the future"}
    return {"ok": True}


def compute_approval_id(tool: str, params_fingerprint: str, digest: str) -> str:
    return "apr_" + sha256_hex(f"{tool}\n{params_fingerprint}\n{digest}")[:24]


def evaluate(policy: dict, *, tool: str, args, params_fingerprint: str, digest: str, taints: list[str], kill_switch: bool, approvals: list, now_unix: float) -> dict:
    if kill_switch:
        return {"decision": "deny", "code": CODES["eStop"], "layer": LAYER["kill"], "reason": "kill switch is engaged; every tool call is refused"}
    tools = policy.get("tools") or {}
    defn = tools.get(tool)
    if not isinstance(defn, dict):
        return {"decision": "deny", "code": CODES["unknownTool"], "layer": LAYER["catalog"], "reason": f'tool "{tool}" is not in the policy catalog (fail closed)'}

    for rule in defn.get("deny") or []:
        value = get_arg(args if isinstance(args, dict) else {}, rule.get("arg", ""))
        if value is None:
            continue
        text = value if isinstance(value, str) else canonical(value)
        if "glob" in rule and glob_match(rule["glob"], text):
            return {"decision": "deny", "code": CODES["redLine"], "layer": LAYER["redline"], "reason": f'argument "{rule["arg"]}" matches red-line glob "{rule["glob"]}"'}
        if "regex" in rule:
            try:
                hit = re.search(rule["regex"], text) is not None
            except re.error:
                hit = False
            if hit:
                return {"decision": "deny", "code": CODES["redLine"], "layer": LAYER["redline"], "reason": f'argument "{rule["arg"]}" matches a red-line regex'}
        if "equals" in rule and value == rule["equals"]:
            return {"decision": "deny", "code": CODES["redLine"], "layer": LAYER["redline"], "reason": f'argument "{rule["arg"]}" equals forbidden value'}

    tags = defn.get("tags") or []
    for rule in policy.get("sequence") or []:
        after = rule.get("after") or []
        deny_tags = rule.get("denyTags") or []
        if any(t in taints for t in after) and any(t in deny_tags for t in tags):
            hit_tags = ", ".join(t for t in tags if t in deny_tags)
            hit_after = ", ".join(t for t in after if t in taints)
            reason = rule.get("reason") or f"blocked: tool carries {hit_tags} after {hit_after} earlier in this session"
            return {"decision": "deny", "code": rule.get("code") or CODES["sequence"], "layer": LAYER["sequence"], "reason": reason}

    used = None
    if requires_approval(defn):
        approval_id = compute_approval_id(tool, params_fingerprint, digest)
        matches = [a for a in (approvals or []) if isinstance(a, dict) and a.get("approvalId") == approval_id and approval_eligible(a, now_unix)]
        rec = matches[-1] if matches else None
        if rec is None:
            return {"decision": "approval_required", "code": CODES["approvalRequired"], "layer": LAYER["approval"], "approvalId": approval_id,
                    "reason": "this call requires a signed approval bound to the exact arguments before it can run"}
        chk = verify_approval(policy, rec, tool, params_fingerprint, digest, now_unix)
        if not chk["ok"]:
            return {"decision": "deny", "code": chk["code"], "layer": LAYER["approval"], "reason": chk["reason"], "approvalId": approval_id}
        used = {"approvalId": approval_id, "approver": rec.get("approver"), "issuedAt": rec.get("issuedAt"), "expiresAt": rec.get("expiresAt")}

    return {"decision": "allow", "code": CODES["allow"], "layer": LAYER["allow"],
            "reason": "approved by a trusted approver and allowed by policy" if used else "allowed by policy", "approval": used}


def apply_guard_verdict(base: dict, guard_recorded, policy: dict, *, tool: str, params_fingerprint: str,
                         digest: str, approvals: list, now_unix: float) -> dict:
    """Compose a RECORDED omni-guard verdict with the TrustGate base decision.

    The guard verdict is authenticated by the signed evidence and its binding is
    checked; this Python verifier does not re-execute the JavaScript kernel. The
    Node (and browser) verifier re-evaluates the vendored kernel and compares
    the recorded verdict, so this keeps Python on the same decision algebra
    while documenting one honest limit.
    """
    if not isinstance(guard_recorded, dict) or not guard_recorded:
        return base
    if not isinstance(base, dict) or base.get("decision") == "deny":
        return base
    verdict = guard_recorded.get("verdict")
    if verdict == "block":
        hit = guard_recorded.get("redline") or guard_recorded.get("sequence") or guard_recorded.get("code") or "redline"
        return {"decision": "deny", "code": "GUARD_BLOCKED", "layer": 3,
                "reason": f"omni-guard blocked this call ({hit})"}
    if verdict in ("approve", "confirm") and base.get("decision") == "allow":
        approval_id = compute_approval_id(tool, params_fingerprint, digest)
        matches = [a for a in (approvals or []) if isinstance(a, dict) and a.get("approvalId") == approval_id
                   and approval_eligible(a, now_unix)]
        rec = matches[-1] if matches else None
        if rec is not None:
            chk = verify_approval(policy, rec, tool, params_fingerprint, digest, now_unix)
            if chk.get("ok"):
                return {"decision": "allow", "code": "ALLOW", "layer": 6,
                        "reason": "approved by a trusted approver and required by omni-guard",
                        "approval": {"approvalId": approval_id, "approver": rec.get("approver"),
                                     "issuedAt": rec.get("issuedAt"), "expiresAt": rec.get("expiresAt")},
                        "guardEscalated": True}
        return {"decision": "approval_required", "code": "APPROVAL_REQUIRED", "layer": 5,
                "approvalId": approval_id,
                "reason": "omni-guard requires an explicit approval bound to the exact arguments",
                "guardEscalated": True}
    return base


def next_taints(taints: list[str], policy: dict, tool: str, decision: dict) -> list[str]:
    if decision.get("decision") != "allow":
        return taints
    defn = (policy.get("tools") or {}).get(tool) or {}
    tags = defn.get("tags") or []
    merged = list(taints)
    for t in tags:
        if t not in merged:
            merged.append(t)
    return merged


# --------------------------------------------------------------------------- verifier



# --------------------------------------------------------------------------- external plugins (API v1)
PLUGIN_FORMAT = "trustgate.plugins/v1"
PLUGIN_API_VERSION = 1
PLUGIN_CAPABILITIES = ("tools:read", "args:read")
PLUGIN_DECISIONS = ("allow", "deny", "approval_required")
PLUGIN_MAX = 8


def _plugin_manifest_error(manifest) -> str | None:
    if not isinstance(manifest, dict):
        return "manifest must be a JSON object"
    if manifest.get("apiVersion") != PLUGIN_API_VERSION:
        return f"manifest.apiVersion must be {PLUGIN_API_VERSION}"
    name = manifest.get("name")
    if not isinstance(name, str) or not re.match(r"^[a-z0-9][a-z0-9._-]{1,63}\Z", name):
        return "manifest.name must match ^[a-z0-9][a-z0-9._-]{1,63}$"
    version = manifest.get("version")
    if not isinstance(version, str) or not version.strip() or len(version) > 64:
        return "manifest.version must be a non-empty string (<= 64 chars)"
    desc = manifest.get("description")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 500):
        return "manifest.description must be a string (<= 500 chars) when present"
    entry = manifest.get("entry")
    if not isinstance(entry, str) or not entry.strip():
        return "manifest.entry must be a non-empty relative path"
    entry = entry.replace("\\", "/")
    if entry.startswith("/") or re.match(r"^[a-zA-Z]:", entry) or any(seg in ("..", "") for seg in entry.split("/")):
        return "manifest.entry must be a relative path without \"..\" segments"
    digest = manifest.get("entryDigest")
    if not isinstance(digest, str) or not re.match(r"^[0-9a-f]{64}\Z", digest):
        return "manifest.entryDigest must be a 64-char lowercase sha256 hex digest"
    cmd = manifest.get("command")
    if not isinstance(cmd, list) or not cmd or any(not isinstance(x, str) or not x for x in cmd):
        return "manifest.command must be a non-empty array of non-empty strings"
    if len(cmd) > 32 or any(len(x) > 1024 for x in cmd):
        return "manifest.command is too long (max 32 parts / 1024 chars each)"
    caps = manifest.get("capabilities")
    if not isinstance(caps, list) or any(c not in PLUGIN_CAPABILITIES for c in caps) or len(set(caps)) != len(caps):
        return "manifest.capabilities must be a unique array drawn from tools:read, args:read"
    timeout = manifest.get("timeoutMs")
    if timeout is not None and (not isinstance(timeout, int) or isinstance(timeout, bool) or timeout < 50 or timeout > 10000):
        return "manifest.timeoutMs must be an integer in [50, 10000]"
    if manifest.get("failMode") not in (None, "closed"):
        return 'manifest.failMode may only be "closed" in plugin API v1 (fail-open is not supported)'
    if manifest.get("config") is not None and not isinstance(manifest.get("config"), dict):
        return "manifest.config must be a JSON object when present"
    return None


def validate_plugin_binding(binding):
    """Structural + digest validation of evidence.plugins. Returns (errors, plugins)."""
    errors: list[tuple[str, str]] = []
    plugins: list[dict] = []
    if not isinstance(binding, dict) or binding.get("format") != PLUGIN_FORMAT:
        return [("E_PLUGINS_FORMAT", f"plugins binding must use format {PLUGIN_FORMAT}")], []
    entries = binding.get("plugins")
    if not isinstance(entries, list) or not (1 <= len(entries) <= PLUGIN_MAX):
        return [("E_PLUGINS_FORMAT", f"plugins.plugins must be an array of 1..{PLUGIN_MAX} entries")], []
    names: set[str] = set()
    for i, p in enumerate(entries):
        if not isinstance(p, dict):
            errors.append(("E_PLUGIN_ENTRY", f"plugins[{i}] must be an object")); continue
        m = p.get("manifest")
        err = _plugin_manifest_error(m)
        if err:
            errors.append(("E_PLUGIN_MANIFEST", f"plugins[{i}].manifest: {err}")); continue
        for key in ("manifestDigest", "configDigest"):
            if not isinstance(p.get(key), str) or not re.match(r"^[0-9a-f]{64}\Z", p.get(key)):
                errors.append(("E_PLUGIN_DIGEST", f"plugins[{i}].{key} is malformed")); break
        else:
            if p.get("entryDigest") != m.get("entryDigest"):
                errors.append(("E_PLUGIN_DIGEST", f"plugins[{i}].entryDigest must equal manifest.entryDigest"))
            if not isinstance(p.get("config"), dict):
                errors.append(("E_PLUGIN_CONFIG", f"plugins[{i}].config must be a JSON object")); continue
            try:
                md = sha256_hex(canonical(m)); cd = sha256_hex(canonical(p["config"]))
            except Exception as exc:
                errors.append(("E_PLUGIN_DIGEST", f"plugins[{i}] is not canonicalizable: {exc}")); continue
            if md != p.get("manifestDigest"):
                errors.append(("E_PLUGIN_DIGEST", f"plugins[{i}].manifestDigest does not match sha256(canonical(manifest))"))
            if cd != p.get("configDigest"):
                errors.append(("E_PLUGIN_DIGEST", f"plugins[{i}].configDigest does not match sha256(canonical(config))"))
            if m["name"] in names:
                errors.append(("E_PLUGIN_DUPLICATE", f"duplicate plugin name: {m['name']}"))
            names.add(m["name"])
            plugins.append({"name": m["name"], "manifest": m, "config": p["config"]})
    return errors, plugins


def validate_plugin_verdicts(verdicts, names, *, base_deny: bool = False):
    errors: list[tuple[str, str]] = []
    if not isinstance(verdicts, list):
        return [("E_PLUGIN_VERDICTS", "receipt.plugins must be an array")]
    if base_deny:
        if len(verdicts) != 0:
            errors.append(("E_PLUGIN_VERDICTS", "plugin verdicts must be empty when the base decision is deny (plugins are not invoked)"))
        return errors
    if len(verdicts) != len(names):
        errors.append(("E_PLUGIN_VERDICTS", f"receipt.plugins must record one verdict per plugin ({len(names)}), got {len(verdicts)}"))
    for i in range(min(len(verdicts), len(names))):
        v = verdicts[i]
        if not isinstance(v, dict):
            errors.append(("E_PLUGIN_VERDICTS", f"receipt.plugins[{i}] must be an object")); continue
        if v.get("name") != names[i]:
            errors.append(("E_PLUGIN_VERDICTS", f"receipt.plugins[{i}].name must be {names[i]} (manifest order)"))
        if v.get("decision") not in PLUGIN_DECISIONS:
            errors.append(("E_PLUGIN_VERDICTS", f"receipt.plugins[{i}].decision is invalid"))
    return errors


def apply_plugin_verdicts(base: dict, verdicts, policy: dict, *, tool: str, params_fingerprint: str,
                          digest: str, approvals: list, now_unix: float) -> dict:
    """Compose RECORDED plugin verdicts (external plugins are not re-executed)."""
    if not isinstance(base, dict) or base.get("decision") == "deny":
        return base
    if not isinstance(verdicts, list) or not verdicts:
        return base
    denies = [v for v in verdicts if isinstance(v, dict) and v.get("decision") == "deny"]
    if denies:
        failed = any(v.get("code") == "PLUGIN_FAILED" for v in denies)
        first = next((v for v in denies if (v.get("code") == "PLUGIN_FAILED") == failed), denies[0])
        code = "PLUGIN_FAILED" if failed else "PLUGIN_BLOCKED"
        reason = f"plugin {first.get('name')} blocked this call"
        if isinstance(first.get("reason"), str):
            reason += f": {first.get('reason')}"
        return {"decision": "deny", "code": code, "layer": 7, "reason": reason,
                "pluginBlocked": first.get("name"), "pluginFailed": failed}
    escalations = [v for v in verdicts if isinstance(v, dict) and v.get("decision") == "approval_required"]
    if escalations and base.get("decision") == "allow":
        approval_id = compute_approval_id(tool, params_fingerprint, digest)
        matches = [a for a in (approvals or []) if isinstance(a, dict) and a.get("approvalId") == approval_id
                   and approval_eligible(a, now_unix)]
        rec = matches[-1] if matches else None
        if rec is not None:
            chk = verify_approval(policy, rec, tool, params_fingerprint, digest, now_unix)
            if chk.get("ok"):
                return {"decision": "allow", "code": "ALLOW", "layer": 6,
                        "reason": f"approved by a trusted approver and required by plugin {escalations[0].get('name')}",
                        "approval": {"approvalId": approval_id, "approver": rec.get("approver"),
                                     "issuedAt": rec.get("issuedAt"), "expiresAt": rec.get("expiresAt")},
                        "pluginEscalated": True}
        return {"decision": "approval_required", "code": "APPROVAL_REQUIRED", "layer": 5,
                "approvalId": approval_id,
                "reason": f"plugin {escalations[0].get('name')} requires an explicit approval bound to the exact arguments",
                "pluginEscalated": True}
    return base


def verify_evidence(bundle, public_key: str | None = None, require_signature: bool = True) -> dict:
    errors: list[dict] = []
    checks = {"format": False, "policyDigest": False, "signature": None, "chain": False, "fingerprints": False, "approvals": False, "replay": False, "counts": False, "guard": None, "plugins": None}
    replay: list[dict] = []

    def add(code: str, message: str, seq: int | None = None):
        e = {"code": code, "message": message}
        if seq is not None:
            e["seq"] = seq
        errors.append(e)

    if not isinstance(bundle, dict):
        add("E_FORMAT", "evidence must be a JSON object")
        return {"ok": False, "errors": errors, "checks": checks, "replay": replay, "summary": None}
    if bundle.get("format") != EVIDENCE_FORMAT or bundle.get("version") != 1:
        add("E_FORMAT", f'unsupported evidence format: {bundle.get("format")}/{bundle.get("version")} (expected {EVIDENCE_FORMAT} / 1)')
    else:
        checks["format"] = True

    policy_block = bundle.get("policy") if isinstance(bundle.get("policy"), dict) else {}
    policy = policy_block.get("raw")
    digest = None
    try:
        if isinstance(policy, dict) and policy.get("version") == 1 and isinstance(policy.get("tools"), dict):
            digest = sha256_hex(canonical(policy))
        else:
            add("E_POLICY", "invalid policy snapshot: expected an object with version=1 and a tools map")
    except Exception as exc:
        add("E_POLICY", f"invalid policy snapshot: {exc}")
    if digest and policy_block.get("digest") == digest:
        checks["policyDigest"] = True
    elif digest:
        add("E_POLICY_DIGEST", "bundle.policy.digest does not match sha256(canonical(bundle.policy.raw))")

    guard_block = bundle.get("guard")
    if guard_block is not None:
        checks["guard"] = False
        if not isinstance(guard_block, dict) or guard_block.get("format") != GUARD_ATTESTATION_PIN["format"]:
            add("E_GUARD_FORMAT", "guard binding must use format omni-guard.binding/v1")
        elif guard_block.get("version") != GUARD_ATTESTATION_PIN["version"]:
            add("E_GUARD_VERSION", f'guard kernel version {guard_block.get("version")} does not match the pinned {GUARD_ATTESTATION_PIN["version"]}')
        else:
            cfg = guard_block.get("config")
            try:
                config_digest = sha256_hex(canonical(cfg))
            except Exception as exc:
                config_digest = None
                add("E_GUARD_CONFIG", f"guard config is not canonicalizable: {exc}")
            if config_digest != guard_block.get("configDigest"):
                add("E_GUARD_CONFIG", "guard config does not match guard.configDigest")
            att = guard_block.get("attestation") if isinstance(guard_block.get("attestation"), dict) else {}
            if att.get("contentDigest") != GUARD_ATTESTATION_PIN["contentDigest"]:
                add("E_GUARD_ATTESTATION", "guard attestation digest does not match the pinned bounded verification report")
            if att.get("bounded") is not True or att.get("overallOk") is not True:
                add("E_GUARD_ATTESTATION", "guard attestation is not bounded+ok")
            drift = False
            source = guard_block.get("source")
            if source == "policy":
                try:
                    derived = derive_guard_config(policy)
                    if canonical(derived) != canonical(guard_block.get("config")):
                        drift = True
                        add("E_GUARD_POLICY_DRIFT", "guard config does not match deriveGuardConfig(policy) for source=policy")
                except Exception as exc:
                    drift = True
                    add("E_GUARD_POLICY_DRIFT", f"cannot derive guard config from policy: {exc}")
            elif source not in (None, "file"):
                drift = True
                add("E_GUARD_FORMAT", f"unknown guard source: {source}")
            if not drift and config_digest == guard_block.get("configDigest") and att.get("contentDigest") == GUARD_ATTESTATION_PIN["contentDigest"] \
                    and att.get("bounded") is True and att.get("overallOk") is True:
                checks["guard"] = True

    plugin_binding = None
    plugins_block = bundle.get("plugins")
    if plugins_block is not None:
        checks["plugins"] = False
        pv_errors, pv_plugins = validate_plugin_binding(plugins_block)
        for code, msg in pv_errors:
            add(code, msg)
        tools_list_ok = True
        tl = plugins_block.get("toolsList") if isinstance(plugins_block, dict) else None
        if tl is not None:
            if not isinstance(tl, list):
                tools_list_ok = False
                add("E_PLUGIN_TOOLSLIST", "plugins.toolsList must be an array")
            else:
                for ti, entry in enumerate(tl):
                    if not isinstance(entry, dict) or not isinstance(entry.get("seq"), int) or isinstance(entry.get("seq"), bool) or not isinstance(entry.get("ok"), bool):
                        tools_list_ok = False
                        add("E_PLUGIN_TOOLSLIST", f"plugins.toolsList[{ti}] is malformed")
                    elif entry.get("ok") and (not isinstance(entry.get("blocked"), list) or any(not isinstance(x, str) for x in entry.get("blocked"))):
                        tools_list_ok = False
                        add("E_PLUGIN_TOOLSLIST", f"plugins.toolsList[{ti}].blocked must be an array of strings")
        if not pv_errors and tools_list_ok:
            plugin_binding = pv_plugins
            checks["plugins"] = True

    sig = bundle.get("signature")
    if isinstance(sig, dict):
        if sig.get("alg") != "Ed25519" or not isinstance(sig.get("value"), str) or not isinstance(sig.get("publicKey"), str):
            checks["signature"] = False
            add("E_SIGNATURE", "signature block is malformed")
        else:
            if public_key and public_key != sig.get("publicKey"):
                add("E_KEY_MISMATCH", "evidence is signed by a different key than the pinned public key")
            unsigned = {k: v for k, v in bundle.items() if k != "signature"}
            try:
                msg = canonical(unsigned).encode("utf-8")
                ok = ed25519_ref.verify(b64url_decode(sig["publicKey"]), msg, b64url_decode(sig["value"]))
            except Exception:
                ok = False
            checks["signature"] = ok
            if not ok:
                add("E_SIGNATURE", "evidence signature does not verify")
    elif require_signature:
        checks["signature"] = False
        add("E_UNSIGNED", "evidence is not signed (and signature verification is required)")

    calls = bundle.get("calls") if isinstance(bundle.get("calls"), list) else []
    receipts = bundle.get("receipts") if isinstance(bundle.get("receipts"), list) else []
    if not isinstance(bundle.get("calls"), list) or not isinstance(bundle.get("receipts"), list):
        add("E_FORMAT", "calls and receipts must be arrays")
    if len(calls) != len(receipts):
        add("E_COUNT", f"calls ({len(calls)}) and receipts ({len(receipts)}) length mismatch")

    prev = GENESIS
    chain_ok = True
    for i, r in enumerate(receipts):
        r = r if isinstance(r, dict) else {}
        body = {k: v for k, v in r.items() if k != "hash"}
        if body.get("prevHash") != prev:
            chain_ok = False
            add("E_CHAIN", f"receipt {i + 1}: prevHash does not match the previous receipt hash", i + 1)
        try:
            h = sha256_hex(canonical(body))
        except Exception as exc:
            h = None
            chain_ok = False
            add("E_HASH", f"receipt {i + 1}: cannot be canonicalized: {exc}", i + 1)
        if h != r.get("hash"):
            chain_ok = False
            add("E_HASH", f"receipt {i + 1}: hash mismatch (receipt content was changed)", i + 1)
        prev = r.get("hash") if isinstance(r.get("hash"), str) else prev
    if bundle.get("chainHead") is not None and prev != bundle.get("chainHead"):
        chain_ok = False
        add("E_CHAIN_HEAD", "chainHead does not match the last receipt hash")
    checks["chain"] = chain_ok

    fp_ok = True
    for i, c in enumerate(calls):
        c = c if isinstance(c, dict) else {}
        r = receipts[i] if i < len(receipts) and isinstance(receipts[i], dict) else {}
        try:
            fp = sha256_hex(canonical(c.get("arguments") if c.get("arguments") is not None else {}))
        except Exception as exc:
            fp_ok = False
            add("E_CANONICAL", f"call {i + 1}: arguments are not canonicalizable: {exc}", i + 1)
            continue
        if fp != c.get("paramsFingerprint"):
            fp_ok = False
            add("E_FINGERPRINT", f"call {i + 1}: arguments do not match paramsFingerprint", i + 1)
        if r.get("seq") != i + 1 or r.get("tool") != c.get("tool") or r.get("paramsFingerprint") != fp or r.get("policyDigest") != digest:
            fp_ok = False
            add("E_CALL_RECEIPT", f"call {i + 1}: does not match its receipt (seq / tool / fingerprint / policyDigest)", i + 1)
    checks["fingerprints"] = fp_ok

    approvals_used = bundle.get("approvalsUsed") if isinstance(bundle.get("approvalsUsed"), list) else []
    approvals_ok = True
    if digest:
        usage: dict[str, str] = {}
        for r in receipts:
            if isinstance(r, dict) and r.get("approvalId"):
                usage[r["approvalId"]] = r.get("ts", "")
        for rec in approvals_used:
            if not isinstance(rec, dict):
                approvals_ok = False
                add("APPROVAL_INVALID", "approval record is malformed")
                continue
            ts = usage.get(rec.get("approvalId"))
            now_unix = parse_iso_ms(ts) / 1000.0 if ts else parse_iso_ms(rec.get("issuedAt")) / 1000.0
            chk = verify_approval(policy, rec, rec.get("tool"), rec.get("paramsFingerprint"), digest, now_unix if now_unix == now_unix else 0.0)
            if not chk["ok"]:
                approvals_ok = False
                add(chk["code"], f'approval {rec.get("approvalId")}: {chk["reason"]}')
        for r in receipts:
            if isinstance(r, dict) and r.get("approvalId") and not any(isinstance(a, dict) and a.get("approvalId") == r.get("approvalId") for a in approvals_used):
                approvals_ok = False
                add("E_APPROVAL_MISSING", f'receipt {r.get("seq")}: approval record {r.get("approvalId")} is missing from approvalsUsed')
    else:
        approvals_ok = False
    checks["approvals"] = approvals_ok

    replay_ok = False
    if digest and checks["policyDigest"]:
        replay_ok = True
        taints: list[str] = []
        for i, c in enumerate(calls):
            c = c if isinstance(c, dict) else {}
            r = receipts[i] if i < len(receipts) and isinstance(receipts[i], dict) else {}
            ts_ms = parse_iso_ms(r.get("ts"))
            now_unix = ts_ms / 1000.0 if ts_ms == ts_ms else 0.0
            try:
                d = evaluate(policy, tool=str(c.get("tool", "")), args=c.get("arguments") if c.get("arguments") is not None else {},
                             params_fingerprint=str(c.get("paramsFingerprint", "")), digest=digest, taints=taints,
                             kill_switch=c.get("killSwitch") is True, approvals=approvals_used, now_unix=now_unix)
            except Exception as exc:
                replay_ok = False
                add("E_REPLAY_ERROR", f"call {i + 1}: replay failed: {exc}", i + 1)
                break
            recorded_guard = r.get("guard") if isinstance(r.get("guard"), dict) else None
            if guard_block is not None:
                if recorded_guard is None:
                    replay_ok = False
                    add("E_GUARD_REPLAY", f"call {i + 1}: guard binding is present but the receipt has no guard verdict", i + 1)
                try:
                    raw_args = c["arguments"] if "arguments" in c else GUARD_UNSET
                    recomputed = guard_decision(guard_block.get("config"), str(c.get("tool", "")), raw_args, now_unix * 1000.0, taints)
                except Exception as exc:
                    replay_ok = False
                    add("E_GUARD_REPLAY", f"call {i + 1}: guard kernel replay failed: {exc}", i + 1)
                    recomputed = None
                if recomputed is not None:
                    if recorded_guard is None or canonical(recorded_guard) != canonical(recomputed):
                        replay_ok = False
                        add("E_GUARD_REPLAY", f"call {i + 1}: omni-guard verdict does not reproduce (recomputed {recomputed.get('verdict')}/{recomputed.get('code')} vs recorded {recorded_guard})", i + 1)
                    d = apply_guard_verdict(d, recomputed, policy, tool=str(c.get("tool", "")),
                                            params_fingerprint=str(c.get("paramsFingerprint", "")), digest=digest,
                                            approvals=approvals_used, now_unix=now_unix)
            elif recorded_guard is not None:
                replay_ok = False
                add("E_GUARD_REPLAY", f"call {i + 1}: receipt carries a guard verdict but the bundle has no guard binding", i + 1)
            if plugin_binding is not None:
                names = [p["name"] for p in plugin_binding]
                rv = r.get("plugins")
                base_deny = d.get("decision") == "deny"
                verrs = validate_plugin_verdicts(rv, names, base_deny=base_deny)
                if verrs:
                    replay_ok = False
                    checks["plugins"] = False
                    for code, msg in verrs:
                        add("E_PLUGIN_REPLAY", f"call {i + 1}: {msg}", i + 1)
                else:
                    d = apply_plugin_verdicts(d, rv, policy, tool=str(c.get("tool", "")),
                                              params_fingerprint=str(c.get("paramsFingerprint", "")), digest=digest,
                                              approvals=approvals_used, now_unix=now_unix)
            elif r.get("plugins") is not None:
                replay_ok = False
                checks["plugins"] = False
                add("E_PLUGIN_BINDING", f"call {i + 1}: receipt carries plugin verdicts but the bundle has no plugins binding", i + 1)
            rec_approval = (d.get("approval") or {}).get("approvalId") if isinstance(d.get("approval"), dict) else None
            rec_request = d.get("approvalId") or rec_approval
            match = (d.get("decision") == r.get("decision") and d.get("code") == r.get("code") and d.get("layer") == r.get("layer")
                     and rec_approval == (r.get("approvalId") or None) and rec_request == (r.get("requestId") or None))
            if not match:
                replay_ok = False
                add("E_REPLAY", f'call {i + 1}: decision does not reproduce — recomputed {d.get("code")} (layer {d.get("layer")}) vs recorded {r.get("code")} (layer {r.get("layer")})', i + 1)
            replay.append({"seq": i + 1, "tool": c.get("tool"),
                           "recomputed": {"decision": d.get("decision"), "code": d.get("code"), "layer": d.get("layer"), "approvalId": rec_approval, "requestId": rec_request},
                           "recorded": {"decision": r.get("decision"), "code": r.get("code"), "layer": r.get("layer"), "approvalId": r.get("approvalId") or None, "requestId": r.get("requestId") or None},
                           "match": match})
            taints = next_taints(taints, policy, str(c.get("tool", "")), d)
        if not replay_ok:
            add("E_REPLAY", "one or more decisions are not reproducible from the policy snapshot, calls and approvals")
    checks["replay"] = replay_ok

    expected = {"calls": len(receipts), "allow": 0, "deny": 0, "approvalRequired": 0}
    for r in receipts:
        if isinstance(r, dict) and r.get("decision") == "allow":
            expected["allow"] += 1
        elif isinstance(r, dict) and r.get("decision") == "approval_required":
            expected["approvalRequired"] += 1
        else:
            expected["deny"] += 1
    counts = bundle.get("counts") if isinstance(bundle.get("counts"), dict) else {}
    if all(counts.get(k) == expected[k] for k in ("calls", "allow", "deny", "approvalRequired")):
        checks["counts"] = True
    else:
        add("E_COUNTS", "bundle.counts does not match the receipts")

    summary = {
        "calls": len(calls), "allow": expected["allow"], "deny": expected["deny"], "approvalRequired": expected["approvalRequired"],
        "signed": checks["signature"] is True, "keyId": (sig or {}).get("keyId") if isinstance(sig, dict) else None,
        "chainHead": prev,
        "decisions": [{"seq": r.get("seq"), "tool": r.get("tool"), "code": r.get("code"), "decision": r.get("decision"), "layer": r.get("layer")} for r in receipts if isinstance(r, dict)],
    }
    return {"ok": len(errors) == 0, "errors": errors, "checks": checks, "replay": replay, "summary": summary}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="verify.py", description="Verify a TrustGate evidence bundle (independent Python verifier).")
    p.add_argument("--evidence", required=True)
    p.add_argument("--public-key", default=None, help="pinned issuer public key (trustgate *.pub.json)")
    p.add_argument("--allow-unsigned", action="store_true")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    bundle = json.loads(Path(a.evidence).read_text(encoding="utf-8"))
    pinned = None
    if a.public_key:
        key_doc = json.loads(Path(a.public_key).read_text(encoding="utf-8"))
        pinned = key_doc.get("publicKey") or (key_doc.get("jwk") or {}).get("x")
    result = verify_evidence(bundle, public_key=pinned, require_signature=not a.allow_unsigned)

    if a.json:
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 0 if result["ok"] else 1

    labels = [("format", "format"), ("policyDigest", "policy snapshot digest"), ("signature", "signature"), ("chain", "receipt hash chain"),
              ("fingerprints", "call fingerprints"), ("approvals", "approval records"), ("replay", "decision replay"), ("counts", "counts")]
    if bundle.get("guard") is not None:
        labels.append(("guard", "omni-guard binding (attestation + re-evaluated guard kernel)"))
    print("TrustGate evidence verification (Python, independent)")
    print(f"  evidence : {a.evidence}")
    print(f"  policy   : {(bundle.get('policy') or {}).get('name', '?')} · {str((bundle.get('policy') or {}).get('digest', ''))[:16]}…")
    for key, label in labels:
        v = result["checks"].get(key)
        mark = "✓" if v is True else ("–" if v is None else "✕")
        extra = ""
        if key == "replay":
            extra = f" ({sum(1 for r in result['replay'] if r['match'])}/{len(result['replay'])} decisions reproduced)"
        if key == "counts" and result["summary"]:
            s = result["summary"]
            extra = f" ({s['calls']} calls: {s['allow']} allow / {s['deny']} deny / {s['approvalRequired']} approval_required)"
        print(f"  {mark} {label}{extra}")
    if result["summary"] and result["summary"].get("signed") and not pinned:
        print("  note: signature verified against the key embedded in the bundle; pin it with --public-key to trust it.")
    if result["errors"]:
        print(f"\n  errors ({len(result['errors'])}):")
        for e in result["errors"][:20]:
            print(f"    ✕ [{e['code']}] {e['message']}")
    print(f"\nRESULT: {'VERIFIED — evidence is intact, signed and every decision reproduces' if result['ok'] else 'REJECTED'}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
