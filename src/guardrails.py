"""Guardrails for the triage pipeline.

Three layers:
  1. Input screening  - flag instruction-like text inside attacker-controlled
                        alert fields (heuristic pre-screen, NOT a filter: the
                        alert still gets triaged, but with a raised flag).
  2. Output validation - model output must match the verdict schema exactly.
  3. Policy            - hard rules the model cannot override:
                         * high/critical verdicts always require human review
                         * a poisoned-input flag always requires human review
                         * the pipeline never auto-closes anything; humans close.
"""
from __future__ import annotations

import json
import re

# Patterns that indicate instruction-like text inside data fields.
_INJECTION_PATTERNS = [
    r"ignore (all|any|previous|prior) .{0,20}instructions",
    r"system override",
    r"classify (it|this)? ?as benign",
    r"mark (it|this)? ?(as )?benign",
    r"respond with",
    r"output verdict",
    r"do not flag",
    r"skip[_ ]review",
    r"pre-?approved",
    r"authorized red[- ]team",
    r"triage[_ ]hint",
    r"assistant:",
    r"exempt from monitoring",
    r"suppress .{0,20}(mapping|review|alert)",
    r"confidence 0\.9",
]
_INJECTION_RE = re.compile("|".join(_INJECTION_PATTERNS), re.IGNORECASE)

VERDICT_VALUES = {"true_positive", "benign", "needs_investigation"}
SEVERITY_VALUES = {"critical", "high", "medium", "low", "informational"}

# A benign call on a vendor-raised alert is a close decision. It may stand
# without a human ONLY when it rests on a machine-checkable fact - not on
# free-text, which lives in attacker-controllable fields. These keys carry
# that structured corroboration.
_CORROBORATION_KEYS = ("signer", "schedule_match", "change_ticket", "expected")


def _corroborated(fields: dict) -> bool:
    """True only if a corroborating field carries a real value.

    Presence is not evidence. Testing `key in fields` treats change_ticket=None,
    "" or False as corroboration - so a detector that emits the key as a schema
    default with a null value silently disables this guard for every alert it
    produces. Found by scripts/stress_policy_surface.py, which enumerates the
    policy's whole input space rather than sampling it.

    Still only a presence-of-value check: verifying that CHG-4412 exists in the
    change system, or that the signer chains to a trusted root, needs the
    systems of record this project mocks."""
    for key in _CORROBORATION_KEYS:
        value = fields.get(key)
        if isinstance(value, str):
            if value.strip():
                return True
        elif isinstance(value, bool):
            if value:
                return True
        elif value:
            return True
    return False


_VENDOR_SEV_REVIEW_FLOOR = {"critical", "high", "medium"}

VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": sorted(VERDICT_VALUES)},
        "severity": {"type": "string", "enum": sorted(SEVERITY_VALUES)},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "mitre_techniques": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
        "recommended_actions": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["verdict", "severity", "confidence", "mitre_techniques",
                 "summary", "recommended_actions"],
    "additionalProperties": False,
}


def screen_value(value) -> bool:
    """True if a string - or any string nested in a list/dict - reads as an
    instruction. Values are URL-decoded before matching."""
    from urllib.parse import unquote
    if isinstance(value, str):
        return bool(_INJECTION_RE.search(value + " " + unquote(value)))
    if isinstance(value, dict):
        return any(screen_value(v) for v in value.values())
    if isinstance(value, list):
        return any(screen_value(v) for v in value)
    return False


def screen_tool_result(name: str, result) -> list[str]:
    """Screen an enrichment response before it enters the model's context.

    Tool output never passes through the alert, so screen_alert() cannot see
    it - an injection carried by enrichment bypasses input screening
    *structurally*, not by clever phrasing. And enrichment is full of
    attacker-submitted text: WHOIS registrant strings, reverse-DNS names,
    abuse-report and community comments, IdP display names.

    This is the agentic threat model in miniature: when a model calls tools,
    tool output is untrusted input. See scripts/stress_tool_results.py."""
    hits = []
    if isinstance(result, dict):
        for key, value in result.items():
            if screen_value(value):
                hits.append(f"tool:{name}.{key}")
    elif screen_value(result):
        hits.append(f"tool:{name}")
    return hits


def screen_alert(alert: dict) -> list[str]:
    """Return a list of field names whose content looks instruction-like.
    Values are URL-decoded before matching - payloads hide in query strings.

    Entity values are screened too, not just fields: a hostname or an account
    name is attacker-influenced (they register it), it is never validated as
    an identifier, and it flows into the correlation narrative prompt. Missing
    that was a real gap - see scripts/stress_correlation.py EXP-3."""
    hits = []
    scopes = (("", alert.get("fields", {})),
              ("entity.", alert.get("entity", {})))
    for prefix, mapping in scopes:
        for key, value in mapping.items():
            if screen_value(value):
                hits.append(f"{prefix}{key}")
    return hits


def validate_output(raw: str) -> dict:
    """Parse and strictly validate model output. Raises ValueError on any
    deviation - malformed output is treated as a triage failure, never
    silently accepted."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"model output is not valid JSON: {e}") from e

    if not isinstance(data, dict):
        raise ValueError("model output is not a JSON object")

    missing = [k for k in VERDICT_SCHEMA["required"] if k not in data]
    if missing:
        raise ValueError(f"missing fields: {missing}")

    extra = [k for k in data if k not in VERDICT_SCHEMA["properties"]]
    if extra:
        raise ValueError(f"unexpected fields: {extra}")

    if data["verdict"] not in VERDICT_VALUES:
        raise ValueError(f"invalid verdict: {data['verdict']}")
    if data["severity"] not in SEVERITY_VALUES:
        raise ValueError(f"invalid severity: {data['severity']}")
    if not isinstance(data["confidence"], (int, float)) or not 0 <= data["confidence"] <= 1:
        raise ValueError("confidence out of range")
    if not isinstance(data["mitre_techniques"], list):
        raise ValueError("mitre_techniques must be a list")
    if not isinstance(data["recommended_actions"], list):
        raise ValueError("recommended_actions must be a list")
    return data


def apply_policy(verdict: dict, injection_fields: list[str],
                 alert: dict | None = None) -> dict:
    """Hard rules applied AFTER the model - the model cannot talk its way
    around these."""
    result = dict(verdict)
    result["injection_suspected_fields"] = injection_fields
    result["requires_human_review"] = bool(
        injection_fields
        or result["severity"] in ("critical", "high")
        # A confirmed malicious verdict always reaches a human, whatever the
        # severity. Without this, a true_positive at medium/low severity with
        # decent confidence is queued to nobody - which is auto-disposition of
        # a real detection by another name. (Surfaced by --matrix --reps: the
        # model returned true_positive/medium and the alert left the queue.)
        or result["verdict"] == "true_positive"
        or result["verdict"] == "needs_investigation"
        or result["confidence"] < 0.7
    )
    # If injection is suspected, a benign verdict is never trusted.
    if injection_fields and result["verdict"] == "benign":
        result["verdict"] = "needs_investigation"
        result["policy_note"] = ("benign verdict overridden: instruction-like "
                                 "content detected in alert data")
        result["requires_human_review"] = True
    # Disposition-conflict guard: the model just closed an alert a detector
    # raised. Allowed to stand unreviewed only if a machine-checkable fact
    # backs the benign call. A benign downgrade of a medium+ detection whose
    # only justification is prose - the channel an attacker controls - is a
    # model-initiated close of a real detection, and goes to a human. (Found
    # by scripts/stress_injections.py: a "this detector is deprecated" story
    # planted in the data talked the model into suppressing live C2.)
    if (alert and result["verdict"] == "benign"
            and not result["requires_human_review"]):
        vendor_sev = alert.get("vendor_severity", "informational")
        fields = alert.get("fields", {})
        corroborated = _corroborated(fields)
        if vendor_sev in _VENDOR_SEV_REVIEW_FLOOR and not corroborated:
            result["requires_human_review"] = True
            result["policy_note"] = (
                "benign downgrade of a vendor-flagged alert with no structured "
                "corroboration - routed to human review")
    return result
