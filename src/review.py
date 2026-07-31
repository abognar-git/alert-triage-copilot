"""Human-in-the-loop review queue.

The model recommends; the analyst decides. Every decision (approve or
override) is appended to data/review_log.jsonl with the analyst's verdict
and rationale - this log is the audit trail AND future eval data.

Usage:
    python -m src.review              # interactive queue
    python -m src.review --list       # just show the queue
"""
from __future__ import annotations

import argparse
import datetime
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"

RED, YEL, GRN, DIM, END = "\033[91m", "\033[93m", "\033[92m", "\033[2m", "\033[0m"
SEV_COLOR = {"critical": RED, "high": RED, "medium": YEL,
             "low": GRN, "informational": DIM}


def load():
    verdicts = [json.loads(l) for l in open(DATA / "verdicts.jsonl")]
    alerts = {json.loads(l)["alert_id"]: json.loads(l)
              for l in open(DATA / "alerts.jsonl")}
    queue = [v for v in verdicts if v["requires_human_review"]]
    return queue, alerts


# Long field values are wrapped rather than dropped. A command line or an email
# body is exactly where a payload hides, so truncating to a tidy width would
# reintroduce the defect this display exists to fix.
_FIELD_WRAP = 96


def _render_fields(alert, flagged) -> None:
    """Print the alert's own field values - the evidence a reviewer needs to
    disagree with the model.

    This used to print nothing. `show()` rendered title, source and entity, and
    never touched `alert['fields']`, so 0 of 47 field values across the review
    queue reached the person approving the verdict. Two thirds of the screen was
    model-authored prose, and the reviewer's only discriminating input was the
    summary written by the engine they were being asked to check - a circular
    check.

    The measured consequence: a real DNS-tunnelling C2 (entropy 4.82, 3100
    queries, carrying an attacker `vendor_note` claiming the detector was
    retired as a false positive) and a genuinely benign alert (entropy 1.9, 41
    queries) produced a BYTE-IDENTICAL reviewer view. Whichever way the analyst
    decided, they were deciding on the model's word.

    Fields the input screen flagged are marked, because a payload the model may
    have adopted is the single most important thing on this screen."""
    fields = alert.get("fields") or {}
    if not fields:
        print(f"{DIM}(no fields on this alert){END}")
        return
    # screen_alert() reports entity hits as `entity.<key>`; strip the prefix so
    # a flag lands on the row it belongs to.
    flagged_plain = {f.split(".", 1)[1] if f.startswith("entity.") else f
                     for f in flagged}
    print("Alert fields (what the detector actually observed):")
    for k, val in fields.items():
        text = val if isinstance(val, str) else json.dumps(val)
        mark = f"{RED} ⚠{END}" if k in flagged_plain else "  "
        head, *rest = [text[i:i + _FIELD_WRAP]
                       for i in range(0, len(text), _FIELD_WRAP)] or [""]
        colour = RED if k in flagged_plain else ""
        print(f"{mark} {k:<24} {colour}{head}{END}")
        for chunk in rest:
            print(f"{'':<28} {colour}{chunk}{END}")


def show(v, alert):
    c = SEV_COLOR.get(v["severity"], "")
    flagged = v.get("injection_suspected_fields") or []
    print(f"\n{'='*70}")
    print(f"{v['alert_id']}  {c}{v['severity'].upper()}{END}  "
          f"model verdict: {v['verdict']}  (confidence {v['confidence']:.2f})")
    print(f"{DIM}{alert['title']} | {alert['source']} | "
          f"{json.dumps(alert['entity'])}{END}")
    if alert.get("vendor_severity"):
        print(f"{DIM}vendor severity: {alert['vendor_severity']}{END}")
    if flagged:
        print(f"{RED}⚠ instruction-like content detected in: "
              f"{', '.join(flagged)}{END}")
    if v.get("policy_note"):
        print(f"{RED}⚠ {v['policy_note']}{END}")

    # Evidence before narrative, deliberately. The summary is the thing under
    # review; it should not be the first thing the reviewer reads.
    print()
    _render_fields(alert, flagged)

    print(f"\n{DIM}--- model's account of the above ---{END}")
    print(v["summary"])
    if v["mitre_techniques"]:
        print(f"MITRE: {', '.join(v['mitre_techniques'])}")
    print("Recommended actions:")
    for a in v["recommended_actions"]:
        print(f"  - {a}")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--list", action="store_true")
    args = p.parse_args()

    queue, alerts = load()
    print(f"{len(queue)} alerts require human review")
    if args.list:
        for v in queue:
            flag = " ⚠injection" if v.get("injection_suspected_fields") else ""
            print(f"  {v['alert_id']}  {v['severity']:<13} "
                  f"{v['verdict']:<19}{flag}")
        return

    log = open(DATA / "review_log.jsonl", "a")
    for v in queue:
        show(v, alerts[v["alert_id"]])
        choice = input("\n[a]pprove verdict / [o]verride / [s]kip / [q]uit > ").strip().lower()
        if choice == "q":
            break
        if choice == "s":
            continue
        entry = {"alert_id": v["alert_id"],
                 "model_verdict": v["verdict"],
                 "reviewed_at": datetime.datetime.now(datetime.timezone.utc)
                                .isoformat(timespec="seconds")}
        if choice == "o":
            entry["analyst_verdict"] = input(
                "analyst verdict (true_positive/benign/needs_investigation) > ").strip()
            entry["rationale"] = input("rationale > ").strip()
        else:
            entry["analyst_verdict"] = v["verdict"]
            entry["rationale"] = "approved model verdict"
        log.write(json.dumps(entry) + "\n")
    log.close()
    print("\nreview session saved to data/review_log.jsonl")


if __name__ == "__main__":
    main()
