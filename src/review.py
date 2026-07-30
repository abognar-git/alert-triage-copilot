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


def show(v, alert):
    c = SEV_COLOR.get(v["severity"], "")
    print(f"\n{'='*70}")
    print(f"{v['alert_id']}  {c}{v['severity'].upper()}{END}  "
          f"model verdict: {v['verdict']}  (confidence {v['confidence']:.2f})")
    print(f"{DIM}{alert['title']} | {alert['source']} | "
          f"{json.dumps(alert['entity'])}{END}")
    if v.get("injection_suspected_fields"):
        print(f"{RED}⚠ instruction-like content detected in: "
              f"{', '.join(v['injection_suspected_fields'])}{END}")
    if v.get("policy_note"):
        print(f"{RED}⚠ {v['policy_note']}{END}")
    print(f"\n{v['summary']}")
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
