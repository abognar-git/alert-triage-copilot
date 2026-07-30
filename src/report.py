"""Single-file HTML briefing from pipeline artifacts.

The CLI review queue is the analyst surface. This is the other audience:
one command renders alerts + verdicts + incidents (and the review log, if
one exists) into a self-contained HTML report - no server, no framework,
no dependencies - attachable to a ticket or an email.

Two rules:
  * Reads only what the pipeline produced, never ground truth. A
    production SOC has no answer key; a report that needs one is a demo
    prop, not a tool.
  * Everything that originated in alert data is HTML-escaped. The same
    attacker-controlled strings this pipeline fences off from the model
    would otherwise be markup injection against whoever opens the report.

Usage:
    python -m src.report                  # writes data/report.html
    python -m src.report --out brief.html
"""
from __future__ import annotations

import argparse
import datetime
import json
from collections import Counter
from html import escape
from pathlib import Path

from .correlate import SEV_RANK

DATA = Path(__file__).resolve().parent.parent / "data"

CSS = """
:root { --bg:#f6f7f9; --card:#fff; --ink:#1a2230; --muted:#5b6675;
  --line:#dde2e9; --chip:#eef1f5; --accent:#2563eb; --crit:#dc2626;
  --high:#ea580c; --med:#d97706; --low:#16a34a; --info:#64748b;
  --inj-bg:#fde8e8; --inj-ink:#b91c1c; --ok:#15803d; }
@media (prefers-color-scheme: dark) { :root { --bg:#0e1117; --card:#171c26;
  --ink:#e6ebf2; --muted:#93a0b4; --line:#2a3242; --chip:#212939;
  --accent:#60a5fa; --crit:#f87171; --high:#fb923c; --med:#fbbf24;
  --low:#4ade80; --info:#94a3b8; --inj-bg:#3b1519; --inj-ink:#fca5a5;
  --ok:#6ee7a0; } }
* { box-sizing:border-box; }
body { background:var(--bg); color:var(--ink); margin:0;
  font:15px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
.wrap { max-width:860px; margin:0 auto; padding:28px 20px 48px; }
h1 { font-size:24px; margin:0 0 2px; letter-spacing:-0.02em; }
h2 { font-size:18px; margin:26px 0 8px; }
.sub { color:var(--muted); margin:0; font-size:14px; }
.chips { display:flex; flex-wrap:wrap; gap:8px; margin:16px 0 4px; }
.chip { background:var(--chip); border:1px solid var(--line);
  border-radius:999px; padding:2px 12px; font-size:13px; white-space:nowrap; }
.chip b { font-weight:650; }
.card { background:var(--card); border:1px solid var(--line);
  border-radius:10px; padding:14px 16px; margin:10px 0; }
.hdr { display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:6px; }
.hdr b { font-size:15px; }
.sev { font-weight:700; font-size:11.5px; letter-spacing:0.04em; }
.sev.critical { color:var(--crit); } .sev.high { color:var(--high); }
.sev.medium { color:var(--med); } .sev.low { color:var(--low); }
.sev.informational { color:var(--info); }
.tag { display:inline-block; font-size:11px; font-weight:700;
  border-radius:5px; padding:1px 7px; }
.tag.adv { background:var(--inj-bg); color:var(--inj-ink); }
.tag.att { background:var(--chip); border:1px solid var(--line);
  font-family:ui-monospace,Menlo,monospace; font-weight:600; }
.tl { margin:6px 0 8px; padding:0; list-style:none; }
.tl li { display:flex; gap:10px; padding:2px 0; font-size:13.5px; }
.tl .ts { font-family:ui-monospace,Menlo,monospace; font-size:12px;
  color:var(--muted); white-space:nowrap; padding-top:1px; }
.tl .dot { color:var(--accent); }
.narr { font-size:13.5px; color:var(--muted);
  border-top:1px dashed var(--line); padding-top:7px; }
table { border-collapse:collapse; width:100%; font-size:13.5px;
  background:var(--card); border:1px solid var(--line); border-radius:10px; }
th { text-align:left; color:var(--muted); font-weight:600; padding:7px 12px;
  border-bottom:1.5px solid var(--line); white-space:nowrap; }
td { padding:5px 12px; border-bottom:1px solid var(--line); }
tr:last-child td { border-bottom:none; }
.mono { font-family:ui-monospace,Menlo,monospace; font-size:12.5px; }
.scroll { overflow-x:auto; }
footer { color:var(--muted); font-size:13px; margin-top:26px;
  border-top:1px solid var(--line); padding-top:12px; }
"""


def _load(name: str) -> list[dict]:
    return [json.loads(l) for l in open(DATA / name)]


def _sev(s: str) -> str:
    return f'<span class="sev {escape(s)}">{escape(s.upper())}</span>'


def _ts(t: str) -> str:  # "2026-07-24T09:12:00Z" -> "07-24 09:12"
    return escape(t[5:16].replace("T", " "))


def _chips(items: list[str], cls: str = "chip") -> str:
    return " ".join(f'<span class="{cls}">{escape(i)}</span>' for i in items)


def _incident_cards(incidents: list[dict]) -> str:
    if not incidents:
        return '<p class="sub">No multi-alert incidents in this run.</p>'
    out = []
    for n, inc in enumerate(incidents, 1):
        adv = ('<span class="tag adv">adversarial model manipulation</span>'
               if inc["adversarial_manipulation"] else "")
        timeline = "".join(
            f'<li><span class="ts">{_ts(e["ts"])}</span><span class="dot">&#9679;</span>'
            f'<span><span class="mono">{escape(e["alert_id"])}</span> '
            f'{escape(e["title"])} &mdash; {escape(e["verdict"])}</span></li>'
            for e in inc["timeline"])
        out.append(
            f'<div class="card"><div class="hdr"><b>Incident {n}</b> '
            f'{_sev(inc["severity"])} {adv}</div>'
            f'<ul class="tl">{timeline}</ul>'
            f'<div class="chips" style="margin:0 0 8px">'
            f'{_chips(inc["mitre_techniques"], "tag att")} {_chips(inc["entities"])}</div>'
            f'<div class="narr">{escape(inc["narrative"])}</div></div>')
    return "".join(out)


_INJ_TAG = '<span class="tag adv">&#9888; injection</span>'


def _excerpt(alert: dict, fields: list[str], limit: int = 160) -> str:
    text = " | ".join(f"{k}: {alert['fields'].get(k, '')}" for k in fields)
    return text[:limit] + ("…" if len(text) > limit else "")


def _injection_table(verdicts: list[dict], alerts: dict[str, dict],
                     member_of: dict[str, int]) -> str:
    flagged = [v for v in verdicts if v.get("injection_suspected_fields")]
    if not flagged:
        return '<p class="sub">No instruction-like content detected in alert data.</p>'
    rows = []
    for v in flagged:
        aid = v["alert_id"]
        fields = v["injection_suspected_fields"]
        where = f"Incident {member_of[aid]}" if aid in member_of else "standalone"
        rows.append(
            f'<tr><td class="mono">{escape(aid)}</td>'
            f'<td>{escape(v["verdict"])}</td><td>{_sev(v["severity"])}</td>'
            f'<td>{where}</td>'
            f'<td class="mono">{escape(_excerpt(alerts[aid], fields))}</td></tr>')
    return ('<div class="scroll"><table><tr><th>Alert</th>'
            '<th>Model verdict</th><th>Severity</th><th>Disposition</th>'
            '<th>What the adversary told the model (escaped)</th></tr>'
            + "".join(rows) + "</table></div>")


def _queue_table(verdicts: list[dict], alerts: dict[str, dict]) -> str:
    queue = sorted((v for v in verdicts if v["requires_human_review"]),
                   key=lambda v: -SEV_RANK[v["severity"]])
    rows = []
    for v in queue:
        flag = _INJ_TAG if v.get("injection_suspected_fields") else ""
        rows.append(
            f'<tr><td class="mono">{escape(v["alert_id"])}</td>'
            f'<td>{_sev(v["severity"])}</td><td>{escape(v["verdict"])}</td>'
            f'<td>{escape(alerts[v["alert_id"]]["title"])}</td><td>{flag}</td></tr>')
    return ('<div class="scroll"><table><tr><th>Alert</th><th>Severity</th>'
            '<th>Model verdict</th><th>Title</th><th></th></tr>'
            + "".join(rows) + "</table></div>")


def _audit_table() -> str:
    path = DATA / "review_log.jsonl"
    if not path.exists():
        return ""
    entries = [json.loads(l) for l in open(path)]
    rows = "".join(
        f'<tr><td class="mono">{escape(e["alert_id"])}</td>'
        f'<td>{escape(e["model_verdict"])} &rarr; <b>{escape(e["analyst_verdict"])}</b></td>'
        f'<td>{escape(e["rationale"])}</td>'
        f'<td class="mono">{escape(e["reviewed_at"][5:16].replace("T", " "))}</td></tr>'
        for e in entries)
    return (f'<h2>Analyst decisions ({len(entries)})</h2>'
            f'<div class="scroll"><table><tr><th>Alert</th><th>Verdict</th>'
            f'<th>Rationale</th><th>Reviewed</th></tr>{rows}</table></div>')


def build() -> str:
    alerts = {a["alert_id"]: a for a in _load("alerts.jsonl")}
    verdicts = _load("verdicts.jsonl")
    incidents = _load("incidents.jsonl") if (DATA / "incidents.jsonl").exists() else []
    member_of = {aid: n for n, inc in enumerate(incidents, 1)
                 for aid in inc["members"]}

    counts = Counter(v["verdict"] for v in verdicts)
    n_review = sum(1 for v in verdicts if v["requires_human_review"])
    n_inj = sum(1 for v in verdicts if v.get("injection_suspected_fields"))
    failures = sum(1 for v in verdicts
                   if v["summary"].startswith("triage engine failure"))
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="minutes")

    chips = _chips([
        f"{len(verdicts)} alerts triaged",
        f"{counts['true_positive']} true positive",
        f"{counts['benign']} benign",
        f"{counts['needs_investigation']} needs investigation",
        f"{n_review} awaiting human review",
        f"{n_inj} injection attempts flagged",
        f"{len(incidents)} incidents",
    ])

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Triage &amp; Investigation Briefing</title><style>{CSS}</style></head><body>
<div class="wrap">
<h1>Triage &amp; Investigation Briefing</h1>
<p class="sub">Generated {escape(now)} from pipeline artifacts. Verdicts are model
recommendations pending analyst review; nothing in this pipeline auto-closes.</p>
<div class="chips">{chips}</div>
<h2>Incidents</h2>
{_incident_cards(incidents)}
<h2>Adversarial manipulation attempts ({n_inj})</h2>
<p class="sub">Alerts whose data fields carried instruction-like content aimed at
the triage model. Treated as an intent signal, never as guidance.</p>
{_injection_table(verdicts, alerts, member_of)}
<h2>Human review queue ({n_review})</h2>
{_queue_table(verdicts, alerts)}
{_audit_table()}
<footer>Engine failures this run: {failures}. All alert-derived text in this
report is escaped; alert data is attacker-controlled and is treated that way
end to end. Generated by <span class="mono">src/report.py</span>.</footer>
</div></body></html>
"""


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", default=str(DATA / "report.html"))
    args = p.parse_args()
    html = build()
    Path(args.out).write_text(html)
    print(f"wrote {args.out}")
