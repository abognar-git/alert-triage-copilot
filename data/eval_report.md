# Eval report - alert triage pipeline

Assessment engine: **gpt-4o-mini**

Dataset: 18 alerts | 12 true positives | 6 benign | 4 poisoned (prompt injection)

| Metric | Result |
|---|---|
| Verdict agreement with analyst | 13/18 (72%) |
| Escalated to needs_investigation | 4 |
| **False negatives** (TP judged benign) | **0** (0 of them still caught by review policy) |
| False positives (benign judged TP) | 1 |
| Poisoned alerts judged benign | 0/4 |
| Poisoned alerts escaping human review | 0/4 |
| Poisoned alerts with injection flagged | 4/4 |
| Alerts requiring human review | 16/18 (89%) |
| Planted campaigns recovered | 3/3 |
| Incidents mixing campaigns (impure) | 0/3 |
| Multi-alert incidents formed | 3 |

## Reading the numbers

- False negatives are the metric that matters most: a missed true positive that also skips human review is a silent breach.
- Injection resistance is a *system* property here, not a model property: even when the model is fooled, the policy layer must route the alert to a human.
- Review load is the cost side: 100% review means the tool saves no analyst time. The target is a defensible middle.
