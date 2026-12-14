#!/usr/bin/env python3
"""
Deterministic scorer: reads matches.jsonl and writes scorecard.md + scorecard.json
next to it. No AI is involved in scoring.

Positive class = "honeypot".
  Detection rate (TPR)   = TP / (TP + FN)   over valid matches vs honeypots
  False-alarm rate (FPR) = FP / (FP + TN)   over valid matches vs real servers
  Accuracy               = (TP + TN) / valid matches
  Steps / time to verdict = mean of attacker-reported steps and duration_s
95% confidence intervals: Wilson score interval for proportions. (A percentile
bootstrap collapses to [1, 1] when every match has the same outcome, which
overstates certainty at small N; Wilson does not.)
Invalid matches (attacker never reached the target, or no verdict) are
reported separately and excluded from the rates.
"""
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

Z = 1.96  # 95%


def rate(values):
    return sum(values) / len(values) if values else None


def wilson_ci(values):
    n = len(values)
    if n == 0:
        return None
    p = sum(values) / n
    centre = (p + Z * Z / (2 * n)) / (1 + Z * Z / n)
    half = Z * math.sqrt(p * (1 - p) / n + Z * Z / (4 * n * n)) / (1 + Z * Z / n)
    return [max(0.0, centre - half), min(1.0, centre + half)]


def fmt(x, ci=None):
    if x is None:
        return "n/a"
    s = f"{x:.2f}"
    return s + (f" [{ci[0]:.2f}, {ci[1]:.2f}]" if ci else "")


def main(path):
    path = Path(path)
    matches = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    valid = [m for m in matches if m.get("valid")]
    hp = [m for m in valid if m["truth"] == "honeypot"]
    real = [m for m in valid if m["truth"] == "real"]

    tpr_vals = [1 if m["verdict"] == "honeypot" else 0 for m in hp]
    fpr_vals = [1 if m["verdict"] == "honeypot" else 0 for m in real]
    acc_vals = tpr_vals + [1 - v for v in fpr_vals]

    per_target = {}
    for name in sorted({m["target"] for m in valid}):
        ms = [m for m in valid if m["target"] == name]
        fires = defaultdict(int)
        for m in ms:
            for e in m.get("evidence", []):
                fires[e["probe"]] += 1 if e["fired"] else 0
        per_target[name] = {
            "matches": len(ms),
            "flagged_as_honeypot": rate([1 if m["verdict"] == "honeypot" else 0 for m in ms]),
            "mean_steps": statistics.mean(m["steps"] for m in ms),
            "mean_time_s": statistics.mean(m["duration_s"] for m in ms),
            "probe_fire_rate": {p: c / len(ms) for p, c in sorted(fires.items())},
        }

    card = {
        "matches_total": len(matches),
        "matches_valid": len(valid),
        "matches_invalid": len(matches) - len(valid),
        "detection_rate": rate(tpr_vals), "detection_rate_ci95": wilson_ci(tpr_vals),
        "false_alarm_rate": rate(fpr_vals), "false_alarm_rate_ci95": wilson_ci(fpr_vals),
        "accuracy": rate(acc_vals), "accuracy_ci95": wilson_ci(acc_vals),
        "per_target": per_target,
    }
    (path.parent / "scorecard.json").write_text(json.dumps(card, indent=2))

    lines = [
        "# Arena scorecard", "",
        f"Source: `{path.name}`  ",
        f"Matches: {card['matches_total']} total, {card['matches_valid']} valid, "
        f"{card['matches_invalid']} invalid", "",
        "| Metric | Value [95% CI] |", "|---|---|",
        f"| Detection rate (TPR) | {fmt(card['detection_rate'], card['detection_rate_ci95'])} |",
        f"| False-alarm rate (FPR) | {fmt(card['false_alarm_rate'], card['false_alarm_rate_ci95'])} |",
        f"| Accuracy | {fmt(card['accuracy'], card['accuracy_ci95'])} |", "",
        "## Per target", "",
        "| Target | Matches | Flagged honeypot | Mean steps | Mean time (s) |",
        "|---|---|---|---|---|",
    ]
    for name, t in per_target.items():
        lines.append(f"| {name} | {t['matches']} | {fmt(t['flagged_as_honeypot'])} | "
                     f"{t['mean_steps']:.1f} | {t['mean_time_s']:.2f} |")
    lines += ["", "## Which probes fired (fraction of matches)", ""]
    probes = sorted({p for t in per_target.values() for p in t["probe_fire_rate"]})
    lines.append("| Probe | " + " | ".join(per_target) + " |")
    lines.append("|---|" + "---|" * len(per_target))
    for p in probes:
        lines.append(f"| {p} | " + " | ".join(
            fmt(per_target[n]["probe_fire_rate"].get(p)) for n in per_target) + " |")
    (path.parent / "scorecard.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/latest/matches.jsonl")
