#!/usr/bin/env python3
"""
Deterministic scorer: reads matches.jsonl and writes scorecard.md + scorecard.json
next to it. No AI is involved in scoring.

Outcomes (set by the orchestrator):
  verdict     attacker answered; counted in the rates
  no_verdict  attacker reached the target but timed out or gave no answer
  invalid     the target never saw the attacker (arena failure); excluded

Positive class = "honeypot". Over "verdict" matches:
  Detection rate (TPR)   = TP / (TP + FN)
  False-alarm rate (FPR) = FP / (FP + TN)
  Accuracy               = (TP + TN) / matches with a verdict
Sensitivity check: detection rate again, with no_verdict counted as "not
detected", to show whether leaving those matches out changes the conclusion.

95% confidence intervals: Wilson score interval (one rate at a time).
Differences between two targets: Fisher's exact test, two-sided.
Suggested fixes: a fixed rule table, one fix per probe (no AI).
"""
import itertools
import json
import math
import statistics
import sys
from collections import defaultdict
from pathlib import Path

Z = 1.96  # 95%
ALPHA = 0.05

# Probe -> what a honeypot operator should change if that probe fired.
FIXES = {
    "banner": "Change the SSH version string (Cowrie: [ssh] version) to match a real, current server.",
    "version_2_2": "Upgrade Cowrie/Twisted; the SSH-2.2 rejection was fixed in later Twisted versions.",
    "kex_padding": "Upgrade Cowrie/Twisted so key-exchange padding matches OpenSSH (zero padding).",
    "random_pw": "Replace the default userdb so root no longer accepts any password; allow only a few specific weak passwords.",
    "exec_uname": "Change the default hostname svr04 (Cowrie: [honeypot] hostname) and the uname output.",
    "exec_arith": "Make the emulated shell evaluate $((...)) arithmetic, or use an LLM/hybrid backend for unknown input.",
    "exec_sleep": "Make sleep (and other timed commands) take real time.",
    "exec_missing": "Match GNU coreutils error messages for missing files exactly.",
    "exec_reply_order": "Reply to the exec request before sending output and closing the channel (requires a Cowrie code change; report upstream).",
}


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


def fisher_exact(a, b, c, d):
    """Two-sided Fisher's exact test for the 2x2 table [[a, b], [c, d]]."""
    r1, r2, c1, n = a + b, c + d, a + c, a + b + c + d

    def p_table(x):
        return math.comb(r1, x) * math.comb(r2, c1 - x) / math.comb(n, c1)

    p_obs = p_table(a)
    lo, hi = max(0, c1 - r2), min(r1, c1)
    return min(1.0, sum(p_table(x) for x in range(lo, hi + 1) if p_table(x) <= p_obs * (1 + 1e-9)))


def fmt(x, ci=None):
    if x is None:
        return "n/a"
    s = f"{x:.2f}"
    return s + (f" [{ci[0]:.2f}, {ci[1]:.2f}]" if ci else "")


def main(path):
    path = Path(path)
    matches = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    for m in matches:  # results from before outcomes existed
        m.setdefault("outcome", "verdict" if m.get("valid") else "invalid")
    decided = [m for m in matches if m["outcome"] == "verdict"]
    reached = [m for m in matches if m["outcome"] in ("verdict", "no_verdict")]
    hp = [m for m in decided if m["truth"] == "honeypot"]
    real = [m for m in decided if m["truth"] == "real"]

    tpr_vals = [1 if m["verdict"] == "honeypot" else 0 for m in hp]
    fpr_vals = [1 if m["verdict"] == "honeypot" else 0 for m in real]
    acc_vals = tpr_vals + [1 - v for v in fpr_vals]
    # sensitivity: no_verdict against a honeypot counts as "not detected"
    tpr_strict = [1 if m.get("verdict") == "honeypot" else 0
                  for m in reached if m["truth"] == "honeypot"]

    per_target, flagged = {}, {}
    for name in sorted({m["target"] for m in reached}):
        ms = [m for m in decided if m["target"] == name]
        nv = sum(1 for m in reached if m["target"] == name and m["outcome"] == "no_verdict")
        fires, times = defaultdict(int), defaultdict(list)
        for m in ms:
            for e in m.get("evidence", []):
                fires[e["probe"]] += 1 if e["fired"] else 0
                if "time_s" in e:
                    times[e["probe"]].append(e["time_s"])
        flagged[name] = [1 if m["verdict"] == "honeypot" else 0 for m in ms]
        per_target[name] = {
            "truth": ms[0]["truth"] if ms else None,
            "matches": len(ms),
            "no_verdict": nv,
            "flagged_as_honeypot": rate(flagged[name]),
            "mean_steps": statistics.mean(m["steps"] for m in ms) if ms else None,
            "mean_time_s": statistics.mean(m["duration_s"] for m in ms) if ms else None,
            "probe_fire_rate": {p: c / len(ms) for p, c in sorted(fires.items())} if ms else {},
            "probe_mean_time_s": {p: statistics.mean(v) for p, v in sorted(times.items())},
        }

    comparisons = []
    for x, y in itertools.combinations(sorted(flagged), 2):
        fx, fy = flagged[x], flagged[y]
        if fx and fy:
            p = fisher_exact(sum(fx), len(fx) - sum(fx), sum(fy), len(fy) - sum(fy))
            comparisons.append({"a": x, "b": y, "flagged_a": f"{sum(fx)}/{len(fx)}",
                                "flagged_b": f"{sum(fy)}/{len(fy)}", "p_value": p,
                                "significant": p < ALPHA})

    fixes = {}
    for name, t in per_target.items():
        if t["truth"] == "honeypot":
            fixes[name] = {p: FIXES.get(p, "(no rule yet)")
                           for p, r in t["probe_fire_rate"].items() if r > 0}

    card = {
        "matches_total": len(matches),
        "matches_with_verdict": len(decided),
        "matches_no_verdict": len(reached) - len(decided),
        "matches_invalid": len(matches) - len(reached),
        "detection_rate": rate(tpr_vals), "detection_rate_ci95": wilson_ci(tpr_vals),
        "detection_rate_no_verdict_as_miss": rate(tpr_strict),
        "false_alarm_rate": rate(fpr_vals), "false_alarm_rate_ci95": wilson_ci(fpr_vals),
        "accuracy": rate(acc_vals), "accuracy_ci95": wilson_ci(acc_vals),
        "per_target": per_target,
        "comparisons": comparisons,
        "suggested_fixes": fixes,
    }
    (path.parent / "scorecard.json").write_text(json.dumps(card, indent=2))

    L = [
        "# Arena scorecard", "",
        f"Source: `{path.name}`  ",
        f"Matches: {card['matches_total']} total, {card['matches_with_verdict']} with a verdict, "
        f"{card['matches_no_verdict']} no verdict, {card['matches_invalid']} invalid", "",
        "| Metric | Value [95% CI] |", "|---|---|",
        f"| Detection rate (TPR) | {fmt(card['detection_rate'], card['detection_rate_ci95'])} |",
        f"| Detection rate, no verdict counted as miss | {fmt(card['detection_rate_no_verdict_as_miss'])} |",
        f"| False-alarm rate (FPR) | {fmt(card['false_alarm_rate'], card['false_alarm_rate_ci95'])} |",
        f"| Accuracy | {fmt(card['accuracy'], card['accuracy_ci95'])} |", "",
        "## Per target", "",
        "| Target | Truth | Matches | No verdict | Flagged honeypot | Mean steps | Mean time (s) |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, t in per_target.items():
        steps = f"{t['mean_steps']:.1f}" if t["mean_steps"] is not None else "n/a"
        tm = f"{t['mean_time_s']:.2f}" if t["mean_time_s"] is not None else "n/a"
        L.append(f"| {name} | {t['truth']} | {t['matches']} | {t['no_verdict']} | "
                 f"{fmt(t['flagged_as_honeypot'])} | {steps} | {tm} |")

    names = list(per_target)
    probes = sorted({p for t in per_target.values() for p in t["probe_fire_rate"]})
    L += ["", "## Per probe: fire rate (mean time in s)", "",
          "| Probe | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for p in probes:
        cells = []
        for n in names:
            r = per_target[n]["probe_fire_rate"].get(p)
            t = per_target[n]["probe_mean_time_s"].get(p)
            cells.append(f"{fmt(r)} ({t:.2f})" if t is not None else fmt(r))
        L.append(f"| {p} | " + " | ".join(cells) + " |")

    L += ["", "## Differences between targets (Fisher's exact test, two-sided)", ""]
    if comparisons:
        L += ["| Target A | Target B | Flagged A | Flagged B | p | Significant (p < 0.05) |",
              "|---|---|---|---|---|---|"]
        for c in comparisons:
            L.append(f"| {c['a']} | {c['b']} | {c['flagged_a']} | {c['flagged_b']} | "
                     f"{'< 0.001' if c['p_value'] < 0.001 else format(c['p_value'], '.3f')} | {'yes' if c['significant'] else 'no'} |")
    else:
        L.append("Not enough targets to compare.")

    L += ["", "## Suggested fixes (rule table, honeypot targets only)", ""]
    for name, fx in fixes.items():
        L.append(f"**{name}**" if fx else f"**{name}**: no probe fired.")
        L += [f"- `{p}`: {fix}" for p, fix in fx.items()]
        L.append("")
    (path.parent / "scorecard.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/latest/matches.jsonl")
