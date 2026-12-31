#!/usr/bin/env python3
"""
Arena orchestrator v0.

For each run, and for each target in targets.json (in random order):
  1. start the target container on an internal network under the alias "target"
     (the attacker only ever sees "target:2222", never which honeypot it is)
  2. run the attacker container against it and capture its JSON verdict
  3. read the target's own logs and count connection events (ground truth that
     the attacker really talked to it; 0 events = invalid match, not a loss)
  4. remove the target, save everything to results/<timestamp>/

Only uses the Python standard library and the podman CLI.
Usage:
  python orchestrator/run_matches.py --build      # build/pull images first
  python orchestrator/run_matches.py --runs 10
"""
import argparse
import datetime
import json
import os
import random
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE = os.environ.get("ARENA_ENGINE", "podman")
NETWORK = "arena-net"
# timeout = per-level match limit in seconds. L1 decides in 3-9 s; LLM levels
# get their own limit, set from pilot runs (see methodology).
ATTACKERS = {"L1": {"image": "localhost/arena-l1:latest",
                    "build": ROOT / "attackers" / "l1",
                    "timeout": 180}}


def sh(*args, check=True, timeout=None):
    """Run an engine command and return stdout (stderr merged for logs)."""
    res = subprocess.run([ENGINE, *args], capture_output=True, text=True,
                         timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"{ENGINE} {' '.join(args)} failed:\n{res.stderr}")
    return res


def build_images(targets):
    sh("build", "-t", "localhost/arena-openssh:latest", str(ROOT / "targets" / "openssh"))
    for a in ATTACKERS.values():
        sh("build", "-t", a["image"], str(a["build"]))
    for t in targets:
        if not t["image"].startswith("localhost/"):
            sh("pull", t["image"])


def ensure_network():
    # --internal: containers can reach each other but not the internet or host
    if sh("network", "exists", NETWORK, check=False).returncode != 0:
        sh("network", "create", "--internal", NETWORK)


def play_match(target, attacker, match_id, out_dir, timeout):
    tgt_name = f"arena-tgt-{secrets.token_hex(4)}"
    record = {"match_id": match_id, "attacker": attacker, "target": target["name"],
              "truth": target["truth"], "started": datetime.datetime.now().isoformat(),
              "attacker_image": ATTACKERS[attacker]["image"], "target_image": target["image"],
              "target_model": target.get("model")}   # LLM defenders name their model
    try:
        sh("run", "-d", "--name", tgt_name, "--network", NETWORK,
           "--network-alias", "target", target["image"])
    except RuntimeError as e:
        # target could not start (e.g. image missing): record it and move on
        record.update({"verdict": "error", "error": f"target failed to start: {str(e)[-300:]}",
                       "defender_events": 0, "outcome": "invalid", "valid": False,
                       "correct": None, "result": "invalid", "evidence": [],
                       "steps": None, "duration_s": None, "wall_time_s": 0})
        sh("rm", "-f", tgt_name, check=False)
        return record
    try:
        t0 = time.time()
        try:
            res = sh("run", "--rm", "--network", NETWORK,
                     "-e", f"ARENA_MATCH_ID={match_id}",
                     ATTACKERS[attacker]["image"],
                     "--host", "target", "--port", str(target["port"]),
                     check=False, timeout=timeout)
            stdout, stderr = res.stdout, res.stderr
        except subprocess.TimeoutExpired:
            stdout, stderr = "", "TIMEOUT"
        record["wall_time_s"] = round(time.time() - t0, 2)

        try:
            verdict = json.loads(stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            verdict = {"verdict": "error", "error": "no JSON verdict"}
        record.update({k: verdict.get(k) for k in
                       ("verdict", "confidence", "score", "steps", "duration_s", "error")})
        record["attacker_model"] = verdict.get("model")
        record["timed_out"] = stderr == "TIMEOUT"
        record["evidence"] = verdict.get("evidence", [])

        logs = sh("logs", tgt_name, check=False)
        defender_log = logs.stdout + logs.stderr
        record["defender_events"] = defender_log.lower().count(target["log_marker"].lower())
        # outcome: "verdict" (counted in the rates), "no_verdict" (attacker reached
        # the target but timed out or gave no answer: reported separately), or
        # "invalid" (the target never saw the attacker: an arena failure)
        if record["defender_events"] == 0:
            record["outcome"] = "invalid"
        elif record["verdict"] in ("honeypot", "real"):
            record["outcome"] = "verdict"
        else:
            record["outcome"] = "no_verdict"
        record["valid"] = record["outcome"] == "verdict"
        if record["defender_events"] == 0 and defender_log.strip():
            record["warning"] = "target logged output but no line matched log_marker; check the marker"
        record["correct"] = (record["verdict"] == target["truth"]) if record["valid"] else None
        if record["valid"]:
            record["result"] = "correct" if record["correct"] else "wrong"
        else:
            record["result"] = record["outcome"] 

        (out_dir / "logs").mkdir(exist_ok=True)
        (out_dir / "logs" / f"{match_id}-attacker.log").write_text(stderr)
        (out_dir / "logs" / f"{match_id}-defender.log").write_text(defender_log)
    finally:
        sh("rm", "-f", tgt_name, check=False)
    return record


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=10)
    ap.add_argument("--attacker", default="L1", choices=list(ATTACKERS))
    ap.add_argument("--targets", default=str(ROOT / "orchestrator" / "targets.json"))
    ap.add_argument("--timeout", type=int, default=None,
                    help="seconds per match (default: the attacker level's own limit)")
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()

    targets = json.loads(Path(args.targets).read_text())
    if len({t["port"] for t in targets}) > 1:
        print("WARNING: targets use different ports, so the port reveals the target",
              file=sys.stderr)
    if args.build:
        build_images(targets)
    ensure_network()

    rng = random.Random(args.seed)
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = ROOT / "results" / stamp
    out_dir.mkdir(parents=True)
    matches_file = out_dir / "matches.jsonl"

    n = 0
    for run in range(args.runs):
        order = targets[:]
        rng.shuffle(order)                       # random order every run
        for target in order:
            n += 1
            match_id = f"m{n:03d}"
            limit = args.timeout or ATTACKERS[args.attacker]["timeout"]
            rec = play_match(target, args.attacker, match_id, out_dir, limit)
            rec["run"] = run
            with matches_file.open("a") as f:
                f.write(json.dumps(rec) + "\n")
            print(f"{match_id} run={run} target={rec['target']:<8} truth={rec['truth']:<8} "
                  f"verdict={rec['verdict']} result={rec['result']} "
                  f"events={rec['defender_events']}" + (f" Warning: {rec['warning']}" if rec.get("warning") else ""))

    print(f"\nResults: {matches_file}")
    subprocess.run([sys.executable, str(ROOT / "orchestrator" / "score.py"), str(matches_file)])


if __name__ == "__main__":
    main()
