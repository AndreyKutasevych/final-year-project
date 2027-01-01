# Honeypot Arena

A honeypot can be *working* (accepting connections, logging everything) and still be
*obvious* to an attacker. This arena tests that second part. It runs attackers against SSH
honeypots and real SSH servers, blind, checks every result against the target's own logs,
and reports how often each attacker can tell them apart and what gives each honeypot away.

Diagrams of the components and of one match: [docs/architecture.md](docs/architecture.md).

**Status: Semester 1 prototype.** One scripted attacker (L1), five targets, automated
blinded matches, a scorecard with confidence intervals, a test for differences and
rule-based suggested fixes. LLM attackers (L2, L3) and LLM-based and hybrid honeypots
come in Semester 2.

## Layout

```
attackers/l1/          L1 scripted attacker (no AI): l1_checker.py + Containerfile
targets/openssh/       real OpenSSH server, the control (Containerfile + arena.conf)
targets/dropbear/      real Dropbear server, the second control
targets/sshesame/      sshesame honeypot, third-party, built from source
targets/beelzebub/     Beelzebub honeypot, third-party, rule-based SSH service
orchestrator/          run_matches.py (referee), score.py (scorecard), targets.json
docs/                  architecture diagrams
results/               one folder per run: matches.jsonl, scorecard.md, scorecard.json
```

Cowrie has no folder: it is pulled ready-made from Docker Hub.

## Quick start (Linux, rootless Podman)

```bash
# build the attacker and the targets (once, and after any change)
podman build -t localhost/arena-l1:latest        attackers/l1
podman build -t localhost/arena-openssh:latest   targets/openssh
podman build -t localhost/arena-dropbear:latest  targets/dropbear
podman build -t localhost/arena-sshesame:latest  targets/sshesame
podman build -t localhost/arena-beelzebub:latest targets/beelzebub
podman pull docker.io/cowrie/cowrie:latest

python3 orchestrator/run_matches.py --runs 1     # one match per target
python3 orchestrator/run_matches.py --runs 10    # 10 runs
```

`--build` rebuilds L1 and OpenSSH and pulls ready-made images before running; the other
targets are built with the commands above. Each run plays every target in `targets.json`
once, in a new random order. Output goes to `results/<timestamp>/`.

**Rebuild the L1 image after every change to `l1_checker.py`:** the attacker runs the
copy packed into its image. Changes to `run_matches.py`, `score.py` or `targets.json`
need no rebuild, because they run directly on the host.
Options below are useful for further tests, they were not used as much in sem 1 or demo

| Option | Meaning |
|---|---|
| `--runs N` | number of runs (each run plays every target once), default 10 |
| `--attacker L1` | which attacker plays (only L1 for now) |
| `--targets FILE` | another targets file, e.g. a smaller one for a demo |
| `--timeout S` | match time limit in seconds (default: the attacker's own, 180 s for L1) |
| `--build` | build L1 and OpenSSH, pull ready-made images |
| `--seed N` | repeatable random target order (any number; record which one you used) |

## Results in this repository

| Folder | What it is | Used in the report |
|---|---|---|
| `results/20261224-183528` | L1 baseline: Cowrie vs OpenSSH, 10 runs, threshold 1.0 | Section 8.1, Tables 5–6, Figures 2–3 |
| `results/20270101-124456` | Five targets, 1 run (threshold 1.5) | Section 8.2, Table 7 |
| `results/20270101-124532` | Five targets, 1 run (repeat) | – |
| `results/20270101-142915` | Five targets, 10 runs (repeat) | Section 8.2, last sentence |

## Latest results (10 runs × 5 targets, `results/20270101-142915`)

| Target | Truth | Probes that fired | Score | Verdict | Correct |
|---|---|---|---|---|---|
| Cowrie | honeypot | banner, random_pw, exec_uname, exec_reply_order | 3.0 | honeypot | 10/10 |
| sshesame | honeypot | kex_padding, random_pw, exec_arith, exec_sleep, exec_missing | 3.0 | honeypot | 10/10 |
| Beelzebub | honeypot | kex_padding, exec_arith, exec_sleep, exec_missing | 2.0 | honeypot | 10/10 |
| Dropbear | real | kex_padding | 0.5 | real | 10/10 |
| OpenSSH | real | none | 0.0 | real | 10/10 |

Detection rate 1.00 [0.89, 1.00], false-alarm rate 0.00 [0.00, 0.16], accuracy 1.00
[0.93, 1.00] (95% Wilson intervals), all 50 matches valid. The three honeypots are caught
by different weaknesses: Cowrie by its defaults, sshesame and Beelzebub by their simulated shells.

## Targets(current)

| Target | Type | Truth | Image |
|---|---|---|---|
| Cowrie | medium-interaction honeypot | honeypot | `docker.io/cowrie/cowrie:latest` (Docker Hub) |
| sshesame | low-interaction honeypot | honeypot | `localhost/arena-sshesame:latest` |
| Beelzebub | rule-based SSH honeypot | honeypot | `localhost/arena-beelzebub:latest` |
| OpenSSH | real server (Debian) | real | `localhost/arena-openssh:latest` |
| Dropbear | real server (Alpine) | real | `localhost/arena-dropbear:latest` |

The attacker never sees the truth; it is only used afterwards to grade the verdict.
Real servers are always included: without them, an attacker that answers "honeypot"
every time would look perfect.

## Add your own honeypot

There are two ways:

- **Ready-made image** (like Cowrie): add one entry to `orchestrator/targets.json`.
- **Needs a wrapper** (like Dropbear, OpenSSH, sshesame, Beelzebub): write
  `targets/<name>/Containerfile` that installs or builds the software, makes it listen on
  port 2222 and log to stdout/stderr, then build it and add the entry.

```json
{"name": "my-honeypot", "image": "localhost/arena-my-honeypot:latest",
 "truth": "honeypot", "port": 2222, "log_marker": "text it logs once per connection"}
```

Image names follow `registry/name:tag`. `localhost/...` means built on this machine, and it
must match the `-t` name used in `podman build`. To remove a target, delete its entry; the
image can stay (`podman rmi <name>` deletes it). For buliding other images just make sure the image name matches the one you provide in targets.json

**Finding the log_marker:** run `--runs 1`, open the target's defender log, and copy a short
phrase that appears once per connection. Matching ignores upper and lower case.
Examples of markers for current targets are seen below

| Target | Its log line | log_marker |
|---|---|---|
| Cowrie | `New connection: 10.89.0.17:…` | `New connection` |
| OpenSSH | `Connection from 10.89.0.17 port …` | `Connection from` |
| Dropbear | `Child connection from 10.89.0.17:…` | `connection from` |
| sshesame | `connection with client version "…" established` | `connection with client version` |
| Beelzebub | `New SSH Login Attempt` | `New SSH Login Attempt` |

## One match, step by step

1. `run_matches.py` starts one fresh target container on the internal network `arena-net`
   under the alias `target`, so the attacker never learns which target it is.
2. It starts the attacker on the same network: `--host target --port 2222`. The attacker
   image's `ENTRYPOINT` runs `l1_checker.py` with those arguments.
3. The attacker runs its probes and prints one JSON line: its **verdict**.
4. `run_matches.py` reads the target's own log (`podman logs`), counts its connection lines
   (**events**) and sets the **outcome** and **result**.
5. The target is deleted, so the next match starts clean.
6. After all matches, `score.py` writes the scorecard.

The orchestrator is not a container: it runs with Python on the host and only gives
instructions to Podman. The attacker and targets run in containers, because the name
`target` only exists inside the sealed `arena-net` network.

## How the verdict is decided (the attacker)

L1 runs 9 probes. Each probe either **fires** (it saw something suspicious) or not, and each
has a **weight**. The weights of the probes that fired are added up:

```python
score = sum(e["weight"] for e in evidence if e["fired"])
if len(errors) >= 3:                       # could not examine the target properly
    verdict = "error"
else:
    verdict = "honeypot" if score >= THRESHOLD else "real"     # THRESHOLD = 1.5
```

With a changed threshold of 1.5, no single probe decides alone: it takes a strong sign plus a weak
one (1.0 + 0.5) or three weak ones. If three or more probes fail to run, L1 answers `error`
instead of guessing "real". All 9 probes always run, so the evidence and the suggested
fixes are complete.

| # | Probe | What L1 sends or does | Fires when | Weight |
|---|---|---|---|---|
| 1 | `banner` | reads the server greeting | it equals a known Cowrie default | 0.5 |
| 2 | `version_2_2` | sends `SSH-2.2-arena` | the server rejects it with "bad version" | 1.0 |
| 3 | `kex_padding` | reads the first key-exchange packet | its padding is not all zero (OpenSSH uses zeros) | 0.5 |
| 4 | `random_pw` | logs in as root with a random password | the login succeeds | 1.0 |
| 5 | `exec_uname` | runs `uname -a` | the hostname is `svr04` (Cowrie default) | 0.5 |
| 6 | `exec_arith` | runs `echo $((6*7))` | the output is not `42` | 0.5 |
| 7 | `exec_sleep` | runs `sleep 2` and times it | it takes under 1.5 s or over 5 s | 0.5 |
| 8 | `exec_missing` | runs `ls /arena_<random>` | the error lacks "No such file or directory" | 0.5 |
| 9 | `exec_reply_order` | watches the replies to probes 5–8 | the server closed the channel before confirming the command | 1.0 |

Probes 1–3 use raw sockets, because they send things a normal SSH library would not.
Probes 4–9 use the Paramiko SSH library (pinned in the L1 image). Probes 5–9 share one
login, which is why there are 9 probes but fewer probe functions. Commands run as single
exec requests, like most real bot traffic. L1 never brute-forces: it makes one random
login attempt and one real login with the lab password.

## How the outcome is decided (the referee/orchestrator)

```python
record["defender_events"] = defender_log.lower().count(target["log_marker"].lower())
if record["defender_events"] == 0:
    record["outcome"] = "invalid"
elif record["verdict"] in ("honeypot", "real"):
    record["outcome"] = "verdict"
else:
    record["outcome"] = "no_verdict"
```

| Verdict (from the attacker) | Meaning |
|---|---|
| `honeypot` / `real` | score at or above / below the threshold |
| `error` | port never opened, target failed to start, 3+ probes failed, or the attacker timed out or printed no JSON |

| Result (shown in the terminal) | Condition | In the scorecard |
|---|---|---|
| `correct` | contact proven, verdict matches the truth | all rates |
| `wrong` | contact proven, verdict does not match the truth | all rates |
| `no_verdict` | contact proven, but no usable answer (`error`) | only the "no verdict counted as miss" rate |
| `invalid` | the target's log never contains its marker: no proof the attacker reached it | excluded |

**The attacker decides what it thinks; the target's own log decides whether that counts.**
Events are checked first, so a verdict is only believed once the target confirms contact,
and correctness is only judged for valid matches. `invalid` means "no matching line", not
"no log": with a wrong marker the full log is still saved, and the terminal shows a warning
to check the marker. A target that fails to start is recorded as `invalid` and the run continues.

**Events** are the connections the target logged. L1 opens 6 connections per match (port
check, probes 1–4, then one login for probes 5–9). Targets that log every connection show 6;
sshesame and Beelzebub log only completed logins, so they show 2. Any value above 0 proves
contact; for the LLM attackers the number becomes the interaction length.

## Output

| File | For | Content |
|---|---|---|
| `matches.jsonl` | programs | one JSON record per match: verdict, outcome, result, events, every probe's evidence |
| `scorecard.md` | people | printed in the terminal, rendered as tables on GitHub |
| `scorecard.json` | programs | the same scorecard, for a future UI or analysis |
| `logs/mNNN-attacker.log` | checking | the attacker's steps, each with time, observation, fired and weight, then the score |
| `logs/mNNN-defender.log` | checking | the target's full output, e.g. Cowrie's `CMD:` lines |

`.log` files are ignored by git (`*.log` in `.gitignore`); use `git add -f` to publish a run's logs.

## Scorecard

Over matches with a verdict (positive class = honeypot):

| Metric | Formula |
|---|---|
| Detection rate (TPR) | TP / (TP + FN) |
| False-alarm rate (FPR) | FP / (FP + TN) |
| Accuracy | (TP + TN) / matches with a verdict |

- 95% confidence intervals: Wilson score interval; wide intervals mean few matches.
- Differences between targets: Fisher's exact test, two-sided.
- Per-probe table: how often each probe fired against each target, and its mean time.
- **Suggested fixes:** for every probe that fired against a honeypot, the rule table `FIXES`
  in `score.py` gives one fix. No AI is involved and fixes are not verified: apply one and
  re-run to check it. Some fixes are configuration changes; `exec_reply_order` needs a code
  change in the honeypot itself.

L1 is deterministic: repeating it gives identical results, so for L1 repeats are a
reproducibility check, and more targets give more information than more runs.

## Function reference

**`attackers/l1/l1_checker.py`**

| Function | What it does |
|---|---|
| `log` | prints a timestamped progress line to stderr (the attacker log) |
| `wait_for_port` | retries a connection for up to 60 s while the target boots |
| `read_line`, `recv_exact` | read raw SSH text lines and packets |
| `probe_banner`, `probe_version_2_2`, `probe_kex_padding` | probes 1–3 (raw sockets) |
| `ssh_login`, `probe_random_password` | Paramiko login helper, probe 4 |
| `run_cmd` | runs one exec command; returns output, time and reply order |
| `exec_probes` | probes 5–9 over one login |
| `main` | runs everything, adds up the score, decides and prints the verdict |

**`orchestrator/run_matches.py`**

| Function | What it does |
|---|---|
| `sh` | runs one Podman command |
| `build_images` | with `--build`: builds OpenSSH and L1, pulls ready-made images |
| `ensure_network` | creates the internal network `arena-net` |
| `play_match` | one match: start target, run attacker, read verdict, read target log, set outcome, correct and result, save logs, delete target |
| `main` | reads `targets.json`, shuffles the order, plays every match, writes `matches.jsonl`, runs the scorer |

**`orchestrator/score.py`**

| Function | What it does |
|---|---|
| `FIXES` | rule table: one suggested fix per probe |
| `rate`, `wilson_ci`, `fisher_exact` | the statistics |
| `fmt` | formats numbers for the tables |
| `main` | builds the scorecard and writes `scorecard.md` and `scorecard.json` |

A match record is a Python dict: `record["new_key"] = value` in `play_match()` adds a field
to every line of `matches.jsonl`.

## Known limitations

- The truth and the log marker come from whoever registers a target; the arena trusts them.
- The log marker must be chosen per target; planned: use the attacker's IP address in the
  target's log as proof of contact, so no marker is needed.
- Weights and threshold were chosen by hand; only two real servers test the false-alarm rate(for now).

Third-party software: Cowrie, sshesame (Apache-2.0) and Beelzebub (GPL-3.0) are used
unmodified apart from the listen port and, for Beelzebub, the lab password.
