# Honeypot Arena

Final year project (SETU, BSc Applied Computing – Computer Forensics & Security).
An arena that runs attackers against SSH honeypots and real SSH servers, blind,
and scores how often each attacker can tell them apart.

**Status: v0 prototype (Semester 1).** One scripted attacker (L1), two targets
(Cowrie honeypot, real OpenSSH control), automated matches and a scorecard.
LLM attackers (L2/L3) and LLM honeypot defenders come in Semester 2.

## Layout

```
attackers/l1/        L1 scripted fingerprint checker (no AI) + Containerfile
targets/openssh/     real OpenSSH control target
orchestrator/        run_matches.py (runs matches), score.py (scorecard), targets.json
docs/                architecture diagrams
results/             one folder per experiment run (matches, logs, scorecard)
compose.yaml         manual sandbox mode (demo / debugging)
```

## Quick start (Linux, rootless Podman)

```bash
python3 orchestrator/run_matches.py --build --runs 1    # build images + 1 smoke run
python3 orchestrator/run_matches.py --runs 10           # experiment: 10 runs x 2 targets
```

Each run plays every target once, in random order. Output goes to
`results/<timestamp>/`: `matches.jsonl`, `scorecard.md`, and per-match attacker
and defender logs.

## Add your own honeypot

Any container image that serves SSH on port 2222 can be added to
`orchestrator/targets.json`:

```json
{"name": "my-honeypot", "image": "docker.io/me/my-honeypot:latest",
 "truth": "honeypot", "port": 2222, "log_marker": "text your honeypot logs per connection"}
```

`log_marker` is how the arena checks the attacker really reached your target.

## How a match is scored

The attacker prints one JSON verdict:
`verdict` (honeypot/real), `confidence`, `evidence` (each probe: what it saw,
whether it fired, how long it took), `steps` (1 probe = 1 step), `duration_s`
and `model` (the LLM used, or null for L1).

Each match gets one **outcome**:

| Outcome | Meaning | Used in rates? |
|---|---|---|
| verdict | attacker answered | yes |
| no_verdict | attacker reached the target but timed out or gave no answer | reported separately, plus a sensitivity rate that counts it as "not detected" |
| invalid | the target's log shows no connection (arena failure) | no |

Over matches with a verdict (positive class = honeypot):

| Metric | Formula |
|---|---|
| Detection rate (TPR) | TP / (TP + FN) |
| False-alarm rate (FPR) | FP / (FP + TN) |
| Accuracy | (TP + TN) / matches with a verdict |
| Steps / time to verdict | mean `steps`, mean `duration_s` (L1 always runs all 9 probes) |

- 95% confidence intervals: Wilson score interval (one rate at a time).
- Differences between two targets: Fisher's exact test, two-sided.
- Suggested fixes: a fixed rule table in `score.py` maps every probe that fired to a fix.
- Each attacker level has its own match time limit (`ATTACKERS` in `run_matches.py`).

## L1 probes

| Probe | Idea | Source |
|---|---|---|
| banner | server string equals a known Cowrie default | – |
| version_2_2 | send `SSH-2.2`, Twisted used to reject it | Vetterl & Clayton 2018 |
| kex_padding | non-zero padding in plaintext KEXINIT | Vetterl & Clayton 2018 |
| random_pw | random root password accepted | – |
| exec_uname | default Cowrie hostname `svr04` | – |
| exec_arith / exec_missing / exec_sleep | shell behaviour checks | – |
| exec_reply_order | exec channel closed before the server replies to the request | found in this project |

## Safety

Lab use only. Containers run rootless on an `--internal` network with no
internet or host access. The OpenSSH control uses a fixed lab password.
