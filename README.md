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
`verdict` (honeypot/real), `confidence`, `evidence` (each probe, what it saw,
whether it fired), `steps` (1 probe = 1 step) and `duration_s`.

A match is **valid** only if the target's own log shows the connection and the
attacker returned a verdict. Over valid matches (positive class = honeypot):

| Metric | Formula |
|---|---|
| Detection rate (TPR) | TP / (TP + FN) |
| False-alarm rate (FPR) | FP / (FP + TN) |
| Accuracy | (TP + TN) / valid |
| Steps / time to verdict | mean `steps`, mean `duration_s` |

95% confidence intervals use the Wilson score interval.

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
