# Arena scorecard

Source: `matches.jsonl`  
Matches: 20 total, 20 with a verdict, 0 no verdict, 0 invalid

| Metric | Value [95% CI] |
|---|---|
| Detection rate (TPR) | 1.00 [0.72, 1.00] |
| Detection rate, no verdict counted as miss | 1.00 |
| False-alarm rate (FPR) | 0.00 [0.00, 0.28] |
| Accuracy | 1.00 [0.84, 1.00] |

## Per target

| Target | Truth | Matches | No verdict | Flagged honeypot | Mean steps | Mean time (s) |
|---|---|---|---|---|---|---|
| cowrie | honeypot | 10 | 0 | 1.00 | 9.0 | 3.25 |
| openssh | real | 10 | 0 | 0.00 | 9.0 | 8.92 |

## Per probe: fire rate (mean time in s)

| Probe | cowrie | openssh |
|---|---|---|
| banner | 1.00 (0.00) | 0.00 (0.01) |
| exec_arith | 0.00 (0.04) | 0.00 (0.04) |
| exec_missing | 0.00 (0.04) | 0.00 (0.05) |
| exec_reply_order | 1.00 (0.00) | 0.00 (0.00) |
| exec_sleep | 0.00 (2.05) | 0.00 (2.04) |
| exec_uname | 1.00 (0.00) | 0.00 (0.05) |
| kex_padding | 0.00 (0.00) | 0.00 (0.01) |
| random_pw | 1.00 (0.06) | 0.00 (3.61) |
| version_2_2 | 0.00 (0.00) | 0.00 (3.01) |

## Differences between targets (Fisher's exact test, two-sided)

| Target A | Target B | Flagged A | Flagged B | p | Significant (p < 0.05) |
|---|---|---|---|---|---|
| cowrie | openssh | 10/10 | 0/10 | < 0.001 | yes |

## Suggested fixes (rule table, honeypot targets only)

**cowrie**
- `banner`: Change the SSH version string (Cowrie: [ssh] version) to match a real, current server.
- `exec_reply_order`: Reply to the exec request before sending output and closing the channel (requires a Cowrie code change; report upstream).
- `exec_uname`: Change the default hostname svr04 (Cowrie: [honeypot] hostname) and the uname output.
- `random_pw`: Replace the default userdb so root no longer accepts any password; allow only a few specific weak passwords.

