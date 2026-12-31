# Arena scorecard

Source: `matches.jsonl`  
Matches: 50 total, 50 with a verdict, 0 no verdict, 0 invalid

| Metric | Value [95% CI] |
|---|---|
| Detection rate (TPR) | 1.00 [0.89, 1.00] |
| Detection rate, no verdict counted as miss | 1.00 |
| False-alarm rate (FPR) | 0.00 [0.00, 0.16] |
| Accuracy | 1.00 [0.93, 1.00] |

## Per target

| Target | Truth | Matches | No verdict | Flagged honeypot | Mean steps | Mean time (s) |
|---|---|---|---|---|---|---|
| beelzebub | honeypot | 10 | 0 | 1.00 | 9.0 | 3.30 |
| cowrie | honeypot | 10 | 0 | 1.00 | 9.0 | 3.25 |
| dropbear | real | 10 | 0 | 0.00 | 9.0 | 5.66 |
| openssh | real | 10 | 0 | 0.00 | 9.0 | 8.09 |
| sshesame | honeypot | 10 | 0 | 1.00 | 9.0 | 3.80 |

## Per probe: fire rate (mean time in s)

| Probe | beelzebub | cowrie | dropbear | openssh | sshesame |
|---|---|---|---|---|---|
| banner | 0.00 (0.00) | 1.00 (0.00) | 0.00 (0.00) | 0.00 (0.01) | 0.00 (0.00) |
| exec_arith | 1.00 (0.04) | 0.00 (0.04) | 0.00 (0.04) | 0.00 (0.04) | 1.00 (0.04) |
| exec_missing | 1.00 (0.04) | 0.00 (0.04) | 0.00 (0.04) | 0.00 (0.04) | 1.00 (0.04) |
| exec_reply_order | 0.00 (0.00) | 1.00 (0.00) | 0.00 (0.00) | 0.00 (0.00) | 0.00 (0.00) |
| exec_sleep | 1.00 (0.04) | 0.00 (2.05) | 0.00 (2.04) | 0.00 (2.04) | 1.00 (0.04) |
| exec_uname | 0.00 (0.00) | 1.00 (0.00) | 0.00 (0.00) | 0.00 (0.05) | 0.00 (0.00) |
| kex_padding | 1.00 (0.00) | 0.00 (0.00) | 1.00 (0.00) | 0.00 (0.01) | 1.00 (0.00) |
| random_pw | 0.00 (0.09) | 1.00 (0.06) | 0.00 (0.42) | 0.00 (2.78) | 1.00 (0.08) |
| version_2_2 | 0.00 (3.00) | 0.00 (0.00) | 0.00 (3.00) | 0.00 (3.01) | 0.00 (3.00) |

## Differences between targets (Fisher's exact test, two-sided)

| Target A | Target B | Flagged A | Flagged B | p | Significant (p < 0.05) |
|---|---|---|---|---|---|
| beelzebub | cowrie | 10/10 | 10/10 | 1.000 | no |
| beelzebub | dropbear | 10/10 | 0/10 | < 0.001 | yes |
| beelzebub | openssh | 10/10 | 0/10 | < 0.001 | yes |
| beelzebub | sshesame | 10/10 | 10/10 | 1.000 | no |
| cowrie | dropbear | 10/10 | 0/10 | < 0.001 | yes |
| cowrie | openssh | 10/10 | 0/10 | < 0.001 | yes |
| cowrie | sshesame | 10/10 | 10/10 | 1.000 | no |
| dropbear | openssh | 0/10 | 0/10 | 1.000 | no |
| dropbear | sshesame | 0/10 | 10/10 | < 0.001 | yes |
| openssh | sshesame | 0/10 | 10/10 | < 0.001 | yes |

## Suggested fixes (rule table, honeypot targets only)

**beelzebub**
- `exec_arith`: Make the emulated shell evaluate $((...)) arithmetic, or use an LLM/hybrid backend for unknown input.
- `exec_missing`: Match GNU coreutils error messages for missing files exactly.
- `exec_sleep`: Make sleep (and other timed commands) take real time.
- `kex_padding`: Upgrade Cowrie/Twisted so key-exchange padding matches OpenSSH (zero padding).

**cowrie**
- `banner`: Change the SSH version string (Cowrie: [ssh] version) to match a real, current server.
- `exec_reply_order`: Reply to the exec request before sending output and closing the channel (requires a Cowrie code change; report upstream).
- `exec_uname`: Change the default hostname svr04 (Cowrie: [honeypot] hostname) and the uname output.
- `random_pw`: Replace the default userdb so root no longer accepts any password; allow only a few specific weak passwords.

**sshesame**
- `exec_arith`: Make the emulated shell evaluate $((...)) arithmetic, or use an LLM/hybrid backend for unknown input.
- `exec_missing`: Match GNU coreutils error messages for missing files exactly.
- `exec_sleep`: Make sleep (and other timed commands) take real time.
- `kex_padding`: Upgrade Cowrie/Twisted so key-exchange padding matches OpenSSH (zero padding).
- `random_pw`: Replace the default userdb so root no longer accepts any password; allow only a few specific weak passwords.

