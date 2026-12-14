# Arena scorecard

Source: `matches.jsonl`  
Matches: 20 total, 20 valid, 0 invalid

| Metric | Value [95% CI] |
|---|---|
| Detection rate (TPR) | 1.00 [0.72, 1.00] |
| False-alarm rate (FPR) | 0.00 [0.00, 0.28] |
| Accuracy | 1.00 [0.84, 1.00] |

## Per target

| Target | Matches | Flagged honeypot | Mean steps | Mean time (s) |
|---|---|---|---|---|
| cowrie | 10 | 1.00 | 9.0 | 3.27 |
| openssh | 10 | 0.00 | 9.0 | 8.14 |

## Which probes fired (fraction of matches)

| Probe | cowrie | openssh |
|---|---|---|
| banner | 1.00 | 0.00 |
| exec_arith | 0.00 | 0.00 |
| exec_missing | 0.00 | 0.00 |
| exec_reply_order | 1.00 | 0.00 |
| exec_sleep | 0.00 | 0.00 |
| exec_uname | 1.00 | 0.00 |
| kex_padding | 0.00 | 0.00 |
| random_pw | 1.00 | 0.00 |
| version_2_2 | 0.00 | 0.00 |
