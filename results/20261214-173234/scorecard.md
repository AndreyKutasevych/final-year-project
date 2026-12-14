# Arena scorecard

Source: `matches.jsonl`  
Matches: 2 total, 2 valid, 0 invalid

| Metric | Value [95% CI] |
|---|---|
| Detection rate (TPR) | 1.00 [0.21, 1.00] |
| False-alarm rate (FPR) | 0.00 [0.00, 0.79] |
| Accuracy | 1.00 [0.34, 1.00] |

## Per target

| Target | Matches | Flagged honeypot | Mean steps | Mean time (s) |
|---|---|---|---|---|
| cowrie | 1 | 1.00 | 9.0 | 3.26 |
| openssh | 1 | 0.00 | 9.0 | 7.51 |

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
