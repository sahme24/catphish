## CatPhish scorecard (held-out set, built-in rules, offline)

Measured on commit `e71b817b5f9d`. A message counts as flagged at score >= 20 (SUSPICIOUS or worse). Scams are the positive class. Brackets give the 95% Wilson interval: the set is small, so read the lower end.

| Channel | Scams | Ordinary | Precision | Recall | F1 | False positive rate |
|---|---:|---:|---:|---:|---:|---:|
| All | 17 | 34 | 100.0% (82% to 100%) | 100.0% (82% to 100%) | 100.0% | 0.0% (0% to 10%) |
| Email | 10 | 11 | 100.0% (72% to 100%) | 100.0% (72% to 100%) | 100.0% | 0.0% (0% to 26%) |
| SMS | 7 | 23 | 100.0% (65% to 100%) | 100.0% (65% to 100%) | 100.0% | 0.0% (0% to 14%) |

### Confusion matrix

| Channel | Scam flagged (TP) | Scam missed (FN) | Ordinary flagged (FP) | Ordinary clear (TN) |
|---|---:|---:|---:|---:|
| All | 17 | 0 | 0 | 34 |
| Email | 10 | 0 | 0 | 11 |
| SMS | 7 | 0 | 0 | 23 |

### Verdicts given

| Channel | Scams: clean / suspicious / malicious | Ordinary: clean / suspicious / malicious |
|---|---|---|
| All | 0 / 15 / 2 | 34 / 0 / 0 |
| Email | 0 / 10 / 0 | 11 / 0 / 0 |
| SMS | 0 / 5 / 2 | 23 / 0 / 0 |
