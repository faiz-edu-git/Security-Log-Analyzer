# Analysis of errors and limits of the evaluation

## 1. Purpose and method

The evaluation compares the alerts with data/labels.csv written from the plan
(data/labels.csv): 28 alerts that must be raised, 22 near misses that must
not raise one, and 6 malformed lines that must be rejected. With the final
settings all five rules give TP 28, FP 0, FN 0, TN 22, and the parser rejects
all 6 malformed lines (docs/evidence/evaluation_results.txt).

A perfect score on this data is expected and says little by itself: the
labels follow the rule definitions, so a rule that implements its definition
correctly must match them. To see what errors look like, the evaluation was
run again with one setting changed at a time (docs/evidence/sensitivity_results.txt,
produced by src/loganalyzer/sensitivity.py).

## 2. False negatives: alerts that were missed

| Change | Missed | Cases | Why |
|---|---|---|---|
| R1 threshold 5 -> 6 | 12 | L001, L003, L015, ... | 12 of the 14 R1 alerts have exactly 5 failures, the threshold. |
| R1 window 120 -> 60 s | 2 | L003, L023 | Their 5 failures took between 60 and 120 seconds. |
| R2 gap 120 -> 60 s | 2 | L029, L035 | The success came 61 to 120 seconds after the last failure. |
| R3 switched off | 2 | L013, L044 | R3 has no threshold; without it, both privilege changes are lost. |
| R4 threshold 8 -> 10 | 2 | L008, L033 | Both bursts have exactly 8 requests. |
| R5 threshold 3 -> 4 | 2 | L006, L021 | Both bursts have exactly 3 denials. |

A stricter setting does not raise any false alarm, but it lowers recall
(R1 threshold 6: recall 57.1%).

## 3. False positives: false alarms

| Change | False alarms | Cases | Why |
|---|---|---|---|
| R1 threshold 5 -> 4 | 6 | L005, L010, L012, L026, L036, L040 | Near misses with exactly 4 failures now count. |
| R1 window 120 -> 180 s | 2 | L010, L012 | Near misses with 5 failures spread over 121 to 180 seconds now count. |
| R2 gap 120 -> 180 s | 2 | L002, L025 | A success 121 to 180 seconds after the failures now counts. |
| R4 threshold 8 -> 6 | 4 | L004, L011, L039, L047 | Near misses with 7 requests now count. |
| R5 threshold 3 -> 2 | 4 | L019, L030, L038, L050 | Near misses with 2 denials now count. |

A looser setting does not miss any planned attack, but it lowers precision
and raises the false positive rate (R1 threshold 4: precision 82.4%, FPR 27.3%).

## 4. What the pattern shows

- Every error comes from a case right at a boundary: exactly at the
  threshold, or one step outside it. The labelled data was built that way on
  purpose, so the tests are strict.
- Every setting trades one kind of error for the other. A stricter setting
  misses attacks, a looser setting raises false alarms. No setting removes both.
- R1's threshold is the most sensitive setting: it affects 14 labelled alerts
  and 6 near misses.
- Each error is traceable: the label ID, the rule and the evidence lines say
  exactly which case was missed or wrongly alerted.

## 5. A check on real data

The Loghub OpenSSH sample (data/loghub_openssh_sample.csv) gives 17 R1
alerts. The labels do not exist, so precision and recall cannot be computed.
The events show a limit that this evaluation cannot see: 4 IP addresses tried
5 or more usernames (one IP tried 28), and R1 counts per username, so most of
that activity raised no alert (password spraying; see docs/rules.md and
docs/integration_notes.md). On real logs there are false negatives that the
synthetic labels do not contain.

## 6. Limits of the evaluation

- The data is synthetic and the labels follow the rule definitions, so 100% on
  it does not mean 100% on real logs.
- The data set is small: 28 alerts and 22 near misses. One error moves a rate
  a lot. R3 has only 2 labelled alerts, so switching it off gives R3 a recall
  of 0%.
- The unit is one alert per burst, matched by rule, username and evidence
  lines. An alert that is slightly different (for example a longer burst) is
  counted as a false positive and a false negative.
- The per-rule TN counts the labels for ALL rules once for every rule, so the
  per-rule TN values do not add up to the overall TN.
- The rules use fixed thresholds. They would need tuning on real data, and
  they would not detect an attacker who stays just below them.

## 7. Conclusion

The evaluation works as a safety net: it gives a perfect score only when every
rule follows its definition, and every changed setting is detected as an
error. It does not prove that the rules work on real logs.
