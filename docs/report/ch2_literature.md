# Chapter 2: Literature review

## 2.1 Purpose of this chapter

This chapter reviews the sources that shaped the design of the Security Log
Analyzer: guidance on log management and incident response, advice on what to
log, a description of the attack pattern the rules target, and a source for
the evaluation metrics. It also lists the technical documentation used for the
implementation. The chapter ends with what these sources do not provide, which
is the gap this project fills.

## 2.2 Why logs need automated analysis

The NIST Guide to Computer Security Log Management [1] explains why
organisations need log management and describes its main stages: generating,
analysing, storing and disposing of logs. It recommends clear policies and
priorities, and it names a central challenge: there is often more log data than
people can analyse. NIST SP 800-61 Rev. 3 [2], the incident response guidance,
says the same from the detection side. Its adverse event analysis element notes
that the volume of potentially adverse events is generally high, so
organisations should rely on technical solutions that filter large event sets
down to a subset a person can review. It recommends tools that continuously
monitor log events for known malicious and suspicious activity and report their
findings, and it adds that an anomaly may have a benign or a malicious cause.

These two sources support the purpose of this project: reduce many log lines to
a few alerts for an analyst to review. The remark that anomalies can be benign
is the reason alerts in this project are described as "worth checking" and not
as proof of an attack. Both documents are general guidance. [1] dates from 2006
(a revision was still a draft when accessed) and neither defines log formats,
detection rules or thresholds.

## 2.3 What to log

The OWASP Logging Cheat Sheet [3] describes what application logs should record
for security purposes. It lists authentication successes and failures,
authorization (access control) failures and the use of higher-risk functionality,
and it advises a consistent, standard log format and care not to log too much
or too little. It also warns that data coming from other systems can be wrong or
forged and must be treated as untrusted.

These points are reflected in the project. The rules rely on authentication
events (R1, R2) and access control failures (R5), every event has the same six
fields, and the parser validates every field and rejects malformed lines
instead of trusting them. The cheat sheet is written for application developers.
It says what to log, not how to detect attacks, and it gives no thresholds.

## 2.4 The attack pattern behind the rules

MITRE ATT&CK technique T1110, Brute Force [4], describes an adversary who tries
many passwords to gain access to accounts when the password is not known. It
lists four sub-techniques: password guessing, password cracking, password
spraying and credential stuffing. Its mitigations include multi-factor
authentication and password and account policies, with a warning that strict
lockout policies can lock out legitimate users. The related detection guidance
describes correlating many failed authentications, including failures followed
by a success, over a time window that can be adjusted.

This matches rules R1 (repeated failed logins) and R2 (a success after repeated
failures), and it supports keeping the thresholds and windows in a
configuration file. Password spraying, which spreads attempts across many
accounts, is a separate variant. R1 counts failures per username, so it would
not detect spraying, and this is recorded as a limitation (Chapter 7). The
source describes attacker behaviour for enterprise systems and gives no fixed
threshold. The example time windows are several minutes, whereas the 120 seconds
used here is a choice made for a small prototype.

## 2.5 Evaluating a detector

The Google Machine Learning Crash Course page on classification metrics [5]
explains how true and false positives and negatives are used to calculate
accuracy, recall, precision, the false positive rate and F1. It points out that
accuracy can be misleading when one class is rare, because a system that always
predicts the common class still scores high, so recall, precision and the false
positive rate are more informative. It also shows that the best metric depends
on whether false alarms or missed cases cost more.

Most log events are normal and only a few are suspicious, so this project
reports precision, recall, F1 and the false positive rate and not accuracy. The
same source notes that with few cases a single error changes a rate a lot, which
is why results on the small synthetic data set are reported with caution
(Chapter 6). The course is about machine learning in general and does not say
how to match alerts to labelled cases. That matching rule was defined in this
project.

## 2.6 Technical documentation used

Three pieces of documentation guided the implementation. The Python datetime
documentation [6] describes converting text to a time with strptime, which
raises ValueError when the text does not match, and calculating durations with
timedelta. These are used to parse the two accepted timestamp formats and to
check the time windows. The Python csv module documentation [7] describes how
rows are read as lists of strings, which is why the parser checks the number
of fields in every row. The SQLite documentation on date functions [8] says
SQLite has no date type and that times can be stored as text in the format
YYYY-MM-DD HH:MM:SS, which is the format used for storage here. None of these
sources validates the content of a log line, so the parser does that itself.

## 2.7 Summary and gap

| Source | Used for |
|---|---|
| NIST SP 800-92 [1], NIST SP 800-61 Rev. 3 [2] | The purpose: filter many events to a few alerts; alerts as "worth checking" |
| OWASP Logging Cheat Sheet [3] | Event types, a fixed event format, validating input |
| MITRE ATT&CK T1110 [4] | Rules R1 and R2, adjustable thresholds, the spraying limitation |
| Google ML Crash Course [5] | Precision, recall, F1 and the false positive rate |
| Python datetime [6], csv [7], SQLite [8] | Parsing, time windows and storage |

None of the sources gives concrete thresholds, rule definitions, a log format
or a way to match alerts to labelled cases for a small system. This project
makes those decisions itself and tests them on labelled synthetic data and an
unlabelled real log sample.

## References

[1] K. Kent and M. Souppaya, Guide to Computer Security Log Management, NIST SP 800-92, September 2006. https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-92.pdf (accessed 1 Dec 2026).
[2] A. Nelson, S. Rekhi, M. Souppaya and K. Scarfone, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile, NIST SP 800-61 Rev. 3, April 2025. https://csrc.nist.gov/pubs/sp/800/61/r3/final (accessed 28 Nov 2026).
[3] OWASP Cheat Sheet Series, Logging Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html (accessed 1 Dec 2026).
[4] The MITRE Corporation, Brute Force, ATT&CK technique T1110, version 2.8, 3 November 2026. https://attack.mitre.org/techniques/T1110/ (accessed 3 Dec 2026).
[5] Google for Developers, Classification: Accuracy, recall, precision, and related metrics, Machine Learning Crash Course. https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall (accessed 3 Dec 2026).
[6] Python Software Foundation, datetime: Basic date and time types, Python 3 documentation. https://docs.python.org/3/library/datetime.html (accessed 28 Nov 2026).
[7] Python Software Foundation, csv: CSV File Reading and Writing, Python 3 documentation. https://docs.python.org/3/library/csv.html (accessed 28 Nov 2026).
[8] SQLite, Date And Time Functions. https://sqlite.org/lang_datefunc.html (accessed 28 Nov 2026).
