# Data Sources

This document lists every dataset used in the project, where it comes from, what was changed, and what its limits are. Only synthetic data and one public sample are used. No real personal data is stored in the repository.

## 1. Overview

| Dataset | File | Origin | Real data? |
|---|---|---|---|
| Hand-written sample | `docs/sample_logs.csv` | Written by the team for the data dictionary and the first tests (63 data lines) | No |
| Generated dataset | `data/synthetic_logs.csv`, `data/labels.csv` | Created by `src/loganalyzer/generate_logs.py` (seed 42) | No |
| Loghub OpenSSH sample | `data/loghub_openssh_sample.csv` | Converted from the public Loghub file `OpenSSH_2k.log` | Yes, but IP addresses and user names are replaced |

## 2. Hand-written sample

`docs/sample_logs.csv` was written by the team. It contains planted patterns for rules R1 to R5, boundary cases and six malformed lines. The expected results are in `data_dictionary.md`, section 6.

## 3. Generated dataset

`generate_logs.py` creates normal background activity, planted patterns (positive, boundary and near-miss cases) and a few malformed lines. The same seed gives the same files. `labels.csv` is written from the plan in the generator, not by running the rules. The format of `labels.csv` is described in `data_dictionary.md`, section 6. A larger file for the benchmark is created with the `--background-events` option.

Limit: the data is synthetic. Results on it show that the rules follow their definitions. They do not show how the rules would perform on real traffic.

## 4. Loghub OpenSSH sample

### 4.1 Provenance

| Item | Value |
|---|---|
| Collection | Loghub, a collection of system log datasets for log analytics research |
| Repository | https://github.com/logpai/loghub |
| Dataset and file | `OpenSSH/OpenSSH_2k.log` (the 2,000-line sample of the OpenSSH dataset) |
| Version used | Repository commit `dd61d0952749ee7963bde24220d1be5ede023033` (14 June 2025) |
| Download | https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log |
| Access date | 13 December 2026 |
| Description (from the Loghub OpenSSH README) | Log of an OpenSSH server in a lab, collected over 28+ days. The 2,000-line sample covers about four hours on a single day (06:55 to 11:04) |
| Labels | None. Loghub does not label the OpenSSH dataset |
| Paper | Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. In ISSRE, 2023. https://arxiv.org/abs/2008.06448 |

### 4.2 Licence

The Loghub licence file says:

> The datasets are freely available for research or academic work, subject to the following condition: For any usage or distribution of the loghub datasets, please refer to the loghub repository URL (https://github.com/logpai/loghub) and cite the following loghub paper where applicable.
>
> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics. In ISSRE, 2023.
>
> The above license notice shall be included in all copies of the datasets.

This project is coursework, which is academic work. The notice above is included here because `data/loghub_openssh_sample.csv` is a copy derived from the dataset. The original file is not stored in the repository.

### 4.3 Sensitive data

Loghub states that, wherever possible, its logs are not sanitized, anonymized or modified. The OpenSSH log contains real IP addresses of remote hosts and user names that were typed at the server, including one successful login. For this reason the converter `src/loganalyzer/convert_loghub.py` removes them before anything is stored:

| Original data | What is done |
|---|---|
| IP address | Replaced by a private address (`10.20.x.y`). The same original address always gets the same new one, so repeated attempts from one host stay visible |
| User name | Common default account names that attackers guess (`root`, `admin`, `test`, ...) are kept. Every other name is replaced by `user_001`, `user_002`, ... |
| Message text | Not copied. A fixed text is written (`Failed SSH password` or `Accepted SSH login`) |

The raw file is downloaded to `data/raw/`, which is listed in `.gitignore`, so it is never committed.

### 4.4 How the lines are converted

| Line in the OpenSSH log | Event |
|---|---|
| `Failed password for [invalid user] NAME from IP port N ssh2` | `login_failed` |
| `Accepted password` or `Accepted publickey for NAME from IP port N ssh2` | `login_success` |
| `message repeated N times: [ Failed password ... ]` | N `login_failed` events with the same time |
| Any other line (disconnects, PAM messages, ...) | Skipped |

The source is set to `auth-server`. The log has no year, so the converter uses 2026. The rules use only time differences, so the year does not change any result.

Result for `OpenSSH_2k.log`: 2,000 lines read, 529 events written (528 `login_failed`, 1 `login_success`), 1,479 lines skipped, 24 distinct IP addresses replaced and 42 user names replaced. The parser accepts all 529 lines.

To create the file again:

```
mkdir data/raw
curl -o data/raw/OpenSSH_2k.log https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033/OpenSSH/OpenSSH_2k.log
python src/loganalyzer/convert_loghub.py data/raw/OpenSSH_2k.log data/loghub_openssh_sample.csv
```

In Windows PowerShell write `curl.exe` instead of `curl`.

### 4.5 Limits

- There are no labels, so precision and recall cannot be calculated on this sample. It is used to check that the parser and the rules work on the format of a real log, and the alerts can only be inspected by hand.
- Only `login_failed` and one `login_success` event exist. Rules R3, R4 and R5 have nothing to detect here.
- Most attempts are against `root` from many different hosts. R1 groups events by user name, so attempts from different hosts are counted together. This is a known limit of the rule design (see `threat_model.md`).
- The sample is small (about four hours). It does not represent SSH traffic in general.
- The source and the year are set by the converter and are not in the original log.

## 5. Privacy and ethics

- The repository contains only synthetic data and the converted Loghub sample. IP addresses are in private ranges only.
- The converted sample contains no original IP address, no personal-looking user name and no original message text.
- The data is used only for learning and for testing the tool, as described in `threat_model.md`, section 7.