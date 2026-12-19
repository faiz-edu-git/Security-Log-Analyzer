# Defects and limitations

Problems found during development and integration, and what was done.

| ID | Found | Found by | What was wrong | Status |
|---|---|---|---|---|
| D-01 | 13 Dec | Alishba | The Loghub converter missed a username with a leading space ("invalid user  0101"). | Fixed: regular expression changed, test added |
| D-02 | 8 Dec | Faizullah (pull request review) | The parser ended the program with SystemExit, which a library function should not do. | Fixed: parser raises ParserError, tests updated |
| D-03 | 14 Dec | Faizullah (pull request review) | save_alerts accepted an empty alert_id. Two empty IDs would give an unclear database error. | Fixed: clear StorageError, tests added |
| D-04 | 14 Dec | Faizullah (pull request review) | init_db deleted an older database file without telling the user. | Fixed: main.py prints a warning, tests added |
| D-05 | 17 Dec | Faizullah (integration run) | An alerts.csv file was committed by mistake. | Fixed: file removed and added to .gitignore |
| D-06 | 17 Dec | Faizullah (integration run) | An empty input file gave "Lines read: 0" and exit code 0 with no warning. | Fixed (18 Dec): warning on stderr, exit code 0, tests added |
| L-01 | 17 Dec | Faizullah (Loghub run) | The rules group by username, so one IP that tries many usernames a few times each raises no alert. In the Loghub sample (528 failed logins), 4 IPs tried 5 or more different usernames (430 failed logins), and 87 of these 430 are in no alert. In total, 116 of the 528 failed logins are in no alert. | Not fixed. Known limitation, described in the report |