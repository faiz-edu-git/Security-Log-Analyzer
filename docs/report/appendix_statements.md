# Appendix: Statements

## A. Contribution statement

The project was done by two students. Both worked on the design, the data format and the report. Each student was responsible for separate modules, and each module has its author's tests. All work was merged through Git, so the commit history shows who changed what and when.

| Area | Alishba Rafaqat (S2024105030) | Faizullah Khan (S2024105036) |
|---|---|---|
| Input and data | Log parser (CSV and JSON), configuration loader and `config.json`, data dictionary | Event format document (shared) |
| Detection | none | Rules R1 to R5, alert format, rule engine, alert numbering and summary |
| Storage and output | SQLite storage, CSV export, command-line program `main.py` | Graphical interface (Tkinter) |
| Data and evaluation | Synthetic data generator, labels, Loghub converter, hand-written sample | Evaluation program, sensitivity experiments, analysis of errors and limits |
| Testing | Tests for parser, configuration, storage, command line, generator, converter, integration and benchmark | Tests for the rules, engine, evaluation, sensitivity and graphical interface |
| Performance | Benchmark program and performance results | none |
| Documents | Design, threat model, data sources, defect log, performance, README, evidence | Rule specification, alert format, test plan for the rules, analysis, integration notes |
| Report | Chapters 1, 3, 5 (part A), 6 (part A) | Chapters 2, 4, 5 (part B), 6 (part B), 7 |
| Shared | Weekly log, literature matrix, Chapter 8, code reviews of each other's pull requests, the Phase 2 video (each recorded and spoke about own part) | same |

Both students reviewed each other's work. Problems found in review were recorded in the defect log (`docs/defects.md`) and fixed by the author of the module.

(This statement was written by Alishba Rafaqat from the repository history and must be confirmed by Faizullah Khan.)

## B. Statement on the use of AI assistance

The course allows the use of AI assistance if the student understands the work and states the use. This statement says where an AI assistant (Claude, made by Anthropic) was used by Alishba Rafaqat.

**What the AI assistant was used for.**

- Explaining concepts (for example how a parser, a SQLite database, a transaction and exit codes work) and planning the weekly tasks.
- Drafting code and tests for the modules I was responsible for: the parser, storage, configuration, command-line program, data generator, Loghub converter and benchmark.
- Reviewing my code and finding problems, and explaining error messages.
- Drafting the text of my documents and of my report chapters (1, 3, 5 part A and 6 part A), the README and the demonstration scripts for the video.
- Suggesting what to check and which commands to run.

**What I did myself.**

- I created every file in my own repository, ran every command and every test on my own laptop, and pushed every commit from my own account. The commit history shows the real dates; no commit was changed or back-dated.
- I ran the benchmark on my computer, so the performance numbers are my own measurements.
- I took the evidence outputs and screenshots, and recorded my part of the video with my own voice and my own screen.
- I read the text and the code, and changed them where they did not match what the project does. Several mistakes in the AI assistant's output were found and corrected during the project, for example a wrong claim about what the parser rejects, a duplicated section of the weekly log, and a wrong number in the defect log.
- I confirmed the results on a fresh copy of the repository (a new clone).

**Limits of this statement.** The code and text that the AI assistant drafted were written in the conversation and then copied into the repository by me. I am responsible for everything in the files I submit. The other team member used AI assistance separately, and his statement is his own.
(Signed) Alishba Rafaqat, January 2027