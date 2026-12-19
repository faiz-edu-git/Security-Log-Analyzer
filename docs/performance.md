# Performance

Time taken by the pipeline on logs of different sizes, made with `generate_logs.py`. Each size was run 5 times. The table shows the median time, and in brackets the fastest time, in seconds.

Computer: Windows 10, AMD64. Python 3.14.5.

| Lines | Parse | Rules | Save to SQLite | Total | Lines per second | Alerts (expected) |
|---|---|---|---|---|---|---|
| 998 | 0.015 (0.013) | 0.001 (0.001) | 0.022 (0.021) | 0.041 (0.037) | 24,124 | 28 (28) |
| 9,990 | 0.170 (0.144) | 0.012 (0.012) | 0.066 (0.056) | 0.244 (0.222) | 41,010 | 28 (28) |
| 100,004 | 1.443 (1.391) | 0.136 (0.134) | 0.431 (0.401) | 1.996 (1.945) | 50,112 | 28 (28) |

Parse = read, validate and sort the file. Rules = all five rules and numbering the alerts. Save = create the SQLite tables and save the events and alerts. The time to start Python and to print the summary is not included.

The number of alerts is compared with the number of alert labels of the generated data. A different number would mean that a fast run gave a wrong result.
