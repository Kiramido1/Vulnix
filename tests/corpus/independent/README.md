# Independent validation corpus

Written by the audit lead without reference to the detectors' own fixtures, to measure false
positives and false negatives. Labels are comments on the line they describe:

* `EXPECT[KIND]` — a finding whose rule id contains `KIND` must be reported on this line (±1).
* `SAFE[KIND]`  — no finding whose rule id contains `KIND` may be reported on this line (±1).

`scripts/measure_detection.py` scores the corpus. Every credential here is synthetic.
