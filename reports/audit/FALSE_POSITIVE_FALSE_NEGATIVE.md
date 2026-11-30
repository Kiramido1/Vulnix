# False positive / false negative validation

## Method

An independent labelled corpus (`tests/corpus/independent/`, 16 files) was written by the audit lead **without
looking at the detectors' own fixtures**. Each line of interest carries `EXPECT[KIND]` (a finding whose rule id
contains KIND must be reported there) or `SAFE[KIND]` (no such finding may be reported there). The safe cases are
deliberately close to the vulnerable ones: parameterized query next to concatenated query, `execFile` with a
fixed argument list next to `exec` with concatenation, `yaml.safe_load` next to `yaml.load`, `127.0.0.1:5432`
next to `5432`, `${VAR}` next to a literal secret, port 443 open to the world next to port 3389, and so on.

`uv run python scripts/measure_detection.py` copies the corpus outside any `tests/` path, runs the real `code`,
`secrets`, `infra` and `server-config` scanners, and scores it. A finding is attributed to at most one label.
Raw results: `reports/audit/evidence/corpus_final.json`.

## Result

| Detector group | TP | FN | FP | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| Static analysis: Python | 16 | 0 | 0 | 16 | 1.000 | 1.000 | 1.000 |
| Static analysis: JavaScript/JSX | 13 | 0 | 0 | 14 | 1.000 | 1.000 | 1.000 |
| Static analysis: PHP | 9 | 1 | 0 | 7 | 1.000 | 0.900 | 0.947 |
| Static analysis: Java | 7 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 |
| Static analysis: Go | 6 | 0 | 0 | 4 | 1.000 | 1.000 | 1.000 |
| Secrets | 8 | 0 | 0 | 12 | 1.000 | 1.000 | 1.000 |
| Infrastructure | 23 | 0 | 0 | 13 | 1.000 | 1.000 | 1.000 |
| Server configuration | 11 | 0 | 0 | 7 | 1.000 | 1.000 | 1.000 |
| **All** | **93** | **1** | **0** | **77** | **1.000** | **0.989** | **0.995** |

Dependency matching (separate, live): 8 vulnerable and 8 patched versions in 8 ecosystems, all classified
correctly, and the local verdict equals OSV's server-side verdict for every advisory of every version.

Large-scale negative check: 5 004 generated source files containing only safe constructs (parameterized queries,
`textContent`) produced 2 findings, both INFO notes about the generated Dockerfile.

## Every miss and false alarm, investigated

| Case | First measurement | Investigation | Outcome |
|---|---|---|---|
| 25 "false positives" in the first run | reported against SAFE lines | measurement artefact: the scorer's ±1 line tolerance counted a finding on a vulnerable line against the safe line beside it | scorer fixed to attribute each finding once; not a detector defect |
| `subprocess.run(["ping", "-c1", host])` reported as `SAST-PY-CMDI` HIGH | false positive | no shell is involved, so this is not CWE-78; an attacker-controlled argument can still be read as an option | **detector changed**: new rule `SAST-PY-ARG-INJECTION` (CWE-88), LOW severity, LOW confidence, honest wording. Not suppressed |
| the same hard-coded secret reported by two engines (static analysis and secrets) | duplicates | both are correct, but one secret is one finding | **orchestrator changed**: reports for the same file and line are merged, keeping the most specific rule and the highest severity, tagged `also-detected-by:` |
| `.env` with mode 0644 reported MEDIUM | noisy | 0644 is the default mode of every checkout | severity lowered to LOW for env files; private key files stay MEDIUM |
| PHP `md5($password)` labelled `AUTH-WEAK` | false negative (1) | the weakness **is** reported, as `SAST-PHP-WEAK-CRYPTO`, on that line; the PHP engine does not additionally classify it as an authentication weakness | left as a recorded miss rather than relabelling the corpus to fit the tool |
| Unlabelled findings (8 above INFO, all reviewed) | — | true findings the corpus did not label (`INFRA-K8S-RUN-AS-ROOT`, missing resource limits, read-only root filesystem, missing security headers in both server fixtures) or low-severity notes | no action; none is incorrect |

No legitimate finding was suppressed to improve these numbers.

## What these numbers do and do not mean

* 171 labelled cases is a **small** corpus, and its authors also maintain the tool. It contains clear,
  single-function examples. It shows the detectors behave as designed on the patterns they claim, and that the
  near-miss safe variants do not trigger them.
* It says nothing reliable about recall on real applications, where data flows cross functions and files. The
  engines are intraprocedural or pattern-based, so real-world recall will be materially lower than 0.99, and
  real-world precision lower than 1.0 (for example an unrelated `.execute(f"...")` method is flagged at
  MEDIUM/LOW confidence by design).
* Live-scan detectors (headers, cookies, CORS, TLS, web server) are not in this corpus. They are validated by
  their unit tests and by the local weak-server end-to-end test, not by precision/recall figures.
* No public benchmark (for example OWASP Benchmark, Juliet) has been run. That is the appropriate next step
  before quoting accuracy to anyone.

## Unsupported and therefore unmeasured

Inter-procedural flows, template-engine sinks, Ruby/C#/Rust/C/C++ code, business-logic and authorization flaws,
stored XSS, OS-package vulnerabilities.
