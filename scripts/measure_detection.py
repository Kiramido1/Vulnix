"""Score the detectors against the independent labelled corpus (tests/corpus/independent).

    uv run python scripts/measure_detection.py [--json out.json]

Labels (see the corpus README): ``EXPECT[KIND]`` / ``SAFE[KIND]`` where KIND is a substring of the
rule id. A label in a trailing comment applies to its own line; a label on a comment-only line
applies to the next non-comment line. A finding counts for a label when its rule id contains KIND
and its line is within the tolerance of the labelled line.

Reported per detector group: TP, FN, FP (a KIND finding on a SAFE[KIND] line, or any finding above
INFO in a file marked wholly safe), TN, precision, recall, F1, plus every finding that no label
accounts for, so it can be reviewed by hand instead of being silently ignored.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

from vulnix.core.config import Settings
from vulnix.core.orchestrator import run_scan
from vulnix.core.scanner import ScanContext

CORPUS = Path(__file__).resolve().parents[1] / "tests" / "corpus" / "independent"
LABEL = re.compile(r"(EXPECT|SAFE)\[([A-Z0-9-]+)\]")
COMMENT_PREFIXES = ("#", "//", "/*", "*", "<!--")
WHOLE_FILE_SAFE = re.compile(r"The whole file is SAFE")
GROUPS = {"python": "Static analysis: Python", "javascript": "Static analysis: JavaScript/JSX", "php": "Static analysis: PHP",
          "java": "Static analysis: Java", "go": "Static analysis: Go", "secrets": "Secrets", "infra": "Infrastructure",
          "server": "Server configuration"}
TOLERANCE = {"infra": 3, "server": 3}


def read_labels(path: Path) -> tuple[list[tuple[str, str, int]], bool]:
    """[(EXPECT|SAFE, KIND, line)] and whether the file is marked wholly safe."""
    lines = path.read_text(encoding="utf-8").splitlines()
    labels: list[tuple[str, str, int]] = []
    whole_safe = any(WHOLE_FILE_SAFE.search(line) for line in lines[:3])
    for index, line in enumerate(lines, 1):
        found = LABEL.findall(line)
        if not found:
            continue
        stripped = line.strip()
        target = index
        if stripped.startswith(COMMENT_PREFIXES) and "labels refer to" not in stripped:
            target = next(
                (j for j in range(index + 1, len(lines) + 1) if lines[j - 1].strip() and not lines[j - 1].strip().startswith(COMMENT_PREFIXES)),
                index,
            )
        labels += [(kind, name, target) for kind, name in found]
    return labels, whole_safe


async def scan(root: Path) -> list:
    settings = Settings(data_dir=root.parent / "home", no_network=True)
    ctx = ScanContext(settings=settings, root=root)
    report = await run_scan(ctx, ["code", "secrets", "infra", "server-config"], command="corpus", target=str(root))
    failed = [m for m in report.modules if m.status != "ok"]
    if failed:
        raise SystemExit(f"module failure while scanning the corpus: {[(m.name, m.reason) for m in failed]}")
    return report.findings


def measure() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "corpus"
        shutil.copytree(CORPUS, root)  # outside any tests/ directory so test-path downgrades do not apply
        findings = asyncio.run(scan(root))
    by_file: dict[str, list] = defaultdict(list)
    for f in findings:
        for e in f.evidence:
            if e.file:
                by_file[e.file].append((f, e.line or 0))
                break
    stats: dict[str, dict] = {}
    for path in sorted(CORPUS.rglob("*")):
        if not path.is_file() or path.name == "README.md":
            continue
        rel = path.relative_to(CORPUS).as_posix()
        group = GROUPS[rel.split("/")[0]]
        tol = TOLERANCE.get(rel.split("/")[0], 1)
        s = stats.setdefault(group, {"tp": 0, "fn": 0, "fp": 0, "tn": 0, "missed": [], "false_positives": [], "unlabelled": []})
        labels, whole_safe = read_labels(path)
        hits = by_file.get(rel, [])
        explained: set[int] = set()
        # Pass 1: attribute findings to EXPECT labels (nearest label first), so a finding on a vulnerable
        # line is never also counted against the SAFE line next to it.
        for kind, name, line in labels:
            if kind != "EXPECT":
                continue
            matching = sorted((abs(fl - line), i) for i, (f, fl) in enumerate(hits)
                              if name in f.rule_id and abs(fl - line) <= tol and i not in explained)
            if matching:
                s["tp"] += 1
                explained.add(matching[0][1])
                explained.update(i for d, i in matching if d == 0)
            else:
                s["fn"] += 1
                s["missed"].append(f"{rel}:{line} {name}")
        # Pass 2: a SAFE label is violated only by a finding that no EXPECT label accounts for.
        for kind, name, line in labels:
            if kind != "SAFE":
                continue
            matching = [i for i, (f, fl) in enumerate(hits) if name in f.rule_id and abs(fl - line) <= (tol if tol > 1 else 0)
                        and i not in explained]
            if matching:
                s["fp"] += 1
                explained.update(matching)
                s["false_positives"].append(f"{rel}:{line} {hits[matching[0]][0].rule_id}")
            else:
                s["tn"] += 1
        for i, (f, fl) in enumerate(hits):
            if i in explained:
                continue
            if whole_safe and f.severity.value != "INFO":
                s["fp"] += 1
                s["false_positives"].append(f"{rel}:{fl} {f.rule_id} (file is wholly safe)")
            else:
                s["unlabelled"].append(f"{rel}:{fl} {f.rule_id} [{f.severity.value}]")
        if whole_safe and not any(f.severity.value != "INFO" for f, _ in hits):
            s["tn"] += 1
    for s in stats.values():
        tp, fp, fn = s["tp"], s["fp"], s["fn"]
        s["precision"] = round(tp / (tp + fp), 3) if tp + fp else None
        s["recall"] = round(tp / (tp + fn), 3) if tp + fn else None
        p, r = s["precision"], s["recall"]
        s["f1"] = round(2 * p * r / (p + r), 3) if p and r else None
    return stats


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    stats = measure()
    print("| Detector group | TP | FN | FP | TN | Precision | Recall | F1 |")
    print("|---|---|---|---|---|---|---|---|")
    total = defaultdict(int)
    for group, s in stats.items():
        print(f"| {group} | {s['tp']} | {s['fn']} | {s['fp']} | {s['tn']} | {s['precision']} | {s['recall']} | {s['f1']} |")
        for key in ("tp", "fn", "fp", "tn"):
            total[key] += s[key]
    tp, fp, fn = total["tp"], total["fp"], total["fn"]
    p, r = (tp / (tp + fp) if tp + fp else 0), (tp / (tp + fn) if tp + fn else 0)
    print(f"| **All** | {tp} | {fn} | {fp} | {total['tn']} | {p:.3f} | {r:.3f} | {(2 * p * r / (p + r) if p + r else 0):.3f} |")
    for group, s in stats.items():
        for title, key in (("MISSED (false negatives)", "missed"), ("FALSE POSITIVES", "false_positives"), ("unlabelled findings (review)", "unlabelled")):
            if s[key]:
                print(f"\n{group} - {title}:")
                for item in s[key]:
                    print(f"  {item}")
    if args.json:
        args.json.write_text(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
