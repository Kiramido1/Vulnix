"""Performance and resource measurement on a synthetic large repository (offline).

    uv run python scripts/measure_performance.py [files]

Generates N source files plus manifests, runs `scan all --no-network` in a child process and
reports wall time, CPU time and peak resident memory of that process.
"""

from __future__ import annotations

import json
import os
import resource
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PY = '''import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/item{n}")
def item{n}():
    value = request.args.get("q")
    conn = sqlite3.connect("x.db")
    rows = conn.execute("SELECT * FROM t WHERE c = ?", (value,)).fetchall()
    return str(rows)

def helper{n}(a, b):
    total = 0
    for i in range(a):
        total += i * b
    return total
'''
JS = '''export function widget{n}(props) {{
  const label = props.label || "item {n}";
  const el = document.createElement("div");
  el.textContent = label;
  return el;
}}
'''


def build(root: Path, files: int) -> None:
    for i in range(files):
        sub = root / f"pkg{i % 50:02d}" / f"mod{i % 7}"
        sub.mkdir(parents=True, exist_ok=True)
        if i % 2:
            (sub / f"view_{i}.py").write_text(PY.format(n=i) * 3)
        else:
            (sub / f"widget_{i}.js").write_text(JS.format(n=i) * 6)
    packages = {"": {"name": "big", "version": "1.0.0", "dependencies": {f"pkg-{i}": "1.0.0" for i in range(50)}}}
    for i in range(3000):
        packages[f"node_modules/pkg-{i}"] = {"version": f"1.{i % 9}.{i % 13}", "resolved": f"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}.tgz",
                                             "integrity": "sha512-" + "A" * 86 + "=="}
    (root / "package.json").write_text(json.dumps({"name": "big", "version": "1.0.0", "dependencies": packages[""]["dependencies"]}))
    (root / "package-lock.json").write_text(json.dumps({"name": "big", "lockfileVersion": 3, "packages": packages}))
    (root / "requirements.txt").write_text("\n".join(f"lib{i}=={i % 5}.{i % 11}.0" for i in range(300)))
    (root / "Dockerfile").write_text("FROM python:3.12-slim\nUSER app\nCMD [\"python\", \"app.py\"]\n")


def main() -> int:
    files = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "repo"
        root.mkdir()
        build(root, files)
        size = sum(p.stat().st_size for p in root.rglob("*") if p.is_file())
        env = {**os.environ, "VULNIX_HOME": str(Path(tmp) / "home")}
        out = Path(tmp) / "out.json"
        started = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-m", "vulnix.cli.main", "--quiet", "scan", "all", str(root), "--no-network", "--fail-on", "never",
             "--format", "json", "-o", str(out)], env=env, capture_output=True, text=True, timeout=1800, check=False,
        )
        wall = time.monotonic() - started
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        if proc.returncode != 0:
            print(proc.stderr[-2000:])
            return 1
        data = json.loads(out.read_text())
        print(json.dumps({
            "files": files + 4, "bytes": size, "wall_seconds": round(wall, 2), "cpu_seconds": round(usage.ru_utime + usage.ru_stime, 2),
            "peak_rss_mb": round(usage.ru_maxrss / 1024, 1), "findings": data["summary"]["total"], "dependencies": len(data["dependencies"]),
            "modules": {m["name"]: [m["status"], m["duration"]] for m in data["scan"]["modules"]},
            "report_bytes": out.stat().st_size, "db_bytes": (Path(tmp) / "home" / "vulnix.db").stat().st_size,
        }, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
