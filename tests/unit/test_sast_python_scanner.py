"""SourceCodeScanner: file gathering, component attribution, notes for skipped files."""

from __future__ import annotations

import asyncio
from pathlib import Path

from vulnix.core.scanner import ScanKind, get_scanner
from vulnix.models import Component, Severity
from vulnix.scanners.source_code.scanner import SourceCodeScanner, component_for


def run(ctx):
    return asyncio.run(SourceCodeScanner().run(ctx))


def test_registered_under_code():
    scanner = get_scanner("code")
    assert isinstance(scanner, SourceCodeScanner)
    assert (scanner.name, scanner.title, scanner.kind) == ("code", "Static source code analysis", ScanKind.SOURCE)


def test_scans_python_files_and_records_notes(tmp_path: Path, source_ctx):
    (tmp_path / "api").mkdir()
    (tmp_path / "api" / "views.py").write_text("import pickle\n\ndef load(blob):\n    return pickle.loads(blob)\n")
    (tmp_path / "api" / "broken.py").write_text("def broken(:\n    pass\n")
    (tmp_path / "api" / "bundle.py").write_text("import pickle\nx = pickle.loads(b'')  # " + "a" * 2100 + "\n")
    (tmp_path / "notes.txt").write_text("pickle.loads(data)\n")
    ctx = source_ctx(tmp_path)
    findings = run(ctx)
    assert [(f.rule_id, f.target, f.evidence[0].line) for f in findings] == [
        ("SAST-PY-DESERIALIZATION", "api/views.py", 4)
    ]
    assert findings[0].component is Component.BACKEND
    assert findings[0].severity is Severity.HIGH
    notes = "\n".join(ctx.inventory.notes)
    assert "api/broken.py could not be parsed as Python" in notes
    assert "1 minified or generated file(s) skipped" in notes


def test_component_hint_overrides(tmp_path: Path, source_ctx):
    (tmp_path / "tool.py").write_text("import pickle\nx = pickle.loads(b'')\n")
    ctx = source_ctx(tmp_path)
    ctx.component_hint = "frontend"
    (finding,) = run(ctx)
    assert finding.component is Component.FRONTEND


def test_component_attribution():
    assert component_for("svc/app.py", "") is Component.BACKEND
    assert component_for("svc/Main.java", "") is Component.BACKEND
    assert component_for("src/App.tsx", "") is Component.FRONTEND
    assert component_for("src/Widget.vue", "") is Component.FRONTEND
    assert component_for("server/index.js", "const http = require('http')") is Component.BACKEND
    assert component_for("lib/dom.js", "document.getElementById('x')") is Component.FRONTEND
    assert component_for("frontend/util.ts", "") is Component.FRONTEND
    assert component_for("src/App.tsx", "", "backend") is Component.BACKEND


def test_shared_fixture_app(fixtures: Path, source_ctx):
    findings = run(source_ctx(fixtures / "vulnerable_app" / "backend"))
    got = {(f.rule_id, f.target, f.evidence[0].line) for f in findings if f.rule_id.startswith("SAST-PY-")}
    assert {
        ("SAST-PY-HARDCODED-CREDENTIAL", "app.py", 10),
        ("SAST-PY-SQLI", "app.py", 18),
        ("SAST-PY-CMDI", "app.py", 25),
        ("SAST-PY-DESERIALIZATION", "app.py", 30),
        ("SAST-PY-DESERIALIZATION", "app.py", 35),
        ("SAST-PY-PATH-TRAVERSAL", "app.py", 40),
        ("SAST-PY-DEBUG", "app.py", 45),
    } <= got
    assert not [f for f in findings if f.target == "safe.py"]
    assert "Tr0ub4dor" not in "".join(f.model_dump_json() for f in findings)
