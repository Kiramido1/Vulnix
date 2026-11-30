"""JSON report: stable document shape, round-trip through the models, masking, determinism."""

from __future__ import annotations

import json

from reporting_fixtures import PLANTED_SECRET, empty_report, hostile_report, rich_report

from vulnix.models import Dependency, Finding, FindingStatus, Technology
from vulnix.reporting import render


def test_document_shape() -> None:
    doc = json.loads(render(rich_report(), "json"))
    assert list(doc) == ["dependencies", "findings", "scan", "schema_version", "summary", "technologies", "tool"]
    assert doc["schema_version"] == "1.0"
    assert doc["tool"] == {"name": "vulnix", "version": "0.1.0"}
    scan = doc["scan"]
    assert (scan["run_id"], scan["command"], scan["profile"], scan["status"]) == (7, "scan full", "standard", "partial")
    assert scan["target"] == "/srv/app + https://example.com"
    assert scan["started_at"] == "2026-11-30T10:00:00Z" and scan["finished_at"] == "2026-11-30T10:02:05Z"
    assert scan["settings"]["concurrency"] == 8
    assert scan["modules"][-2] == {"name": "exposure", "title": "Exposure", "status": "failed", "duration": 0.0,
                                   "findings": 0, "reason": "timed out after 600s"}
    assert scan["notes"] == ["web/yarn.lock: malformed, skipped", "Only unauthenticated pages were requested."]
    assert doc["summary"]["total"] == 15
    assert doc["summary"]["by_severity"] == {"CRITICAL": 2, "HIGH": 3, "MEDIUM": 5, "LOW": 4, "INFO": 1}
    assert doc["summary"]["known_exploited"] == 1 and doc["summary"]["modules_failed"] == 1


def test_round_trip_through_models() -> None:
    report = rich_report()
    doc = json.loads(render(report, "json"))
    findings = [Finding.model_validate(f) for f in doc["findings"]]
    assert [f.finding_id for f in findings] == [f"SEC-{n:05d}" for n in range(1, 16)]  # order preserved
    first = findings[0]
    assert first.intel is not None and first.intel.known_exploited is True and first.intel.epss_score == 0.94358
    assert first.intel.public_exploits[0]["edb_id"] == 50592
    assert first.risk is not None and first.risk.score == 98.0
    assert first.evidence[0].file == "backend/pom.xml" and first.evidence[0].line == 21
    assert findings[14].status is FindingStatus.NOT_AFFECTED
    for original, loaded, raw in zip(report.findings, findings, doc["findings"], strict=True):
        assert raw["fingerprint"] == original.fingerprint == loaded.fingerprint
    assert [Technology.model_validate(t).name for t in doc["technologies"]] == ["Django", "NGINX"]
    assert [Dependency.model_validate(d).name for d in doc["dependencies"]] == ["lodash", "django"]


def test_sensitive_evidence_data_is_masked() -> None:
    text = render(rich_report(), "json")
    assert PLANTED_SECRET not in text
    data = json.loads(text)["findings"][3]["evidence"][0]["data"]
    assert data == {"apiToken": "[REDACTED]", "detector": "aws-access-key", "entropy_class": "high",
                    "nested": {"db_password": "[REDACTED]"}, "value": "[REDACTED]"}
    assert json.loads(text)["findings"][3]["evidence"][0]["snippet"] == "[REDACTED]"


def test_format_and_determinism() -> None:
    text = render(rich_report(), "json")
    assert text == render(rich_report(), "json")
    assert text.startswith('{\n  "dependencies": [') and text.endswith("}\n")
    assert json.dumps(json.loads(text), indent=2, sort_keys=True, ensure_ascii=False) + "\n" == text


def test_empty_and_hostile_reports() -> None:
    doc = json.loads(render(empty_report(), "json"))
    assert doc["findings"] == [] and doc["technologies"] == [] and doc["dependencies"] == []
    assert doc["scan"]["finished_at"] is None and doc["scan"]["run_id"] is None
    assert doc["summary"]["total"] == 0
    hostile = json.loads(render(hostile_report(), "json"))
    assert hostile["findings"][0]["title"] == '<script>alert(1)</script> "><img src=x onerror=alert(1)>'
