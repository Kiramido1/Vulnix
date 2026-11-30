"""InfraScanner: file-type detection, relative paths, parse-failure notes. Expected values are hand-written."""

import os
import shutil
from pathlib import Path

import pytest

from vulnix.core.scanner import ScanKind, all_scanners, get_scanner
from vulnix.models import Category, Severity
from vulnix.scanners.infrastructure.scanner import InfraScanner, is_dockerfile

FIX = Path(__file__).parent.parent / "fixtures" / "infra"

DOCKERFILE = "FROM python:3.6\nENV API_SECRET=fixture-secret-value-123456\nCOPY . /app\nUSER root\n"
COMPOSE = "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n    ports:\n      - '5432:5432'\n"
K8S = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  hostNetwork: true\n  containers:\n"
       "    - name: c\n      image: app:1.0\n")
TF = ('resource "aws_security_group" "web" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n'
      '    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')


def write(root: Path, rel: str, text: str, mode: int = 0o600) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


async def scan(source_ctx, root):
    ctx = source_ctx(root)
    findings = await InfraScanner().run(ctx)
    return findings, ctx.inventory.notes


def pairs(findings, prefix=""):
    return sorted((f.evidence[0].file, f.evidence[0].line, f.rule_id) for f in findings if f.rule_id.startswith(prefix))


def test_scanner_is_registered():
    assert all_scanners()["infra"] is InfraScanner
    scanner = get_scanner("infra")
    assert (scanner.name, scanner.kind, scanner.stage) == ("infra", ScanKind.CONFIG, 1)


def test_dockerfile_name_detection():
    assert all(is_dockerfile(n) for n in ("Dockerfile", "dockerfile", "Dockerfile.prod", "api.Dockerfile",
                                         "Containerfile", "containerfile.dev"))
    assert not any(is_dockerfile(n) for n in ("Dockerfile-notes.md.txt", "docker-compose.yml", "dockerfiles.txt",
                                             "README.md"))


@pytest.mark.skipif(os.name == "nt", reason="expects a file-permission finding, checked on POSIX file systems only")
async def test_mixed_tree_yields_findings_from_every_analyzer_with_relative_paths(tmp_path, source_ctx):
    write(tmp_path, "Dockerfile", DOCKERFILE)
    write(tmp_path, "deploy/docker-compose.yml", COMPOSE)
    write(tmp_path, "deploy/k8s/pod.yaml", K8S)
    write(tmp_path, "deploy/terraform/main.tf", TF)
    write(tmp_path, "deploy/terraform/prod.tfvars", 'db_password = "fixture-tfvars-password"\n')
    write(tmp_path, "deploy/terraform/terraform.tfstate",
          '{"terraform_version": "1.9.0", "resources": [{"instances": [{"attributes": {"token": "fixture-state"}}]}]}')
    write(tmp_path, "deploy/terraform/extra.tf.json",
          '{"resource": {"aws_db_instance": {"m": {"publicly_accessible": true, "storage_encrypted": true}}}}')
    write(tmp_path, "deploy/.env.production", "DEBUG=true\n")
    write(tmp_path, "scripts/run.sh", "#!/bin/sh\n", 0o777)
    write(tmp_path, "README.md", "services:\n  not: yaml we care about\n")
    write(tmp_path, "config/app.yml", "name: app\nprivileged: true\n")  # YAML that is neither Compose nor K8s

    findings, notes = await scan(source_ctx, tmp_path)

    assert notes == []
    high = sorted((f.evidence[0].file, f.evidence[0].line, f.rule_id) for f in findings
                  if f.severity.rank >= Severity.MEDIUM.rank)
    assert high == [
        ("Dockerfile", 1, "INFRA-DOCKER-EOL-BASE"),
        ("Dockerfile", 2, "INFRA-DOCKER-SECRET-ENV"),
        ("Dockerfile", 4, "INFRA-DOCKER-ROOT-USER"),
        ("deploy/.env.production", 1, "INFRA-ENV-DEBUG-ENABLED"),
        ("deploy/docker-compose.yml", 4, "INFRA-COMPOSE-PRIVILEGED"),
        ("deploy/docker-compose.yml", 6, "INFRA-COMPOSE-PORT-ALL-INTERFACES"),
        ("deploy/k8s/pod.yaml", 6, "INFRA-K8S-HOST-NETWORK"),
        ("deploy/k8s/pod.yaml", 8, "INFRA-K8S-ALLOW-PRIV-ESCALATION"),
        ("deploy/k8s/pod.yaml", 8, "INFRA-K8S-RUN-AS-ROOT"),
        ("deploy/terraform/extra.tf.json", 1, "INFRA-TF-RDS-PUBLIC"),
        ("deploy/terraform/main.tf", 6, "INFRA-TF-SG-OPEN-INGRESS"),
        ("deploy/terraform/prod.tfvars", 1, "INFRA-TF-STATE-LOCAL-SECRETS"),
        ("deploy/terraform/terraform.tfstate", 1, "INFRA-TF-STATE-LOCAL-SECRETS"),
        ("scripts/run.sh", 1, "INFRA-PERM-WORLD-WRITABLE"),
    ]
    assert ("Dockerfile", 3, "INFRA-DOCKER-COPY-ALL") in pairs(findings)  # no .dockerignore in the tree
    for f in findings:
        assert f.rule_id.startswith("INFRA-") and f.category is Category.INFRASTRUCTURE
        assert f.description and f.impact and f.remediation, f.rule_id
        assert f.evidence and f.evidence[0].file == f.target and f.evidence[0].line >= 1
        assert not f.target.startswith("/") and str(tmp_path) not in f.model_dump_json()
        assert "fixture-secret-value" not in f.model_dump_json() and "fixture-tfvars" not in f.model_dump_json()
        assert "fixture-state" not in f.model_dump_json()


async def test_broken_files_become_notes_not_exceptions(tmp_path, source_ctx):
    write(tmp_path, "main.tf", 'resource "aws_db_instance" "m" {\n  password = "fixture-broken-secret\n}\n')
    write(tmp_path, "vars.tfvars", "db_password = [1, 2\n")
    write(tmp_path, "k8s/broken.yaml", "apiVersion: v1\nkind: Pod\n  spec: [unclosed\n")
    write(tmp_path, "docker-compose.yml", "services:\n\tweb: {image: x}\n")
    write(tmp_path, "Dockerfile", "")
    write(tmp_path, "api.Dockerfile", "# TODO write me\nRUN echo no base image\n")
    write(tmp_path, "bad.tf.json", "{not json")
    write(tmp_path, "terraform.tfstate", "{not json")
    write(tmp_path, "ok/pod.yaml", K8S)

    findings, notes = await scan(source_ctx, tmp_path)

    assert sorted(notes) == [
        "infra: skipped Dockerfile (no FROM instruction found)",
        "infra: skipped api.Dockerfile (no FROM instruction found)",
        "infra: skipped bad.tf.json (invalid JSON)",
        "infra: skipped docker-compose.yml (could not parse: ScannerError)",
        "infra: skipped k8s/broken.yaml (could not parse: ScannerError)",
        "infra: skipped main.tf (could not parse: unterminated string starting on line 2)",
        "infra: skipped vars.tfvars (could not parse: unclosed '[' in expression near line 2)",
    ]
    assert "fixture-broken-secret" not in "".join(notes)
    # the valid file next to the broken ones is still analysed
    assert {f.evidence[0].file for f in findings} == {"ok/pod.yaml"}
    assert ("ok/pod.yaml", 6, "INFRA-K8S-HOST-NETWORK") in pairs(findings)


async def test_helm_template_is_skipped_with_a_note(tmp_path, source_ctx):
    write(tmp_path, "chart/templates/deployment.yaml",
          "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ .Release.Name }}\nspec:\n  template:\n"
          "    spec:\n      hostNetwork: true\n      containers:\n        - name: c\n"
          "          image: \"{{ .Values.image }}\"\n{{- if .Values.extra }}\n          privileged: true\n{{- end }}\n")
    write(tmp_path, "chart/values.yaml", "image: app:1.0\n")
    findings, notes = await scan(source_ctx, tmp_path)
    assert findings == []
    assert notes == ["infra: skipped chart/templates/deployment.yaml (Helm/Go template, not rendered)"]


async def test_multi_document_yaml_with_compose_k8s_and_other_documents(tmp_path, source_ctx):
    write(tmp_path, "all.yaml", "title: notes\n---\n" + K8S + "---\n- a\n- b\n")
    findings, notes = await scan(source_ctx, tmp_path)
    assert notes == [] and ("all.yaml", 8, "INFRA-K8S-HOST-NETWORK") in pairs(findings)


async def test_dockerignore_disables_copy_all(tmp_path, source_ctx):
    write(tmp_path, "svc/Dockerfile", DOCKERFILE)
    findings, _ = await scan(source_ctx, tmp_path)
    assert "INFRA-DOCKER-COPY-ALL" in {f.rule_id for f in findings}
    write(tmp_path, "svc/.dockerignore", ".git\n.env\n")
    findings, _ = await scan(source_ctx, tmp_path)
    assert "INFRA-DOCKER-COPY-ALL" not in {f.rule_id for f in findings}


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
async def test_permission_findings(tmp_path, source_ctx):
    write(tmp_path, ".env", "A=1\n", 0o644)
    write(tmp_path, "private/.env", "A=1\n", 0o600)
    write(tmp_path, ".env.example", "A=\n", 0o644)
    write(tmp_path, "tls/server.key", "-----BEGIN PRIVATE KEY-----\nMIIfixture\n-----END PRIVATE KEY-----\n", 0o640)
    write(tmp_path, "tls/public.pem", "-----BEGIN CERTIFICATE-----\nMIIfixture\n-----END CERTIFICATE-----\n", 0o644)
    write(tmp_path, "deploy.sh", "#!/bin/sh\n", 0o757)
    write(tmp_path, "notes.txt", "x\n", 0o666)
    findings, notes = await scan(source_ctx, tmp_path)
    assert notes == []
    assert sorted((f.target, f.rule_id, f.severity.value, f.evidence[0].snippet) for f in findings) == [
        (".env", "INFRA-PERM-KEY-READABLE", "LOW", "mode 0644"),
        ("deploy.sh", "INFRA-PERM-WORLD-WRITABLE", "MEDIUM", "mode 0757"),
        ("tls/server.key", "INFRA-PERM-KEY-READABLE", "LOW", "mode 0640"),
    ]
    assert "MIIfixture" not in "".join(f.model_dump_json() for f in findings)


async def test_single_file_root_and_empty_tree(tmp_path, source_ctx):
    assert await scan(source_ctx, tmp_path) == ([], [])
    path = write(tmp_path, "sub/main.tf", TF)
    findings, notes = await scan(source_ctx, path)
    assert notes == [] and pairs(findings) == [("main.tf", 6, "INFRA-TF-SG-OPEN-INGRESS")]


async def test_binary_and_oversized_files_are_ignored(tmp_path, source_ctx, settings):
    (tmp_path / "Dockerfile").write_bytes(b"FROM node\x00\x00binary")
    write(tmp_path, "big.tf", "# pad\n" * (settings.max_file_bytes // 6 + 10) + TF)
    findings, notes = await scan(source_ctx, tmp_path)
    assert pairs(findings, "INFRA-DOCKER") == [] and pairs(findings, "INFRA-TF") == []
    assert notes == ["infra: skipped Dockerfile (no FROM instruction found)"]


async def test_fixture_directory_insecure_and_hardened(tmp_path, source_ctx):
    shutil.copytree(FIX, tmp_path / "infra")
    for path in (tmp_path / "infra").rglob("*"):
        path.chmod(0o700 if path.is_dir() else 0o600)
    findings, notes = await scan(source_ctx, tmp_path)
    assert notes == []
    by_file: dict[str, set[str]] = {}
    for f in findings:
        if f.severity is not Severity.INFO:
            by_file.setdefault(f.target, set()).add(f.rule_id.split("-")[1])
    # every insecure fixture is detected by its own analyzer; no hardened fixture has a finding above INFO
    assert {k: sorted(v) for k, v in by_file.items()} == {
        "infra/compose/insecure.yml": ["COMPOSE"],
        "infra/docker/insecure.Dockerfile": ["DOCKER"],
        "infra/env/insecure.production.env": ["ENV"],
        "infra/k8s/insecure.yaml": ["K8S"],
        "infra/terraform/insecure.tf": ["TF"],
    }
