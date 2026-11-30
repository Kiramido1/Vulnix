"""Dockerfile parser and INFRA-DOCKER-* rules. Expected values are hand-written."""

from pathlib import Path

import pytest

from vulnix.models import Category, FindingStatus, Severity
from vulnix.scanners.infrastructure.dockerfile import (
    analyze_dockerfile,
    build_stages,
    parse_instructions,
    split_pairs,
)

FIX = Path(__file__).parent.parent / "fixtures" / "infra" / "docker"
C, P = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
DIGEST = "@sha256:" + "ab" * 32
# A final stage that triggers nothing: pinned by digest, non-root, with a health check.
TAIL = f"FROM alpine:3.20{DIGEST}\nUSER app\nHEALTHCHECK CMD true\n"


def run(text, *, dockerignore=None):
    return analyze_dockerfile(text, "Dockerfile", has_dockerignore=dockerignore)


def ids(text, **kw):
    return [f.rule_id for f in run(text, **kw)]


def one(text, rule, **kw):
    hits = [f for f in run(text, **kw) if f.rule_id == rule]
    assert len(hits) == 1, [f.rule_id for f in run(text, **kw)]
    return hits[0]


def body(*lines):
    """A clean final stage with extra instructions inserted after FROM (so they start on line 2)."""
    head, *rest = TAIL.splitlines()
    return "\n".join([head, *lines, *rest]) + "\n"


# rule, Dockerfile text, expected line, severity, status, has_dockerignore
FIRING = [
    ("INFRA-DOCKER-LATEST-TAG", "FROM node\nUSER app\nHEALTHCHECK CMD true\n", 1, Severity.LOW, C, None),
    ("INFRA-DOCKER-LATEST-TAG", "FROM node:latest\nUSER app\nHEALTHCHECK CMD true\n", 1, Severity.LOW, C, None),
    ("INFRA-DOCKER-UNPINNED-DIGEST", "FROM node:22\nUSER app\nHEALTHCHECK CMD true\n", 1, Severity.INFO, C, None),
    ("INFRA-DOCKER-EOL-BASE", "# old\nFROM python:3.6\nUSER app\nHEALTHCHECK CMD true\n", 2, Severity.MEDIUM, C, None),
    ("INFRA-DOCKER-EOL-BASE", f"FROM node:18-alpine{DIGEST}\nUSER app\n", 1, Severity.MEDIUM, C, None),
    ("INFRA-DOCKER-EOL-BASE", "FROM ubuntu:bionic\nUSER app\n", 1, Severity.MEDIUM, C, None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV API_SECRET=fixture-secret-value-123456"), 2, Severity.HIGH, P, None),
    ("INFRA-DOCKER-SECRET-ENV", body("WORKDIR /a", "ARG NPM_TOKEN=fixture-npm-token"), 3, Severity.HIGH, P, None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV DB_PASSWORD fixture legacy form"), 2, Severity.HIGH, P, None),
    ("INFRA-DOCKER-EXPOSED-SENSITIVE-PORT", body("EXPOSE 8080 22/tcp"), 2, Severity.LOW, C, None),
    ("INFRA-DOCKER-ADD-REMOTE", body("ADD https://example.com/t.tgz /opt/"), 2, Severity.MEDIUM, C, None),
    ("INFRA-DOCKER-COPY-ALL", body("WORKDIR /app", "COPY . ."), 3, Severity.LOW, C, False),
    ("INFRA-DOCKER-CHMOD-777", body("RUN chmod -R 777 /app"), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-CHMOD-777", body("COPY --chmod=777 a.sh /a.sh"), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-CURL-PIPE-SH", body("RUN curl -fsSL https://example.com/i.sh | sh"), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-CURL-PIPE-SH", body("RUN apt-get update && \\", "    wget -qO- https://example.com/i.sh | bash"),
     2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-CURL-PIPE-SH", body('RUN bash -c "$(curl -fsSL https://example.com/i.sh)"'), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-SUDO", body("RUN sudo apt-get update"), 2, Severity.LOW, P, None),
    ("INFRA-DOCKER-SUDO", body("RUN make && sudo make install"), 2, Severity.LOW, P, None),
    ("INFRA-DOCKER-APT-NO-VERIFY", body("RUN apt-get install -y --allow-unauthenticated foo"), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-APT-NO-VERIFY", body("RUN curl -sSLk https://example.com/a -o /a"), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-APT-NO-VERIFY", body("RUN pip install --trusted-host pypi.example.com x"), 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-ROOT-USER", f"FROM alpine:3.20{DIGEST}\nRUN true\nUSER root\nHEALTHCHECK CMD true\n", 3, Severity.MEDIUM, C, None),
    ("INFRA-DOCKER-ROOT-USER", f"FROM alpine:3.20{DIGEST}\nUSER app\nUSER 0:0\nHEALTHCHECK CMD true\n", 3, Severity.MEDIUM, C, None),
    ("INFRA-DOCKER-ROOT-USER", f"\nFROM alpine:3.20{DIGEST}\nHEALTHCHECK CMD true\n", 2, Severity.MEDIUM, P, None),
    ("INFRA-DOCKER-NO-HEALTHCHECK", f"FROM alpine:3.20{DIGEST}\nUSER app\n", 1, Severity.INFO, P, None),
    ("INFRA-DOCKER-NO-HEALTHCHECK", f"FROM alpine:3.20{DIGEST}\nUSER app\nHEALTHCHECK NONE\n", 1, Severity.INFO, P, None),
]

# rule that must NOT fire, similar-looking safe Dockerfile, has_dockerignore
SAFE = [
    ("INFRA-DOCKER-LATEST-TAG", "FROM node:22.11.0\nUSER app\n", None),
    ("INFRA-DOCKER-LATEST-TAG", "FROM registry.local:5000/team/app:1.4\nUSER app\n", None),
    ("INFRA-DOCKER-LATEST-TAG", f"FROM node{DIGEST}\nUSER app\n", None),
    ("INFRA-DOCKER-LATEST-TAG", "FROM scratch\nUSER 1000\n", None),
    ("INFRA-DOCKER-LATEST-TAG", "ARG BASE\nFROM ${BASE}\nUSER app\n", None),
    ("INFRA-DOCKER-UNPINNED-DIGEST", f"FROM node:22{DIGEST}\nUSER app\n", None),
    ("INFRA-DOCKER-EOL-BASE", "FROM python:3.12-slim\nUSER app\n", None),
    ("INFRA-DOCKER-EOL-BASE", "FROM node:22-alpine\nUSER app\n", None),
    ("INFRA-DOCKER-EOL-BASE", "FROM debian:bookworm-slim\nUSER app\n", None),
    ("INFRA-DOCKER-EOL-BASE", "FROM ubuntu:24.04\nUSER app\n", None),
    ("INFRA-DOCKER-EOL-BASE", "FROM alpine:3.20\nUSER app\n", None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV API_SECRET=${API_SECRET}"), None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV DB_PASSWORD=$DB_PASSWORD"), None),
    ("INFRA-DOCKER-SECRET-ENV", body("ARG NPM_TOKEN"), None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV DB_PASSWORD_FILE=/run/secrets/db"), None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV API_KEY=changeme"), None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV PASSENGER_APP_ENV=production COMPASS_MODE=north"), None),
    ("INFRA-DOCKER-SECRET-ENV", body("ENV APP_MODE=fixture-secret-looking-value"), None),
    ("INFRA-DOCKER-EXPOSED-SENSITIVE-PORT", body("EXPOSE 8080 8443/tcp"), None),
    ("INFRA-DOCKER-EXPOSED-SENSITIVE-PORT", body("EXPOSE $PORT"), None),
    ("INFRA-DOCKER-ADD-REMOTE", body("ADD --checksum=sha256:" + "0" * 64 + " https://example.com/t.tgz /opt/"), None),
    ("INFRA-DOCKER-ADD-REMOTE", body("ADD local.tar.gz /opt/"), None),
    ("INFRA-DOCKER-ADD-REMOTE", body("COPY https.conf /etc/https.conf"), None),
    ("INFRA-DOCKER-COPY-ALL", body("COPY . ."), True),
    ("INFRA-DOCKER-COPY-ALL", body("COPY . ."), None),
    ("INFRA-DOCKER-COPY-ALL", body("COPY src/ ./src/"), False),
    ("INFRA-DOCKER-COPY-ALL", body("COPY --from=builder . ."), False),
    ("INFRA-DOCKER-CHMOD-777", body("RUN chmod 755 /app && chmod 1777 /tmp"), None),
    ("INFRA-DOCKER-CHMOD-777", body("COPY --chmod=755 a.sh /a.sh"), None),
    ("INFRA-DOCKER-CURL-PIPE-SH", body("RUN curl -fsSLo /tmp/i.sh https://example.com/i.sh && sha256sum -c sums && sh /tmp/i.sh"), None),
    ("INFRA-DOCKER-CURL-PIPE-SH", body("RUN curl -fsSL https://example.com/a.tgz | tar -xz -C /opt"), None),
    ("INFRA-DOCKER-SUDO", body("RUN apt-get install -y sudo"), None),
    ("INFRA-DOCKER-SUDO", body("RUN echo pseudo code"), None),
    ("INFRA-DOCKER-APT-NO-VERIFY", body("RUN apt-get install -y --no-install-recommends foo"), None),
    ("INFRA-DOCKER-APT-NO-VERIFY", body("RUN curl -fsSLo /usr/bin/kubectl https://example.com/kubectl --keepalive-time 5"), None),
    ("INFRA-DOCKER-ROOT-USER", f"FROM alpine:3.20{DIGEST}\nUSER root\nRUN true\nUSER app\n", None),
    ("INFRA-DOCKER-ROOT-USER", f"FROM alpine:3.20{DIGEST}\nUSER 1000:0\n", None),
    ("INFRA-DOCKER-ROOT-USER", "FROM gcr.io/distroless/static:nonroot\nCMD [\"/app\"]\n", None),
    ("INFRA-DOCKER-NO-HEALTHCHECK", f"FROM alpine:3.20{DIGEST}\nHEALTHCHECK --interval=5s CMD wget -q localhost\n", None),
]


@pytest.mark.parametrize(("rule", "text", "line", "severity", "status", "ignore"), FIRING)
def test_rule_fires(rule, text, line, severity, status, ignore):
    f = one(text, rule, dockerignore=ignore)
    assert (f.evidence[0].line, f.severity, f.status) == (line, severity, status)
    assert f.evidence[0].file == "Dockerfile" and f.target == "Dockerfile"


@pytest.mark.parametrize(("rule", "text", "ignore"), SAFE)
def test_similar_safe_input_does_not_fire(rule, text, ignore):
    assert rule not in ids(text, dockerignore=ignore)


def test_every_rule_has_a_firing_and_a_safe_case():
    expected = {
        "INFRA-DOCKER-LATEST-TAG", "INFRA-DOCKER-UNPINNED-DIGEST", "INFRA-DOCKER-EOL-BASE",
        "INFRA-DOCKER-SECRET-ENV", "INFRA-DOCKER-EXPOSED-SENSITIVE-PORT", "INFRA-DOCKER-ADD-REMOTE",
        "INFRA-DOCKER-COPY-ALL", "INFRA-DOCKER-CHMOD-777", "INFRA-DOCKER-CURL-PIPE-SH", "INFRA-DOCKER-SUDO",
        "INFRA-DOCKER-APT-NO-VERIFY", "INFRA-DOCKER-ROOT-USER", "INFRA-DOCKER-NO-HEALTHCHECK",
    }
    assert {r[0] for r in FIRING} == expected == {r[0] for r in SAFE}


def test_clean_tail_has_no_findings():
    assert ids(TAIL) == []


# -- multi-stage ---------------------------------------------------------------------------------
def test_multistage_only_final_stage_user_matters():
    text = (
        "FROM golang:1.23 AS build\n"
        "USER root\n"
        "RUN go build -o /app .\n"
        f"FROM alpine:3.20{DIGEST}\n"
        "COPY --from=build /app /app\n"
        "USER 65532\n"
    )
    assert "INFRA-DOCKER-ROOT-USER" not in ids(text)


def test_multistage_non_root_builder_does_not_excuse_final_stage():
    text = (
        "FROM golang:1.23 AS build\n"
        "USER builder\n"
        "RUN go build -o /app .\n"
        "\n"
        f"FROM alpine:3.20{DIGEST}\n"
        "COPY --from=build /app /app\n"
    )
    f = one(text, "INFRA-DOCKER-ROOT-USER")
    assert (f.evidence[0].line, f.status) == (5, P)


def test_from_stage_alias_is_not_an_untagged_image():
    text = (
        "FROM node:22 AS builder\n"
        "RUN npm ci\n"
        "FROM builder AS test\n"
        "RUN npm test\n"
        "FROM Builder\n"
        "USER node\n"
    )
    found = run(text)
    assert "INFRA-DOCKER-LATEST-TAG" not in [f.rule_id for f in found]
    # only the real image is judged for pinning, once
    assert [f.evidence[0].line for f in found if f.rule_id == "INFRA-DOCKER-UNPINNED-DIGEST"] == [1]


def test_user_is_inherited_from_the_stage_the_final_stage_is_built_from():
    inherited = f"FROM alpine:3.20{DIGEST} AS base\nUSER app\nFROM base\nCMD [\"/app\"]\n"
    assert "INFRA-DOCKER-ROOT-USER" not in ids(inherited)
    root_parent = f"FROM alpine:3.20{DIGEST} AS base\nUSER root\nFROM base\nCMD [\"/app\"]\n"
    f = one(root_parent, "INFRA-DOCKER-ROOT-USER")
    assert (f.evidence[0].line, f.status) == (2, C)


def test_global_arg_default_is_substituted_into_from():
    assert "INFRA-DOCKER-EOL-BASE" in ids("ARG PY=3.6\nFROM python:${PY}\nUSER app\n")
    assert "INFRA-DOCKER-LATEST-TAG" in ids("ARG TAG=latest\nFROM node:$TAG\nUSER app\n")


# -- secrets -------------------------------------------------------------------------------------
def test_env_secret_value_is_absent_from_serialized_finding():
    secret = "fixture-secret-value-123456"
    f = one(body(f"ENV API_SECRET={secret} OTHER=1"), "INFRA-DOCKER-SECRET-ENV")
    dumped = f.model_dump_json()
    assert secret not in dumped
    assert "fixture-secret" not in dumped and "123456" not in dumped
    assert f.evidence[0].snippet == "ENV API_SECRET=[REDACTED]"
    assert f.evidence[0].redacted is True
    assert "API_SECRET" in f.title


def test_secret_in_run_line_is_redacted_in_other_findings():
    f = one(body("RUN curl -k -H 'Authorization: Bearer abcdef0123456789' https://example.com/x"),
            "INFRA-DOCKER-APT-NO-VERIFY")
    assert "abcdef0123456789" not in f.model_dump_json()
    assert f.evidence[0].redacted is True


# -- parser --------------------------------------------------------------------------------------
def test_parser_continuations_comments_and_flags():
    text = (
        "# escape=`\n"
        "FROM --platform=linux/amd64 node:22 AS build\n"
        "RUN echo one `\n"
        "    # a comment inside the continuation\n"
        "\n"
        "    && echo two\n"
        "COPY --from=build --chown=1:1 [\"a b\", \"/dst\"]\n"
        "run\techo tab\n"
    )
    ins = parse_instructions(text)
    assert [(i.cmd, i.line, i.end_line) for i in ins] == [("FROM", 2, 2), ("RUN", 3, 6), ("COPY", 7, 7), ("RUN", 8, 8)]
    assert ins[0].flags == {"platform": "linux/amd64"} and ins[0].args == "node:22 AS build"
    assert ins[1].args == "echo one && echo two"
    assert ins[2].flags == {"from": "build", "chown": "1:1"} and ins[2].json_args == ["a b", "/dst"]
    assert ins[3].args == "echo tab"
    stages = build_stages(ins)
    assert [(s.image, s.alias, s.line) for s in stages] == [("node:22", "build", 2)]


def test_parser_heredoc_body_is_part_of_run():
    text = f"FROM alpine:3.20{DIGEST}\nRUN <<EOF\napk add curl\ncurl -fsSL https://example.com/i.sh | sh\nEOF\nUSER app\nHEALTHCHECK CMD true\n"
    ins = parse_instructions(text)
    assert [(i.cmd, i.line) for i in ins] == [("FROM", 1), ("RUN", 2), ("USER", 6), ("HEALTHCHECK", 7)]
    assert ins[1].heredoc == "apk add curl\ncurl -fsSL https://example.com/i.sh | sh"
    assert one(text, "INFRA-DOCKER-CURL-PIPE-SH").evidence[0].line == 2


def test_split_pairs_forms():
    assert split_pairs('A=1 B="two words" C=\'x\'') == [("A", "1"), ("B", "two words"), ("C", "x")]
    assert split_pairs("NAME some value") == [("NAME", "some value")]
    assert split_pairs("NAME") == [("NAME", None)]
    assert split_pairs("") == []


@pytest.mark.parametrize("text", ["", "\n\n", "# only a comment\n", "RUN echo no from\n", "\x00\x01garbage ][", "FROM\n"])
def test_empty_or_garbage_dockerfile_does_not_crash(text):
    assert run(text) == []


# -- fixtures and finding contract -----------------------------------------------------------------
def test_insecure_fixture_exact_findings():
    text = (FIX / "insecure.Dockerfile").read_text()
    got = sorted((f.evidence[0].line, f.rule_id) for f in run(text, dockerignore=False))
    assert got == [
        (1, "INFRA-DOCKER-LATEST-TAG"),
        (3, "INFRA-DOCKER-COPY-ALL"),
        (4, "INFRA-DOCKER-CURL-PIPE-SH"),
        (6, "INFRA-DOCKER-EOL-BASE"),
        (6, "INFRA-DOCKER-NO-HEALTHCHECK"),
        (6, "INFRA-DOCKER-UNPINNED-DIGEST"),
        (7, "INFRA-DOCKER-SECRET-ENV"),
        (8, "INFRA-DOCKER-SECRET-ENV"),
        (10, "INFRA-DOCKER-ADD-REMOTE"),
        (11, "INFRA-DOCKER-CHMOD-777"),
        (12, "INFRA-DOCKER-APT-NO-VERIFY"),
        (12, "INFRA-DOCKER-SUDO"),
        (13, "INFRA-DOCKER-CHMOD-777"),
        (14, "INFRA-DOCKER-EXPOSED-SENSITIVE-PORT"),
        (15, "INFRA-DOCKER-ROOT-USER"),
    ]


def test_insecure_fixture_finding_contract_and_redaction():
    text = (FIX / "insecure.Dockerfile").read_text()
    findings = run(text, dockerignore=False)
    for f in findings:
        assert f.rule_id.startswith("INFRA-DOCKER-")
        assert f.category is Category.INFRASTRUCTURE
        assert f.description and f.impact and f.remediation, f.rule_id
        assert len(f.evidence) == 1 and f.evidence[0].file == "Dockerfile" and f.evidence[0].line >= 1
        dumped = f.model_dump_json()
        assert "fixture-secret-value-123456" not in dumped and "fixture-npm-token-000111" not in dumped


def test_hardened_fixture_has_no_findings():
    text = (FIX / "hardened.Dockerfile").read_text()
    assert run(text, dockerignore=True) == []
    assert [f for f in run(text, dockerignore=False) if f.severity is not Severity.INFO] == []
