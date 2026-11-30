"""Docker Compose INFRA-COMPOSE-* rules. Expected values are hand-written."""

from pathlib import Path

import pytest

from vulnix.models import Category, FindingStatus, Severity
from vulnix.scanners.infrastructure import yamlpos
from vulnix.scanners.infrastructure.compose import analyze_compose

FIX = Path(__file__).parent.parent / "fixtures" / "infra" / "compose"
C, P = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
REL = "docker-compose.yml"
# A service that triggers nothing; extra keys are appended and therefore start on line 6.
BASE = (
    "services:\n"
    "  app:\n"
    "    image: app:1.0\n"
    '    security_opt: ["no-new-privileges:true"]\n'
    "    mem_limit: 256m\n"
)


def run(text):
    return analyze_compose(yamlpos.load_all(text)[0], text, REL)


def svc(*lines):
    return BASE + "".join(f"    {line}\n" for line in lines)


def ids(text):
    return [f.rule_id for f in run(text)]


def one(text, rule):
    hits = [f for f in run(text) if f.rule_id == rule]
    assert len(hits) == 1, ids(text)
    return hits[0]


FIRING = [
    ("INFRA-COMPOSE-PRIVILEGED", svc("privileged: true"), 6, Severity.HIGH, C),
    ("INFRA-COMPOSE-HOST-NETWORK", svc("restart: always", "network_mode: host"), 7, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-HOST-PID", svc("pid: host"), 6, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-HOST-IPC", svc("ipc: host"), 6, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-CAP-ADD", svc("cap_add:", "  - NET_BIND_SERVICE", "  - SYS_ADMIN"), 8, Severity.HIGH, C),
    ("INFRA-COMPOSE-CAP-ADD", svc("cap_add: [CAP_NET_ADMIN]"), 6, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-DOCKER-SOCKET", svc("volumes:", "  - ./a:/a", "  - /var/run/docker.sock:/var/run/docker.sock:ro"),
     8, Severity.HIGH, C),
    ("INFRA-COMPOSE-DOCKER-SOCKET",
     svc("volumes:", "  - type: bind", "    source: /run/docker.sock", "    target: /var/run/docker.sock"),
     7, Severity.HIGH, C),
    ("INFRA-COMPOSE-SENSITIVE-MOUNT", svc("volumes:", "  - /etc:/host/etc"), 7, Severity.HIGH, C),
    ("INFRA-COMPOSE-SENSITIVE-MOUNT", svc("volumes:", "  - /etc:/host/etc:ro"), 7, Severity.LOW, C),
    ("INFRA-COMPOSE-SENSITIVE-MOUNT", svc("volumes:", "  - ~/.ssh:/root/.ssh:ro"), 7, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-SENSITIVE-MOUNT", svc("volumes:", "  - /:/host"), 7, Severity.HIGH, C),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "8080:80"', '  - "5432:5432"'), 8, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "0.0.0.0:2222:22/tcp"'), 7, Severity.HIGH, C),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", "  - 22:22"), 7, Severity.HIGH, C),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", "  - target: 6379", "    published: 6379"), 7, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "6379"'), 7, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-PLAINTEXT-SECRET", svc("environment:", "  LOG_LEVEL: info", "  DB_PASSWORD: fixture-pw-1"),
     8, Severity.HIGH, P),
    ("INFRA-COMPOSE-PLAINTEXT-SECRET", svc("environment:", "  - LOG_LEVEL=info", "  - API_KEY=fixture-key-1"),
     8, Severity.HIGH, P),
    ("INFRA-COMPOSE-ROOT-USER", svc("user: root"), 6, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-ROOT-USER", svc('user: "0:0"'), 6, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-SECCOMP-UNCONFINED",
     BASE.replace('["no-new-privileges:true"]', '["no-new-privileges:true", "seccomp:unconfined"]'), 4, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-APPARMOR-UNCONFINED",
     ("services:\n  app:\n    image: app:1.0\n    mem_limit: 1g\n    security_opt:\n      - no-new-privileges:true\n"
     "      - apparmor=unconfined\n"), 7, Severity.MEDIUM, C),
    ("INFRA-COMPOSE-NO-NEW-PRIVILEGES", ("services:\n  web:\n    image: app:1.0\n    mem_limit: 1g\n  app:\n"
     "    image: app:1.0\n    mem_limit: 1g\n    security_opt: [\"no-new-privileges:true\"]\n"), 2, Severity.INFO, P),
    ("INFRA-COMPOSE-NO-RESOURCE-LIMITS",
     "# header\nservices:\n  app:\n    image: app:1.0\n    security_opt: [\"no-new-privileges:true\"]\n", 3, Severity.INFO, P),
    ("INFRA-COMPOSE-LATEST-TAG", BASE.replace("app:1.0", "postgres:latest"), 3, Severity.LOW, C),
    ("INFRA-COMPOSE-LATEST-TAG", BASE.replace("app:1.0", "registry.local:5000/team/app"), 3, Severity.LOW, C),
]

SAFE = [
    ("INFRA-COMPOSE-PRIVILEGED", svc("privileged: false")),
    ("INFRA-COMPOSE-PRIVILEGED", svc('privileged: "${PRIVILEGED}"')),
    ("INFRA-COMPOSE-HOST-NETWORK", svc("network_mode: bridge")),
    ("INFRA-COMPOSE-HOST-NETWORK", svc('network_mode: "service:vpn"')),
    ("INFRA-COMPOSE-HOST-PID", svc('pid: "service:other"')),
    ("INFRA-COMPOSE-HOST-IPC", svc("ipc: shareable")),
    ("INFRA-COMPOSE-CAP-ADD", svc("cap_drop: [ALL]", "cap_add: [NET_BIND_SERVICE, CHOWN]")),
    ("INFRA-COMPOSE-DOCKER-SOCKET", svc("volumes:", "  - ./docker.sock.d:/var/run/docker.sock.d")),
    ("INFRA-COMPOSE-DOCKER-SOCKET", svc("volumes:", "  - type: volume", "    source: /var/run/docker.sock",
                                         "    target: /x")),
    ("INFRA-COMPOSE-SENSITIVE-MOUNT", svc("volumes:", "  - ./etc:/etc/app:ro", "  - data:/var/lib/app",
                                           "  - /srv/app/etc:/etc/app", "  - /etcetera:/x")),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "127.0.0.1:5432:5432"')),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "[::1]:6379:6379"')),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "${BIND_IP}:5432:5432"')),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", '  - "8080:80"', '  - "443:443"', "  - 8443")),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("ports:", "  - target: 5432", "    published: 5432",
                                               "    host_ip: 127.0.0.1")),
    ("INFRA-COMPOSE-PORT-ALL-INTERFACES", svc("expose:", '  - "5432"')),
    ("INFRA-COMPOSE-PLAINTEXT-SECRET", svc("environment:", "  DB_PASSWORD: ${DB_PASSWORD}")),
    ("INFRA-COMPOSE-PLAINTEXT-SECRET", svc("environment:", "  - DB_PASSWORD=${DB_PASSWORD:-}", "  - API_KEY=$API_KEY",
                                            "  - JWT_SECRET")),
    ("INFRA-COMPOSE-PLAINTEXT-SECRET", svc("environment:", "  DB_PASSWORD:", "  DB_PASSWORD_FILE: /run/secrets/pw",
                                            "  TOKEN_TTL: 3600", "  API_KEY: changeme", "  COMPASS_MODE: north",
                                            "  DB_HOST: fixture-not-a-secret")),
    ("INFRA-COMPOSE-ROOT-USER", svc('user: "1000:0"')),
    ("INFRA-COMPOSE-ROOT-USER", svc("user: rootless")),
    ("INFRA-COMPOSE-SECCOMP-UNCONFINED",
     BASE.replace('["no-new-privileges:true"]', '["no-new-privileges:true", "seccomp:./profile.json"]')),
    ("INFRA-COMPOSE-APPARMOR-UNCONFINED",
     BASE.replace('["no-new-privileges:true"]', '["no-new-privileges:true", "apparmor:docker-default"]')),
    ("INFRA-COMPOSE-NO-NEW-PRIVILEGES", BASE),
    ("INFRA-COMPOSE-NO-NEW-PRIVILEGES", BASE.replace('["no-new-privileges:true"]', "[no-new-privileges]")),
    ("INFRA-COMPOSE-NO-NEW-PRIVILEGES", BASE.replace('["no-new-privileges:true"]', '["no-new-privileges=true"]')),
    ("INFRA-COMPOSE-NO-RESOURCE-LIMITS", BASE),
    ("INFRA-COMPOSE-NO-RESOURCE-LIMITS",
     BASE.replace("    mem_limit: 256m\n", "    deploy:\n      resources:\n        limits:\n          memory: 1g\n")),
    ("INFRA-COMPOSE-LATEST-TAG", BASE),
    ("INFRA-COMPOSE-LATEST-TAG", BASE.replace("app:1.0", "app@sha256:" + "ab" * 32)),
    ("INFRA-COMPOSE-LATEST-TAG", BASE.replace("app:1.0", "app:${TAG}")),
    ("INFRA-COMPOSE-LATEST-TAG", BASE.replace("    image: app:1.0\n", "    image: app\n    build: .\n")),
]


@pytest.mark.parametrize(("rule", "text", "line", "severity", "status"), FIRING)
def test_rule_fires(rule, text, line, severity, status):
    f = one(text, rule)
    assert (f.evidence[0].line, f.severity, f.status) == (line, severity, status)
    assert f.evidence[0].file == REL


@pytest.mark.parametrize(("rule", "text"), SAFE)
def test_similar_safe_input_does_not_fire(rule, text):
    assert rule not in ids(text)


def test_every_rule_has_a_firing_and_a_safe_case():
    expected = {"INFRA-COMPOSE-" + r for r in (
        "PRIVILEGED", "HOST-NETWORK", "HOST-PID", "HOST-IPC", "CAP-ADD", "DOCKER-SOCKET", "SENSITIVE-MOUNT",
        "PORT-ALL-INTERFACES", "PLAINTEXT-SECRET", "ROOT-USER", "SECCOMP-UNCONFINED", "APPARMOR-UNCONFINED",
        "NO-NEW-PRIVILEGES", "NO-RESOURCE-LIMITS", "LATEST-TAG")}
    assert {r[0] for r in FIRING} == expected == {r[0] for r in SAFE}


def test_base_service_is_clean():
    assert run(BASE) == []


def test_loopback_port_not_flagged_while_all_interfaces_is():
    assert "INFRA-COMPOSE-PORT-ALL-INTERFACES" not in ids(svc("ports:", "  - '127.0.0.1:5432:5432'"))
    f = one(svc("ports:", "  - '5432:5432'"), "INFRA-COMPOSE-PORT-ALL-INTERFACES")
    assert (f.evidence[0].line, f.severity) == (7, Severity.MEDIUM)
    assert "PostgreSQL port 5432" in f.title


def test_environment_list_and_map_forms_are_redacted():
    as_map = one(svc("environment:", "  DB_PASSWORD: fixture-compose-password-1"), "INFRA-COMPOSE-PLAINTEXT-SECRET")
    as_list = one(svc("environment:", "  - DB_PASSWORD=fixture-compose-password-1"), "INFRA-COMPOSE-PLAINTEXT-SECRET")
    for f in (as_map, as_list):
        assert f.evidence[0].line == 7
        assert f.evidence[0].snippet == "DB_PASSWORD=[REDACTED]" and f.evidence[0].redacted is True
        dumped = f.model_dump_json()
        assert "fixture-compose-password-1" not in dumped and "fixture-compose" not in dumped
        assert f.evidence[0].data == {"service": "app"}


def test_numeric_secret_value_is_flagged_and_redacted():
    f = one(svc("environment:", "  DB_PASSWORD: 99887766"), "INFRA-COMPOSE-PLAINTEXT-SECRET")
    assert "99887766" not in f.model_dump_json()


def test_privileged_service_is_not_also_told_about_no_new_privileges():
    assert ids("services:\n  app:\n    image: app:1.0\n    mem_limit: 1g\n    privileged: true\n") == [
        "INFRA-COMPOSE-PRIVILEGED"]


@pytest.mark.parametrize("text", [
    "services: []\n", "services:\n  app: null\n", "version: '3'\n", ("services:\n  app:\n    ports: 5432\n"
    "    volumes: {a: b}\n    environment: 7\n    security_opt: x\n    deploy: []\n    cap_add: SYS_ADMIN\n    image: 5\n"),
    ("services:\n  app:\n    ports: [null, true, {target: x}, [1]]\n    volumes: [null, 5, {type: bind}]\n"
    "    environment: [null, 5]\n    deploy: {resources: []}\n"),
])
def test_unexpected_shapes_do_not_crash(text):
    assert isinstance(run(text), list)


def test_non_mapping_document_is_ignored():
    assert analyze_compose([1, 2], "- 1\n- 2\n", REL) == []  # type: ignore[arg-type]


def test_insecure_fixture_exact_findings():
    text = (FIX / "insecure.yml").read_text()
    got = sorted((f.evidence[0].line, f.rule_id.removeprefix("INFRA-COMPOSE-"), f.severity.value) for f in run(text))
    assert got == [
        (2, "NO-RESOURCE-LIMITS", "INFO"),
        (3, "LATEST-TAG", "LOW"),
        (4, "PRIVILEGED", "HIGH"),
        (5, "HOST-NETWORK", "MEDIUM"),
        (6, "HOST-PID", "MEDIUM"),
        (7, "HOST-IPC", "MEDIUM"),
        (8, "ROOT-USER", "MEDIUM"),
        (11, "CAP-ADD", "HIGH"),
        (12, "CAP-ADD", "MEDIUM"),
        (14, "SECCOMP-UNCONFINED", "MEDIUM"),
        (15, "APPARMOR-UNCONFINED", "MEDIUM"),
        (17, "DOCKER-SOCKET", "HIGH"),
        (18, "SENSITIVE-MOUNT", "HIGH"),
        (21, "PLAINTEXT-SECRET", "HIGH"),
        (23, "NO-NEW-PRIVILEGES", "INFO"),
        (23, "NO-RESOURCE-LIMITS", "INFO"),
        (24, "LATEST-TAG", "LOW"),
        (26, "PORT-ALL-INTERFACES", "MEDIUM"),
        (27, "PORT-ALL-INTERFACES", "HIGH"),
        (30, "PLAINTEXT-SECRET", "HIGH"),
    ]


def test_insecure_fixture_finding_contract_and_redaction():
    text = (FIX / "insecure.yml").read_text()
    for f in run(text):
        assert f.rule_id.startswith("INFRA-COMPOSE-") and f.category is Category.INFRASTRUCTURE
        assert f.description and f.impact and f.remediation, f.rule_id
        assert len(f.evidence) == 1 and f.evidence[0].file == REL and f.evidence[0].line >= 1
        assert "fixture-compose-password" not in f.model_dump_json()


def test_hardened_fixture_has_no_findings():
    assert run((FIX / "hardened.yml").read_text()) == []
