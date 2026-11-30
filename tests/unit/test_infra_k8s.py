"""Kubernetes manifest INFRA-K8S-* rules. Expected values are hand-written."""

from pathlib import Path

import pytest
import yaml

from vulnix.models import Category, FindingStatus, Severity
from vulnix.scanners.infrastructure import yamlpos
from vulnix.scanners.infrastructure.kubernetes import analyze_k8s

FIX = Path(__file__).parent.parent / "fixtures" / "infra" / "k8s"
C, P = FindingStatus.CONFIRMED, FindingStatus.POTENTIAL
REL = "k8s/app.yaml"
# A fully hardened Pod (20 lines). Line numbers used by the cases below refer to this text.
POD = """\
apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: app
      image: app:1.0
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        limits: {cpu: 500m, memory: 256Mi}
"""
HEAD = "apiVersion: v1\nkind: {kind}\nmetadata:\n  name: x\n"


def run(text):
    return analyze_k8s(yamlpos.load_all(text), text, REL)


def ids(text):
    return [f.rule_id for f in run(text)]


def one(text, rule):
    hits = [f for f in run(text) if f.rule_id == rule]
    assert len(hits) == 1, ids(text)
    return hits[0]


def swap(old, new, text=POD):
    assert old in text
    return text.replace(old, new)


def cont(*lines):
    """POD with extra container keys appended (first extra line is line 21)."""
    return POD + "".join(f"      {line}\n" for line in lines)


def spec(*lines):
    """POD with extra pod-spec keys inserted after line 6 (first extra line is line 7)."""
    marker = "  automountServiceAccountToken: false\n"
    return swap(marker, marker + "".join(f"  {line}\n" for line in lines))


def obj(kind, body):
    """A non-workload object; body starts on line 5."""
    return HEAD.format(kind=kind) + body


FIRING = [
    ("INFRA-K8S-HOST-NETWORK", spec("hostNetwork: true"), 7, Severity.MEDIUM, C),
    ("INFRA-K8S-HOST-PID", spec("dnsPolicy: Default", "hostPID: true"), 8, Severity.MEDIUM, C),
    ("INFRA-K8S-HOST-IPC", spec("hostIPC: true"), 7, Severity.MEDIUM, C),
    ("INFRA-K8S-HOSTPATH", spec("volumes:", "  - name: sock", "    hostPath:", "      path: /var/run/docker.sock"),
     9, Severity.HIGH, C),
    ("INFRA-K8S-HOSTPATH", spec("volumes:", "  - name: d", "    hostPath: {path: /data/app}"), 9, Severity.MEDIUM, C),
    ("INFRA-K8S-DEFAULT-SA-TOKEN", swap("  automountServiceAccountToken: false\n", ""), 6, Severity.INFO, P),
    ("INFRA-K8S-DEFAULT-SA-TOKEN", swap("automountServiceAccountToken: false", "automountServiceAccountToken: true"),
     6, Severity.INFO, P),
    ("INFRA-K8S-PRIVILEGED", swap("        readOnlyRootFilesystem: true\n",
                                  "        readOnlyRootFilesystem: true\n        privileged: true\n"), 17, Severity.HIGH, C),
    ("INFRA-K8S-ALLOW-PRIV-ESCALATION", swap("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true"),
     15, Severity.MEDIUM, C),
    ("INFRA-K8S-ALLOW-PRIV-ESCALATION", swap("        allowPrivilegeEscalation: false\n", ""), 12, Severity.MEDIUM, P),
    ("INFRA-K8S-RUN-AS-ROOT", swap("    runAsNonRoot: true\n    runAsUser: 1000\n", ""), 10, Severity.MEDIUM, P),
    ("INFRA-K8S-RUN-AS-ROOT", swap("    runAsNonRoot: true\n    runAsUser: 1000\n", "    runAsUser: 0\n"),
     8, Severity.MEDIUM, C),
    ("INFRA-K8S-SECCOMP-UNCONFINED", swap("{type: RuntimeDefault}", "{type: Unconfined}"), 10, Severity.MEDIUM, C),
    ("INFRA-K8S-CAPABILITIES", swap("          drop: [ALL]\n", "          drop: [ALL]\n          add: [SYS_ADMIN]\n"),
     19, Severity.HIGH, C),
    ("INFRA-K8S-CAPABILITIES", swap("          drop: [ALL]\n", "          add: [CAP_NET_RAW, CHOWN]\n"),
     18, Severity.MEDIUM, C),
    ("INFRA-K8S-CAPABILITIES", swap("          drop: [ALL]\n", "          drop: [NET_RAW]\n"), 17, Severity.LOW, P),
    ("INFRA-K8S-CAPABILITIES", swap("        capabilities:\n          drop: [ALL]\n", ""), 12, Severity.LOW, P),
    ("INFRA-K8S-NO-RESOURCE-LIMITS", swap("      resources:\n        limits: {cpu: 500m, memory: 256Mi}\n", ""),
     12, Severity.LOW, P),
    ("INFRA-K8S-NO-RESOURCE-LIMITS", swap("limits: {cpu: 500m, memory: 256Mi}", "requests: {memory: 256Mi}"),
     19, Severity.LOW, P),
    ("INFRA-K8S-NO-RESOURCE-LIMITS", swap("{cpu: 500m, memory: 256Mi}", "{memory: 256Mi}"), 19, Severity.INFO, P),
    ("INFRA-K8S-READONLY-ROOTFS", swap("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false"),
     16, Severity.LOW, C),
    ("INFRA-K8S-READONLY-ROOTFS", swap("        readOnlyRootFilesystem: true\n", ""), 12, Severity.LOW, P),
    ("INFRA-K8S-LATEST-TAG", swap("image: app:1.0", "image: app:latest"), 13, Severity.LOW, C),
    ("INFRA-K8S-LATEST-TAG", swap("image: app:1.0", "image: registry.local:5000/app"), 13, Severity.LOW, C),
    ("INFRA-K8S-SECRET-IN-ENV", cont("env:", "  - name: LOG_LEVEL", "    value: info", "  - name: JWT_SECRET",
                                     "    value: fixture-jwt-secret-abcdef"), 25, Severity.HIGH, P),
    ("INFRA-K8S-HOSTPORT", cont("ports:", "  - containerPort: 8080", "    hostPort: 80"), 23, Severity.LOW, C),
    ("INFRA-K8S-SECRET-MANIFEST", obj("Secret", "type: Opaque\ndata:\n  password: Zml4dHVyZQ==\n"), 6, Severity.HIGH, C),
    ("INFRA-K8S-SECRET-MANIFEST", obj("Secret", "stringData:\n  password: fixture-k8s-secret\n"), 5, Severity.HIGH, C),
    ("INFRA-K8S-RBAC-WILDCARD",
     obj("ClusterRole", 'rules:\n  - apiGroups: [""]\n    resources: [pods]\n    verbs: [get]\n'
                        '  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]\n'), 9, Severity.HIGH, C),
    ("INFRA-K8S-RBAC-WILDCARD", obj("ClusterRole", 'rules:\n  - resources: ["*"]\n    verbs: [get]\n'), 6, Severity.MEDIUM, C),
    ("INFRA-K8S-RBAC-WILDCARD", obj("Role", 'rules:\n  - resources: ["*"]\n    verbs: ["*"]\n'), 6, Severity.MEDIUM, C),
    ("INFRA-K8S-RBAC-WILDCARD", obj("Role", 'rules:\n  - resources: [pods]\n    verbs: ["*"]\n'), 6, Severity.LOW, C),
    ("INFRA-K8S-RBAC-WILDCARD", obj("ClusterRole", "rules:\n  - resources: [secrets]\n    verbs: [get, list]\n"),
     6, Severity.MEDIUM, C),
    ("INFRA-K8S-RBAC-WILDCARD",
     obj("ClusterRoleBinding", "roleRef:\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: User\n"
                               "    name: alice\n  - kind: Group\n    name: system:authenticated\n"), 11, Severity.HIGH, C),
    ("INFRA-K8S-SERVICE-EXTERNAL",
     obj("Service", "spec:\n  type: LoadBalancer\n  ports:\n    - port: 80\n    - port: 5432\n"), 9, Severity.LOW, P),
    ("INFRA-K8S-SERVICE-EXTERNAL",
     obj("Service", "spec:\n  type: NodePort\n  ports:\n    - port: 8022\n      targetPort: 22\n"), 8, Severity.LOW, P),
    ("INFRA-K8S-INGRESS-NO-TLS", obj("Ingress", "spec:\n  rules:\n    - host: a.example.com\n"), 5, Severity.LOW, P),
]

SAFE = [
    ("INFRA-K8S-HOST-NETWORK", spec("hostNetwork: false")),
    ("INFRA-K8S-HOST-PID", spec("hostPID: false")),
    ("INFRA-K8S-HOST-IPC", spec("hostIPC: false", "shareProcessNamespace: true")),
    ("INFRA-K8S-HOSTPATH", spec("volumes:", "  - name: tmp", "    emptyDir: {}", "  - name: data",
                                "    persistentVolumeClaim: {claimName: hostPath}")),
    ("INFRA-K8S-DEFAULT-SA-TOKEN", POD),
    ("INFRA-K8S-PRIVILEGED", swap("        readOnlyRootFilesystem: true\n",
                                  "        readOnlyRootFilesystem: true\n        privileged: false\n")),
    ("INFRA-K8S-ALLOW-PRIV-ESCALATION", POD),
    ("INFRA-K8S-RUN-AS-ROOT", POD),
    ("INFRA-K8S-RUN-AS-ROOT", swap("    runAsNonRoot: true\n    runAsUser: 1000\n", "    runAsUser: 1000\n")),
    ("INFRA-K8S-RUN-AS-ROOT", swap("    runAsNonRoot: true\n    runAsUser: 1000\n", "    runAsNonRoot: true\n")),
    ("INFRA-K8S-SECCOMP-UNCONFINED", POD),
    ("INFRA-K8S-SECCOMP-UNCONFINED", swap("{type: RuntimeDefault}", "{type: Localhost, localhostProfile: p.json}")),
    ("INFRA-K8S-CAPABILITIES", swap("          drop: [ALL]\n", "          drop: [all]\n          add: [NET_BIND_SERVICE]\n")),
    ("INFRA-K8S-NO-RESOURCE-LIMITS", POD),
    ("INFRA-K8S-READONLY-ROOTFS", POD),
    ("INFRA-K8S-LATEST-TAG", POD),
    ("INFRA-K8S-LATEST-TAG", swap("image: app:1.0", "image: app@sha256:" + "ab" * 32)),
    ("INFRA-K8S-SECRET-IN-ENV", cont("env:", "  - name: JWT_SECRET", "    valueFrom:",
                                     "      secretKeyRef: {name: jwt, key: secret}")),
    ("INFRA-K8S-SECRET-IN-ENV", cont("env:", "  - name: LOG_LEVEL", "    value: fixture-not-secret",
                                     "  - name: DB_PASSWORD_FILE", "    value: /run/secrets/db",
                                     "  - name: API_KEY", '    value: ""')),
    ("INFRA-K8S-HOSTPORT", cont("ports:", "  - containerPort: 8080", "    name: http")),
    ("INFRA-K8S-SECRET-MANIFEST", obj("Secret", "type: Opaque\n")),
    ("INFRA-K8S-SECRET-MANIFEST", obj("Secret", "stringData:\n  password: ${DB_PASSWORD}\ndata: {}\n")),
    ("INFRA-K8S-SECRET-MANIFEST", obj("ConfigMap", "data:\n  password: fixture-in-configmap\n")),
    ("INFRA-K8S-RBAC-WILDCARD", obj("ClusterRole", "rules:\n  - resources: [pods]\n    verbs: [get, list, watch]\n")),
    ("INFRA-K8S-RBAC-WILDCARD", obj("ClusterRole", "rules:\n  - resources: [secrets]\n    resourceNames: [tls]\n"
                                                   "    verbs: [get]\n")),
    ("INFRA-K8S-RBAC-WILDCARD", obj("Role", "rules:\n  - resources: [secrets]\n    verbs: [get]\n")),
    ("INFRA-K8S-RBAC-WILDCARD", obj("ClusterRoleBinding", "roleRef:\n  kind: ClusterRole\n  name: view\nsubjects:\n"
                                                          "  - kind: Group\n    name: system:authenticated\n")),
    ("INFRA-K8S-RBAC-WILDCARD", obj("ClusterRoleBinding", "roleRef:\n  kind: ClusterRole\n  name: cluster-admin\n"
                                                          "subjects:\n  - kind: User\n    name: alice@example.com\n")),
    ("INFRA-K8S-SERVICE-EXTERNAL", obj("Service", "spec:\n  type: ClusterIP\n  ports:\n    - port: 5432\n")),
    ("INFRA-K8S-SERVICE-EXTERNAL", obj("Service", "spec:\n  type: LoadBalancer\n  ports:\n    - port: 443\n"
                                                  "      targetPort: https\n")),
    ("INFRA-K8S-INGRESS-NO-TLS", obj("Ingress", "spec:\n  tls:\n    - hosts: [a.example.com]\n      secretName: a-tls\n")),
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
    expected = {"INFRA-K8S-" + r for r in (
        "HOST-NETWORK", "HOST-PID", "HOST-IPC", "HOSTPATH", "DEFAULT-SA-TOKEN", "PRIVILEGED",
        "ALLOW-PRIV-ESCALATION", "RUN-AS-ROOT", "SECCOMP-UNCONFINED", "CAPABILITIES", "NO-RESOURCE-LIMITS",
        "READONLY-ROOTFS", "LATEST-TAG", "SECRET-IN-ENV", "HOSTPORT", "SECRET-MANIFEST", "RBAC-WILDCARD",
        "SERVICE-EXTERNAL", "INGRESS-NO-TLS")}
    assert {r[0] for r in FIRING} == expected == {r[0] for r in SAFE}


def test_hardened_pod_is_clean():
    assert run(POD) == []


# -- pod-spec paths ------------------------------------------------------------------------------
def indent(text, n):
    return "".join(" " * n + line + "\n" for line in text.splitlines())


POD_SPEC = POD.split("spec:\n", 1)[1]  # 15 lines, 2-space indented


def test_deployment_pod_spec_path():
    text = ("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: d\nspec:\n  replicas: 1\n  template:\n"
            "    spec:\n" + indent(POD_SPEC, 4))
    assert run(text) == []
    bad = text.replace("allowPrivilegeEscalation: false", "privileged: true")
    f = one(bad, "INFRA-K8S-PRIVILEGED")
    assert f.evidence[0].line == 18
    assert f.title.startswith("Deployment/d: container 'app'")
    assert f.evidence[0].data == {"kind": "Deployment", "name": "d"}


def test_cronjob_pod_spec_path():
    text = ("apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: nightly\nspec:\n  schedule: '0 3 * * *'\n"
            "  jobTemplate:\n    spec:\n      template:\n        spec:\n" + indent(POD_SPEC, 8))
    assert run(text) == []
    bad = text.replace("  automountServiceAccountToken: false\n", "  automountServiceAccountToken: false\n"
                       "          hostNetwork: true\n")
    f = one(bad, "INFRA-K8S-HOST-NETWORK")
    assert f.evidence[0].line == 12 and f.title.startswith("CronJob/nightly")


@pytest.mark.parametrize("kind", ["StatefulSet", "DaemonSet", "Job", "ReplicaSet"])
def test_other_template_kinds(kind):
    text = (f"apiVersion: apps/v1\nkind: {kind}\nmetadata:\n  name: d\nspec:\n  template:\n    spec:\n"
            + indent(POD_SPEC, 4)).replace("image: app:1.0", "image: app")
    assert ids(text) == ["INFRA-K8S-LATEST-TAG"]


def test_init_containers_are_checked():
    extra = ("  initContainers:\n    - name: setup\n      image: busybox:1.36\n      securityContext:\n"
             "        privileged: true\n        allowPrivilegeEscalation: false\n        readOnlyRootFilesystem: true\n"
             "        capabilities: {drop: [ALL]}\n      resources:\n        limits: {cpu: 1, memory: 64Mi}\n")
    text = POD + extra
    f = one(text, "INFRA-K8S-PRIVILEGED")
    assert f.evidence[0].line == 25 and "container 'setup'" in f.title
    assert ids(text) == ["INFRA-K8S-PRIVILEGED"]


def test_container_security_context_overrides_pod_level():
    # pod says uid 1000, the container overrides with uid 0 -> flagged on the container's key
    pod_ok = swap("    runAsNonRoot: true\n", "")
    overridden = swap("        allowPrivilegeEscalation: false\n",
                      "        allowPrivilegeEscalation: false\n        runAsUser: 0\n", pod_ok)
    f = one(overridden, "INFRA-K8S-RUN-AS-ROOT")
    assert (f.evidence[0].line, f.status) == (15, C)
    # pod says uid 0, the container overrides with uid 1000 -> not flagged
    pod_root = swap("    runAsNonRoot: true\n    runAsUser: 1000\n", "    runAsUser: 0\n")
    fixed = swap("        allowPrivilegeEscalation: false\n",
                 "        allowPrivilegeEscalation: false\n        runAsUser: 1000\n", pod_root)
    assert "INFRA-K8S-RUN-AS-ROOT" not in ids(fixed)
    # pod seccomp Unconfined, container RuntimeDefault -> not flagged; and the reverse is flagged on the container
    pod_unconfined = swap("{type: RuntimeDefault}", "{type: Unconfined}")
    assert "INFRA-K8S-SECCOMP-UNCONFINED" not in ids(swap(
        "        allowPrivilegeEscalation: false\n",
        "        allowPrivilegeEscalation: false\n        seccompProfile: {type: RuntimeDefault}\n", pod_unconfined))
    reverse = swap("        allowPrivilegeEscalation: false\n",
                   "        allowPrivilegeEscalation: false\n        seccompProfile: {type: Unconfined}\n")
    assert one(reverse, "INFRA-K8S-SECCOMP-UNCONFINED").evidence[0].line == 16


def test_secret_key_ref_not_flagged_and_literal_redacted():
    text = cont("env:", "  - name: DB_PASSWORD", "    valueFrom:", "      secretKeyRef: {name: db, key: password}",
                "  - name: JWT_SECRET", "    value: fixture-jwt-secret-abcdef")
    f = one(text, "INFRA-K8S-SECRET-IN-ENV")
    assert f.evidence[0].line == 26 and "JWT_SECRET" in f.title
    assert f.evidence[0].snippet == "JWT_SECRET=[REDACTED]" and f.evidence[0].redacted is True
    assert "fixture-jwt" not in f.model_dump_json() and "abcdef" not in f.model_dump_json()


def test_kind_secret_values_are_redacted():
    text = obj("Secret", "data:\n  password: Zml4dHVyZS1rOHMtc2VjcmV0\n  tls.key: LS0tLS1CRUdJTi1maXh0dXJl\n")
    f = one(text, "INFRA-K8S-SECRET-MANIFEST")
    dumped = f.model_dump_json()
    assert "Zml4dHVyZS1rOHMtc2VjcmV0" not in dumped and "LS0tLS1" not in dumped and "Zml4" not in dumped
    assert f.evidence[0].snippet == "data: [REDACTED]" and f.evidence[0].redacted is True
    assert "password" in f.description and "tls.key" in f.description  # key names only


def test_multi_document_with_non_kubernetes_document():
    text = (POD.replace("image: app:1.0", "image: app") + "---\n# plain YAML, not a manifest\ntitle: notes\n"
            "kind: memo\n---\n- just\n- a list\n---\n" + obj("Ingress", "spec:\n  rules: []\n") + "---\n")
    got = [(f.rule_id, f.evidence[0].line) for f in run(text)]
    assert got == [("INFRA-K8S-LATEST-TAG", 13), ("INFRA-K8S-INGRESS-NO-TLS", 33)]


def test_kind_list_items_are_unwrapped():
    text = ("apiVersion: v1\nkind: List\nitems:\n  - apiVersion: v1\n    kind: Secret\n    metadata: {name: s}\n"
            "    stringData:\n      token: fixture-list-token\n")
    f = one(text, "INFRA-K8S-SECRET-MANIFEST")
    assert f.evidence[0].line == 7 and "fixture-list-token" not in f.model_dump_json()


@pytest.mark.parametrize("text", [
    "apiVersion: v1\nkind: Pod\n", "apiVersion: v1\nkind: Pod\nspec: []\n", "apiVersion: v1\nkind: [a]\nspec: {}\n",
    ("apiVersion: v1\nkind: Pod\nmetadata: x\nspec:\n  containers: [null, 3, {name: a, env: [1, {name: X}], ports: [2],"
    " securityContext: 5, resources: [], image: 7}]\n  volumes: [1, {hostPath: x}]\n  securityContext: []\n"),
    "apiVersion: v1\nkind: Secret\ndata: [1]\n", "apiVersion: v1\nkind: Role\nrules: [1, {verbs: 5}]\n",
    "apiVersion: v1\nkind: Service\nspec: {type: NodePort, ports: [1, {port: x}]}\n",
    "apiVersion: v1\nkind: ClusterRoleBinding\nroleRef: {name: cluster-admin}\nsubjects: [1]\n",
])
def test_unexpected_shapes_do_not_crash(text):
    assert isinstance(run(text), list)


def test_malformed_yaml_raises_yaml_error_for_the_scanner_to_note():
    with pytest.raises(yaml.YAMLError):
        yamlpos.load_all("apiVersion: v1\nkind: Pod\n  bad: [unclosed\n")


def test_yaml_loader_is_safe_and_keeps_lines():
    with pytest.raises(yaml.YAMLError):
        yamlpos.load_all("a: !!python/object/apply:os.system ['true']\n")
    doc = yamlpos.load_all("base: &b\n  x: 1\nchild:\n  <<: *b\n  y: [1, 2]\n")[0]
    assert doc == {"base": {"x": 1}, "child": {"x": 1, "y": [1, 2]}}
    assert yamlpos.key_line(doc, "child") == 3 and yamlpos.key_line(doc["child"], "y") == 5
    assert yamlpos.item_line(doc["child"]["y"], 1) == 5 and yamlpos.key_line({}, "x", 9) == 9


# -- fixtures and contract -----------------------------------------------------------------------
def test_insecure_fixture_exact_findings():
    text = (FIX / "insecure.yaml").read_text()
    got = sorted((f.evidence[0].line, f.rule_id.removeprefix("INFRA-K8S-"), f.severity.value, f.status.value[0])
                 for f in run(text))
    assert got == [
        (13, "DEFAULT-SA-TOKEN", "INFO", "P"),
        (13, "HOST-NETWORK", "MEDIUM", "C"),
        (14, "HOST-PID", "MEDIUM", "C"),
        (15, "HOST-IPC", "MEDIUM", "C"),
        (18, "HOSTPATH", "HIGH", "C"),
        (21, "ALLOW-PRIV-ESCALATION", "MEDIUM", "P"),
        (21, "CAPABILITIES", "LOW", "P"),
        (21, "NO-RESOURCE-LIMITS", "LOW", "P"),
        (21, "READONLY-ROOTFS", "LOW", "P"),
        (22, "LATEST-TAG", "LOW", "C"),
        (24, "RUN-AS-ROOT", "MEDIUM", "C"),
        (26, "NO-RESOURCE-LIMITS", "LOW", "P"),
        (26, "RUN-AS-ROOT", "MEDIUM", "P"),
        (27, "LATEST-TAG", "LOW", "C"),
        (29, "PRIVILEGED", "HIGH", "C"),
        (30, "ALLOW-PRIV-ESCALATION", "MEDIUM", "C"),
        (31, "READONLY-ROOTFS", "LOW", "C"),
        (32, "SECCOMP-UNCONFINED", "MEDIUM", "C"),
        (35, "CAPABILITIES", "HIGH", "C"),
        (38, "HOSTPORT", "LOW", "C"),
        (41, "SECRET-IN-ENV", "HIGH", "P"),
        (60, "DEFAULT-SA-TOKEN", "INFO", "P"),
        (62, "ALLOW-PRIV-ESCALATION", "MEDIUM", "P"),
        (62, "CAPABILITIES", "LOW", "P"),
        (62, "NO-RESOURCE-LIMITS", "LOW", "P"),
        (62, "READONLY-ROOTFS", "LOW", "P"),
        (62, "RUN-AS-ROOT", "MEDIUM", "P"),
        (65, "PRIVILEGED", "HIGH", "C"),
        (71, "SECRET-MANIFEST", "HIGH", "C"),
        (79, "RBAC-WILDCARD", "HIGH", "C"),
        (92, "RBAC-WILDCARD", "HIGH", "C"),
        (102, "SERVICE-EXTERNAL", "LOW", "P"),
        (108, "INGRESS-NO-TLS", "LOW", "P"),
    ]


def test_insecure_fixture_finding_contract_and_redaction():
    text = (FIX / "insecure.yaml").read_text()
    for f in run(text):
        assert f.rule_id.startswith("INFRA-K8S-") and f.category is Category.INFRASTRUCTURE
        assert f.description and f.impact and f.remediation, f.rule_id
        assert len(f.evidence) == 1 and f.evidence[0].file == REL and f.evidence[0].line >= 1
        dumped = f.model_dump_json()
        assert "fixture-jwt-secret" not in dumped and "Zml4dHVyZS1rOHMtc2VjcmV0" not in dumped


def test_hardened_fixture_has_no_findings():
    assert run((FIX / "hardened.yaml").read_text()) == []
