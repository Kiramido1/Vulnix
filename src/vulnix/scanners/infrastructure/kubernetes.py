"""Kubernetes manifest rules (INFRA-K8S-*): entry point and workload (pod spec) checks.

Pure: takes parsed YAML documents. Handles Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
ReplicationController, Job, CronJob and ``kind: List``. Container securityContext overrides the pod's.

Limits: admission policies, namespace defaults, ServiceAccount settings and the image's own USER are not
visible in a manifest, so "not set" findings describe the manifest only (POTENTIAL where the effective
value may differ). Helm/Kustomize templating is not rendered.
"""

from __future__ import annotations

from typing import Any

from vulnix.models import Confidence, Finding, FindingStatus, Severity
from vulnix.scanners.infrastructure.common import make_finding
from vulnix.scanners.infrastructure.yamlpos import node_line

REF_PSS = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
REF_SC = "https://kubernetes.io/docs/tasks/configure-pod-container/security-context/"
_TEMPLATE_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job"}
HOSTPATH_HIGH = ("/", "/etc", "/proc", "/root", "/dev", "/var/run/docker.sock", "/run/docker.sock",
                  "/run/containerd/containerd.sock", "/var/lib/kubelet", "/var/lib/docker", "/var/run", "/run")


def as_dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def as_list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    """Locate the pod spec of a workload document; None for other kinds."""
    kind, spec = str(doc.get("kind")), as_dict(doc.get("spec"))
    if kind == "Pod":
        found: object = spec
    elif kind in _TEMPLATE_KINDS:
        found = as_dict(spec.get("template")).get("spec")
    elif kind == "CronJob":
        job = as_dict(as_dict(spec.get("jobTemplate")).get("spec"))
        found = as_dict(job.get("template")).get("spec")
    elif kind == "PodTemplate":
        found = as_dict(doc.get("template")).get("spec")
    else:
        return None
    return found if isinstance(found, dict) else None


class Manifest:
    """One document plus the helpers every K8s rule shares."""

    def __init__(self, doc: dict[str, Any], text: str, rel: str) -> None:
        self.doc, self.text, self.rel = doc, text, rel
        self.kind = str(doc.get("kind"))
        self.name = str(as_dict(doc.get("metadata")).get("name", "?"))
        self.line = node_line(doc)
        self.findings: list[Finding] = []

    def add(self, rule: str, title: str, severity: Severity, line: int, description: str, remediation: str, *,
            impact: str, cwe: tuple[str, ...] = (), refs: tuple[str, ...] = (REF_PSS, REF_SC),
            potential: bool = False, snippet: str | None = None) -> None:
        self.findings.append(make_finding(
            f"INFRA-K8S-{rule}", f"{self.kind}/{self.name}: {title}", severity, self.rel, line, self.text,
            description=description, impact=impact, remediation=remediation, cwe=cwe, refs=refs,
            snippet=snippet, redacted=snippet is not None,
            status=FindingStatus.POTENTIAL if potential else FindingStatus.CONFIRMED,
            confidence=Confidence.MEDIUM if potential else Confidence.HIGH,
            data={"kind": self.kind, "name": self.name},
        ))


def analyze_k8s(docs: list[dict], text: str, rel: str) -> list[Finding]:  # type: ignore[type-arg]
    """Audit Kubernetes documents (as loaded by ``yamlpos.load_all``); non-K8s documents are ignored."""
    from vulnix.scanners.infrastructure.k8s_objects import check_object
    from vulnix.scanners.infrastructure.k8s_workload import check_workload

    findings: list[Finding] = []
    queue = list(docs)
    while queue:
        doc = queue.pop(0)
        if not isinstance(doc, dict) or "apiVersion" not in doc or "kind" not in doc:
            continue
        if str(doc.get("kind")).endswith("List") and isinstance(doc.get("items"), list):
            queue.extend(doc["items"])
            continue
        manifest = Manifest(doc, text, rel)
        spec = pod_spec(doc)
        if spec is not None:
            check_workload(manifest, spec)
        else:
            check_object(manifest)
        findings.extend(manifest.findings)
    return findings

