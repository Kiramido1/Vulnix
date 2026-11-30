"""Non-workload Kubernetes objects: Secret, Role/ClusterRole, ClusterRoleBinding, Service, Ingress."""

from __future__ import annotations

from vulnix.models import Severity
from vulnix.scanners.infrastructure.common import SENSITIVE_PORTS, is_literal_secret, port_range
from vulnix.scanners.infrastructure.kubernetes import Manifest
from vulnix.scanners.infrastructure.kubernetes import as_dict as _dict
from vulnix.scanners.infrastructure.kubernetes import as_list as _list
from vulnix.scanners.infrastructure.yamlpos import item_line, key_line
from vulnix.utils.redact import MASK

_REF_RBAC = "https://kubernetes.io/docs/concepts/security/rbac-good-practices/"
_REF_SECRET = "https://kubernetes.io/docs/concepts/configuration/secret/"
_REF_INGRESS = "https://kubernetes.io/docs/concepts/services-networking/ingress/#tls"
_REF_SVC = "https://kubernetes.io/docs/concepts/services-networking/service/"
_BROAD_GROUPS = {"system:authenticated", "system:unauthenticated", "system:serviceaccounts"}


def check_object(m: Manifest) -> None:
    handler = {"Secret": _secret, "Role": _role, "ClusterRole": _role, "ClusterRoleBinding": _binding,
               "Service": _service, "Ingress": _ingress}.get(m.kind)
    if handler:
        handler(m)


def _secret(m: Manifest) -> None:
    doc = m.doc
    for field in ("data", "stringData"):
        values = _dict(doc.get(field))
        keys = [str(k) for k, v in values.items()
                if v not in (None, "") and (field == "data" or is_literal_secret(v))]
        if keys:
            m.add("SECRET-MANIFEST", "Secret values are committed in the manifest", Severity.HIGH,
                  key_line(doc, field, m.line),
                  f"The Secret carries {len(keys)} value(s) under {field} (keys: {', '.join(sorted(keys))}). "
                  "base64 in 'data' is an encoding, not encryption.",
                  "Remove the values from version control (use Sealed Secrets, SOPS or an external secret "
                  "manager) and rotate them.",
                  impact="Anyone with access to the repository or its history can read the secret values.",
                  cwe=("CWE-312", "CWE-798"), refs=(_REF_SECRET,), snippet=f"{field}: {MASK}")
            return


def _role(m: Manifest) -> None:
    cluster = m.kind == "ClusterRole"
    rules = _list(m.doc.get("rules"))
    for i, rule in enumerate(rules):
        rule = _dict(rule)
        verbs = [str(v) for v in _list(rule.get("verbs"))]
        resources = [str(r) for r in _list(rule.get("resources"))]
        line = item_line(rules, i, m.line)
        any_verb, any_res = "*" in verbs, "*" in resources
        if any_verb or any_res:
            both = any_verb and any_res
            what = "all verbs on all resources" if both else ("all verbs" if any_verb else "all resources")
            severity = (Severity.HIGH if both else Severity.MEDIUM) if cluster else (
                Severity.MEDIUM if both else Severity.LOW)
            m.add("RBAC-WILDCARD", f"rule grants {what}", severity, line,
                  f"The rule uses '*' and therefore grants {what}"
                  + (" cluster-wide." if cluster else " in its namespace."),
                  "List the exact verbs and resources the subject needs.",
                  impact="Subjects bound to this role get far more access than a single task needs.",
                  cwe=("CWE-269",), refs=(_REF_RBAC,))
        elif cluster and "secrets" in resources and not rule.get("resourceNames") and (
            {"get", "list", "watch"} & set(verbs)
        ):
            m.add("RBAC-WILDCARD", "rule grants read access to all Secrets cluster-wide", Severity.MEDIUM, line,
                  "The ClusterRole allows get/list/watch on secrets without resourceNames.",
                  "Use a namespaced Role limited by resourceNames.",
                  impact="Subjects can read every Secret in the cluster, including service account tokens.",
                  cwe=("CWE-269",), refs=(_REF_RBAC,))


def _binding(m: Manifest) -> None:
    if _dict(m.doc.get("roleRef")).get("name") != "cluster-admin":
        return
    subjects = _list(m.doc.get("subjects"))
    for i, subject in enumerate(subjects):
        subject = _dict(subject)
        kind, name = subject.get("kind"), str(subject.get("name"))
        if kind == "ServiceAccount" or (kind == "Group" and name in _BROAD_GROUPS) or (
            kind == "User" and name == "system:anonymous"
        ):
            m.add("RBAC-WILDCARD", f"cluster-admin bound to {kind} {name}", Severity.HIGH,
                  item_line(subjects, i, m.line), f"The binding grants cluster-admin to {kind} '{name}'.",
                  "Bind a role scoped to what the subject needs; never bind cluster-admin to broad groups.",
                  impact="The subject (or anyone able to act as it) fully controls the cluster.",
                  cwe=("CWE-269",), refs=(_REF_RBAC,))


def _service(m: Manifest) -> None:
    spec = _dict(m.doc.get("spec"))
    if spec.get("type") not in ("LoadBalancer", "NodePort"):
        return
    ports = _list(spec.get("ports"))
    for i, port in enumerate(ports):
        port = _dict(port)
        numbers = {r[0] for r in (port_range(port.get("port")), port_range(port.get("targetPort"))) if r}
        hit = sorted(numbers & set(SENSITIVE_PORTS))
        if hit:
            m.add("SERVICE-EXTERNAL", f"{spec['type']} Service exposes {SENSITIVE_PORTS[hit[0]]} port {hit[0]}",
                  Severity.LOW, item_line(ports, i, m.line),
                  f"A Service of type {spec['type']} publishes port {hit[0]} outside the cluster "
                  "(actual reachability depends on the cloud load balancer and firewall).",
                  "Use ClusterIP for data stores and administration ports, or restrict loadBalancerSourceRanges.",
                  impact="An administration or data-store port may be reachable from outside the cluster.",
                  cwe=("CWE-668",), refs=(_REF_SVC,), potential=True)


def _ingress(m: Manifest) -> None:
    spec = _dict(m.doc.get("spec"))
    if not spec.get("tls"):
        m.add("INGRESS-NO-TLS", "Ingress has no TLS section", Severity.LOW, key_line(m.doc, "spec", m.line),
              "spec.tls is absent, so the Ingress serves plain HTTP unless TLS terminates in front of it.",
              "Add spec.tls with a certificate secret (for example issued by cert-manager).",
              impact="Traffic to the hosts of this Ingress may travel unencrypted.", cwe=("CWE-319",),
              refs=(_REF_INGRESS,), potential=True)
