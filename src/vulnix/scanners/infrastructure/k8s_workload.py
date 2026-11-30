"""Pod-spec and container checks for Kubernetes workloads (see ``kubernetes`` for scope and limits)."""

from __future__ import annotations

from typing import Any

from vulnix.models import Severity
from vulnix.scanners.infrastructure.common import (
    DANGEROUS_CAPS,
    DANGEROUS_CAPS_HIGH,
    cap_name,
    is_literal_secret,
    is_secret_name,
    secret_snippet,
    split_image,
)
from vulnix.scanners.infrastructure.kubernetes import HOSTPATH_HIGH, Manifest
from vulnix.scanners.infrastructure.kubernetes import as_dict as _dict
from vulnix.scanners.infrastructure.kubernetes import as_list as _list
from vulnix.scanners.infrastructure.yamlpos import item_line, key_line, node_line

_REF_SA = "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"
_REF_RES = "https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/"
_REF_SECRET = "https://kubernetes.io/docs/concepts/configuration/secret/"


def check_workload(m: Manifest, spec: dict[str, Any]) -> None:
    pod_sc = _dict(spec.get("securityContext"))
    for key, rule, what in (("hostNetwork", "HOST-NETWORK", "network"), ("hostPID", "HOST-PID", "PID"),
                            ("hostIPC", "HOST-IPC", "IPC")):
        if spec.get(key) is True:
            m.add(rule, f"shares the host {what} namespace", Severity.MEDIUM, key_line(spec, key, m.line),
                  f"{key}: true removes the {what} namespace isolation between the pod and the node.",
                  f"Remove {key} unless the workload is a node-level agent that needs it.",
                  impact="The pod can observe or interfere with node-level resources.", cwe=("CWE-668",))
    volumes = _list(spec.get("volumes"))
    for i, vol in enumerate(volumes):
        host_path = _dict(_dict(vol).get("hostPath"))
        if host_path:
            path = str(host_path.get("path", ""))
            norm = path if path == "/" else path.rstrip("/")
            m.add("HOSTPATH", f"mounts host path {path}",
                  Severity.HIGH if norm in HOSTPATH_HIGH or norm.startswith("/etc/") else Severity.MEDIUM,
                  key_line(vol, "hostPath", item_line(volumes, i, m.line)),
                  f"The volume uses hostPath {path}, exposing the node's filesystem to the pod.",
                  "Use a PersistentVolumeClaim, ConfigMap, Secret or emptyDir instead of hostPath.",
                  impact="A compromised container can read or alter node files and may escape to the node.",
                  cwe=("CWE-668",))
    if spec.get("automountServiceAccountToken") is not False:
        m.add("DEFAULT-SA-TOKEN", "service account token is auto-mounted", Severity.INFO,
              key_line(spec, "automountServiceAccountToken", node_line(spec, m.line)),
              "The pod spec does not set automountServiceAccountToken: false (the ServiceAccount object may still "
              "disable it).", "Set automountServiceAccountToken: false for pods that do not call the API server.",
              impact="A compromised container obtains API credentials of its service account.",
              cwe=("CWE-250",), refs=(_REF_SA,), potential=True)
    for group in ("initContainers", "containers", "ephemeralContainers"):
        containers = _list(spec.get(group))
        for i, container in enumerate(containers):
            if isinstance(container, dict):
                _check_container(m, container, pod_sc, item_line(containers, i, m.line), group)


def _check_container(m: Manifest, c: dict[str, Any], pod_sc: dict[str, Any], line: int, group: str) -> None:
    name = str(c.get("name", "?"))
    sc = _dict(c.get("securityContext"))
    who = f"container '{name}'"

    def sc_line(key: str) -> int:
        return key_line(sc, key, line) if key in sc else line

    def effective(key: str) -> tuple[Any, int]:
        if key in sc:
            return sc[key], key_line(sc, key, line)
        if key in pod_sc:
            return pod_sc[key], key_line(pod_sc, key, line)
        return None, line

    if sc.get("privileged") is True:
        m.add("PRIVILEGED", f"{who} is privileged", Severity.HIGH, sc_line("privileged"),
              "privileged: true gives the container all capabilities and access to node devices.",
              "Remove privileged and grant only the specific capabilities needed.",
              impact="A process in the container can take over the node.", cwe=("CWE-250",))
    if sc.get("allowPrivilegeEscalation") is not False:
        m.add("ALLOW-PRIV-ESCALATION", f"{who} allows privilege escalation", Severity.MEDIUM,
              sc_line("allowPrivilegeEscalation"),
              "allowPrivilegeEscalation is not set to false, so setuid binaries can gain more privileges.",
              "Set securityContext.allowPrivilegeEscalation: false.",
              impact="A compromised process can raise its privileges inside the container.", cwe=("CWE-250",),
              potential="allowPrivilegeEscalation" not in sc)
    non_root, _ = effective("runAsNonRoot")
    run_as, user_line = effective("runAsUser")
    if non_root is not True and run_as in (None, 0):
        explicit = run_as == 0
        m.add("RUN-AS-ROOT", f"{who} " + ("runs as uid 0" if explicit else "may run as root"), Severity.MEDIUM,
              user_line, "runAsUser is 0." if explicit else
              "Neither runAsNonRoot: true nor a non-zero runAsUser is set at pod or container level, so the "
              "image's user applies (root for most images).",
              "Set runAsNonRoot: true and a non-zero runAsUser.",
              impact="A compromise of the application yields root inside the container.", cwe=("CWE-250",),
              potential=not explicit)
    seccomp, seccomp_line = effective("seccompProfile")
    if str(_dict(seccomp).get("type")) == "Unconfined":
        m.add("SECCOMP-UNCONFINED", f"{who} runs without a seccomp profile", Severity.MEDIUM, seccomp_line,
              "seccompProfile.type is Unconfined.", "Use seccompProfile.type: RuntimeDefault.",
              impact="Kernel vulnerabilities become easier to reach from the container.", cwe=("CWE-693",))
    caps = _dict(sc.get("capabilities"))
    added = [cap_name(x) for x in _list(caps.get("add"))]
    dangerous = [x for x in added if x in DANGEROUS_CAPS]
    dropped_all = "ALL" in [cap_name(x) for x in _list(caps.get("drop"))]
    if dangerous:
        m.add("CAPABILITIES", f"{who} adds capabilities {', '.join(dangerous)}",
              Severity.HIGH if set(dangerous) & DANGEROUS_CAPS_HIGH else Severity.MEDIUM,
              key_line(caps, "add", line), "capabilities.add grants capabilities that weaken isolation.",
              "Drop ALL capabilities and add back only narrowly scoped ones such as NET_BIND_SERVICE.",
              impact="The capabilities can be used to escalate or escape.", cwe=("CWE-250",))
    elif not dropped_all:
        m.add("CAPABILITIES", f"{who} does not drop all capabilities", Severity.LOW, sc_line("capabilities"),
              "capabilities.drop does not contain ALL, so the runtime's default capability set stays.",
              "Set capabilities.drop: [ALL].",
              impact="Default capabilities such as NET_RAW widen what a compromised container can do.",
              cwe=("CWE-250",), potential=True)
    if group != "ephemeralContainers":
        limits = _dict(_dict(c.get("resources")).get("limits"))
        if "memory" not in limits:
            m.add("NO-RESOURCE-LIMITS", f"{who} has no memory limit", Severity.LOW,
                  key_line(c, "resources", line) if "resources" in c else line,
                  "resources.limits.memory" + ("" if "cpu" in limits else " and limits.cpu") + " not set.",
                  "Set resources.limits (memory at least) and matching requests.",
                  impact="The container can exhaust node memory and evict other workloads.", cwe=("CWE-770",),
                  refs=(_REF_RES,), potential=True)
        elif "cpu" not in limits:
            m.add("NO-RESOURCE-LIMITS", f"{who} has no CPU limit", Severity.INFO, key_line(c, "resources", line),
                  "resources.limits.cpu is not set.", "Set a CPU limit or confirm the omission is deliberate.",
                  impact="The container can monopolise node CPU.", cwe=("CWE-770",), refs=(_REF_RES,),
                  potential=True)
        if sc.get("readOnlyRootFilesystem") is not True:
            m.add("READONLY-ROOTFS", f"{who} has a writable root filesystem", Severity.LOW,
                  sc_line("readOnlyRootFilesystem"), "readOnlyRootFilesystem is not true.",
                  "Set readOnlyRootFilesystem: true and mount emptyDir volumes for writable paths.",
                  impact="An attacker can modify binaries or drop tools inside the container.", cwe=("CWE-732",),
                  potential="readOnlyRootFilesystem" not in sc)
    image = c.get("image")
    if isinstance(image, str):
        img_name, tag, digest = split_image(image)
        if not digest and (tag is None or tag == "latest"):
            m.add("LATEST-TAG", f"{who} image {img_name} is not pinned to a version", Severity.LOW,
                  key_line(c, "image", line), "The image has no tag or uses the mutable ':latest' tag.",
                  "Pin a specific version tag (ideally with a digest).",
                  impact="Rollouts are not reproducible and may pull an unreviewed image.", cwe=("CWE-1357",),
                  refs=("https://kubernetes.io/docs/concepts/containers/images/",))
    env = _list(c.get("env"))
    for i, entry in enumerate(env):
        entry = _dict(entry)
        var = str(entry.get("name", ""))
        if "value" in entry and is_secret_name(var) and is_literal_secret(entry["value"]):
            m.add("SECRET-IN-ENV", f"{who} sets secret-like variable {var} to a literal", Severity.HIGH,
                  key_line(entry, "value", item_line(env, i, line)), f"env {var} carries a literal value in the manifest.",
                  "Store the value in a Secret (or external secret manager) and use valueFrom.secretKeyRef; "
                  "rotate the exposed value.",
                  impact="Anyone who can read the manifest or the pod spec can read the credential.",
                  cwe=("CWE-798",), refs=(_REF_SECRET,), potential=True, snippet=secret_snippet(var))
    ports = _list(c.get("ports"))
    for i, port in enumerate(ports):
        if _dict(port).get("hostPort"):
            m.add("HOSTPORT", f"{who} binds host port {port['hostPort']}", Severity.LOW,
                  key_line(port, "hostPort", item_line(ports, i, line)),
                  "hostPort exposes the container directly on the node's network interfaces.",
                  "Expose the workload through a Service instead of hostPort.",
                  impact="The port bypasses Service-level network policy expectations.", cwe=("CWE-668",))
