"""Docker Compose rules (INFRA-COMPOSE-*). Pure: takes the parsed document, returns findings.

Limits: values coming from ``${VAR}`` interpolation, ``extends`` or override files are unknown and are not
judged; a host IP given through a variable is treated as "not published on all interfaces". Findings about
an absent setting (no-new-privileges, resource limits) are POTENTIAL; stated values are CONFIRMED. An unquoted
``22:22`` port (a base-60 integer in YAML 1.1) is recovered from the source line.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, Finding, FindingStatus, Severity
from vulnix.scanners.infrastructure.common import (
    ADMIN_PORTS,
    DANGEROUS_CAPS,
    DANGEROUS_CAPS_HIGH,
    SENSITIVE_PORTS,
    cap_name,
    is_literal_secret,
    is_secret_name,
    line_text,
    make_finding,
    port_range,
    secret_snippet,
    sensitive_in,
    split_image,
)
from vulnix.scanners.infrastructure.yamlpos import item_line, key_line, node_line

_REF = "https://docs.docker.com/reference/compose-file/services/"
_REF_SEC = "https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html"
_SOCKETS = ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
            "/var/run/crio/crio.sock", "/run/podman/podman.sock")
_CRED_DIRS = ("/root", "~/.ssh", "$HOME/.ssh", "${HOME}/.ssh", "~/.aws", "$HOME/.aws", "${HOME}/.aws",
              "~/.kube", "$HOME/.kube", "${HOME}/.kube", "/var/lib/docker", "/etc/shadow", "/etc/ssh",
              "/etc/kubernetes")
_SENSITIVE_EXACT = ("/", "/etc", "/proc", "/sys", "/boot", "/dev", "/home", "/usr", "/var", "/var/run", "/run",
                    "/var/lib", "/lib", "/bin", "/sbin")
_ALL_IFACES = ("", "0.0.0.0", "::", "[::]", "*")


def _norm(path: str) -> str:
    return path if path == "/" else path.rstrip("/")


def sensitive_host_path(source: str) -> bool:
    src = _norm(source)
    return src in _SENSITIVE_EXACT or any(src == d or src.startswith(d + "/") for d in _CRED_DIRS)


class _Service:
    def __init__(self, name: str, svc: dict, text: str, rel: str, line: int) -> None:  # type: ignore[type-arg]
        self.name, self.svc, self.text, self.rel, self.line = name, svc, text, rel, line
        self.findings: list[Finding] = []

    def add(self, rule: str, title: str, severity: Severity, line: int, description: str, remediation: str, *,
            impact: str, cwe: tuple[str, ...] = (), potential: bool = False,
            snippet: str | None = None) -> None:
        self.findings.append(make_finding(
            f"INFRA-COMPOSE-{rule}", f"Service '{self.name}': {title}", severity, self.rel, line, self.text,
            description=description, impact=impact, remediation=remediation, cwe=cwe, refs=(_REF, _REF_SEC),
            snippet=snippet, redacted=snippet is not None,
            status=FindingStatus.POTENTIAL if potential else FindingStatus.CONFIRMED,
            confidence=Confidence.MEDIUM if potential else Confidence.HIGH, data={"service": self.name},
        ))

    def kl(self, key: str) -> int:
        return key_line(self.svc, key, self.line)

    def run(self) -> list[Finding]:
        svc = self.svc
        if svc.get("privileged") is True:
            self.add("PRIVILEGED", "runs privileged", Severity.HIGH, self.kl("privileged"),
                     "privileged: true gives the container every capability and access to host devices.",
                     "Remove privileged and grant only the specific capabilities or devices needed.",
                     impact="A process in the container can take over the host.", cwe=("CWE-250",))
        for key, rule, what in (("network_mode", "HOST-NETWORK", "network"), ("pid", "HOST-PID", "PID"),
                                ("ipc", "HOST-IPC", "IPC")):
            if svc.get(key) == "host":
                self.add(rule, f"shares the host {what} namespace", Severity.MEDIUM, self.kl(key),
                         f"{key}: host removes the {what} namespace isolation between container and host.",
                         f"Remove {key}: host and use a user-defined network / default namespaces.",
                         impact="The container can observe or interfere with host-level resources.",
                         cwe=("CWE-668",))
        self._caps()
        self._volumes()
        self._ports()
        self._environment()
        self._hardening()
        return self.findings

    def _caps(self) -> None:
        caps = self.svc.get("cap_add")
        for i, raw in enumerate(caps if isinstance(caps, list) else []):
            cap = cap_name(raw)
            if cap in DANGEROUS_CAPS:
                self.add("CAP-ADD", f"adds capability {cap}",
                         Severity.HIGH if cap in DANGEROUS_CAPS_HIGH else Severity.MEDIUM,
                         item_line(caps, i, self.kl("cap_add")),
                         f"cap_add grants {cap}, a capability that weakens container isolation.",
                         "Drop the capability; add only narrowly scoped ones such as NET_BIND_SERVICE.",
                         impact="The capability can be used to escape or escalate inside the container.",
                         cwe=("CWE-250",))

    def _volumes(self) -> None:
        volumes = self.svc.get("volumes")
        for i, vol in enumerate(volumes if isinstance(volumes, list) else []):
            line = item_line(volumes, i, self.kl("volumes"))
            if isinstance(vol, str):
                parts = vol.split(":")
                if len(parts) < 2:
                    continue
                source, read_only = parts[0], "ro" in parts[-1].split(",") and len(parts) > 2
            elif isinstance(vol, dict) and vol.get("type", "bind") == "bind":
                source, read_only = str(vol.get("source", "")), vol.get("read_only") is True
            else:
                continue
            if _norm(source) in _SOCKETS:
                self.add("DOCKER-SOCKET", "mounts the container runtime socket", Severity.HIGH, line,
                         f"{source} is mounted into the container (read-only does not restrict API calls).",
                         "Do not mount the runtime socket; use a restricted socket proxy if API access is needed.",
                         impact="Access to the socket is equivalent to root on the host.", cwe=("CWE-250",))
            elif sensitive_host_path(source):
                credential = _norm(source) == "/" or any(_norm(source).startswith(d) for d in _CRED_DIRS)
                severity = Severity.HIGH if not read_only else (Severity.MEDIUM if credential else Severity.LOW)
                self.add("SENSITIVE-MOUNT", f"mounts sensitive host path {source}", severity, line,
                         f"The host path {source} is bind-mounted " + ("read-only." if read_only else "writable."),
                         "Mount only the specific files needed, read-only (:ro).",
                         impact="The container can read" + ("" if read_only else " and modify")
                         + " sensitive host files.", cwe=("CWE-668",))

    def _ports(self) -> None:
        ports = self.svc.get("ports")
        for i, entry in enumerate(ports if isinstance(ports, list) else []):
            host_ip, target = "", None
            if isinstance(entry, dict):
                host_ip, target = str(entry.get("host_ip") or ""), port_range(entry.get("target"))
                if entry.get("mode") == "ingress" and "published" not in entry:
                    continue
            elif isinstance(entry, int | str) and not isinstance(entry, bool):
                spec = str(entry).split("/")[0]
                if isinstance(entry, int):
                    # YAML 1.1 reads an unquoted "22:22" as the base-60 integer 1342: use the source text
                    raw = line_text(self.text, item_line(ports, i, 0)).removeprefix("-").split("#")[0].strip()
                    if re.fullmatch(r"[\d.:-]+", raw) and ":" in raw:
                        spec = raw
                m = re.match(r"^(?:(.*):)?([^:]*):([^:]+)$", spec)
                if m:
                    host_ip, target = m.group(1) or "", port_range(m.group(3))
                else:
                    target = port_range(spec)
            if target is None or host_ip not in _ALL_IFACES:
                continue
            for port in sensitive_in(*target):
                self.add("PORT-ALL-INTERFACES", f"publishes {SENSITIVE_PORTS[port]} port {port} on all interfaces",
                         Severity.HIGH if port in ADMIN_PORTS else Severity.MEDIUM,
                         item_line(ports, i, self.kl("ports")),
                         f"Container port {port} ({SENSITIVE_PORTS[port]}) is published without a host IP, so "
                         "Docker binds it on every interface and inserts firewall rules that bypass ufw/firewalld.",
                         "Bind to loopback ('127.0.0.1:PORT:PORT') or drop the mapping and use an internal network.",
                         impact="The service is reachable from any network the host is attached to.",
                         cwe=("CWE-668",))

    def _environment(self) -> None:
        env = self.svc.get("environment")
        pairs: list[tuple[str, object, int]] = []
        if isinstance(env, dict):
            pairs = [(str(k), v, key_line(env, k, self.kl("environment"))) for k, v in env.items()]
        elif isinstance(env, list):
            for i, item in enumerate(env):
                name, sep, value = str(item).partition("=")
                if sep:
                    pairs.append((name, value, item_line(env, i, self.kl("environment"))))
        for name, value, line in pairs:
            if value is not None and is_secret_name(name) and is_literal_secret(value):
                self.add("PLAINTEXT-SECRET", f"secret-like variable {name} has a literal value", Severity.HIGH,
                         line, f"environment sets {name} to a literal value inside the Compose file.",
                         "Reference a variable (${NAME}) from an untracked env file or use Compose secrets; "
                         "rotate the exposed value.",
                         impact="Anyone with access to the file or repository history can read the credential.",
                         cwe=("CWE-798",), potential=True, snippet=secret_snippet(name))

    def _hardening(self) -> None:
        svc = self.svc
        user = str(svc.get("user", "")).split(":")[0]
        if "user" in svc and user in ("root", "0"):
            self.add("ROOT-USER", "explicitly runs as root", Severity.MEDIUM, self.kl("user"),
                     "user: selects root (uid 0).", "Run the service with an unprivileged uid:gid.",
                     impact="A compromise of the application yields root inside the container.", cwe=("CWE-250",))
        opts = svc.get("security_opt")
        opts = opts if isinstance(opts, list) else []
        no_new_privs = False
        for i, raw in enumerate(opts):
            opt = re.sub(r"\s", "", str(raw)).lower().replace("=", ":")
            if opt in ("no-new-privileges", "no-new-privileges:true"):
                no_new_privs = True
            for profile, rule in (("seccomp", "SECCOMP-UNCONFINED"), ("apparmor", "APPARMOR-UNCONFINED")):
                if opt == f"{profile}:unconfined":
                    self.add(rule, f"disables the {profile} profile", Severity.MEDIUM,
                             item_line(opts, i, self.kl("security_opt")),
                             f"security_opt sets {profile} to unconfined, removing a kernel attack-surface filter.",
                             f"Remove the option to keep the default {profile} profile, or supply a custom one.",
                             impact="Kernel vulnerabilities become easier to reach from the container.",
                             cwe=("CWE-693",))
        if not no_new_privs and svc.get("privileged") is not True:
            self.add("NO-NEW-PRIVILEGES", "does not set no-new-privileges", Severity.INFO, self.line,
                     "security_opt lacks no-new-privileges:true, so setuid binaries can raise privileges.",
                     "Add 'security_opt: [\"no-new-privileges:true\"]'.",
                     impact="A compromised process can gain privileges through setuid/setgid binaries.",
                     cwe=("CWE-250",), potential=True)
        deploy = svc.get("deploy")
        limits = deploy.get("resources", {}).get("limits") if isinstance(deploy, dict) and isinstance(
            deploy.get("resources"), dict) else None
        if not limits and not any(k in svc for k in ("mem_limit", "cpus", "pids_limit")):
            self.add("NO-RESOURCE-LIMITS", "has no resource limits", Severity.INFO, self.line,
                     "No deploy.resources.limits, mem_limit or cpus is set.",
                     "Set memory and CPU limits so one container cannot exhaust the host.",
                     impact="A runaway or attacked service can starve other workloads.", cwe=("CWE-770",),
                     potential=True)
        image = svc.get("image")
        if isinstance(image, str) and "$" not in image and "build" not in svc:
            name, tag, digest = split_image(image)
            if not digest and (tag is None or tag == "latest"):
                self.add("LATEST-TAG", f"image {name} is not pinned to a version", Severity.LOW, self.kl("image"),
                         "The image has no tag or uses the mutable ':latest' tag.",
                         "Pin a specific version tag (ideally with a digest).",
                         impact="Deployments are not reproducible and may pull an unreviewed image.",
                         cwe=("CWE-1357",))


def analyze_compose(doc: dict, text: str, rel: str) -> list[Finding]:  # type: ignore[type-arg]
    """Audit one Compose document (as loaded by ``yamlpos.load_all`` for line numbers)."""
    services = doc.get("services") if isinstance(doc, dict) else None
    if not isinstance(services, dict):
        return []
    findings: list[Finding] = []
    for name, svc in services.items():
        if isinstance(svc, dict):
            line = key_line(services, name, node_line(svc))
            findings.extend(_Service(str(name), svc, text, rel, line).run())
    return findings
