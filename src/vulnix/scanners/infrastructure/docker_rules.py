"""Dockerfile rules (INFRA-DOCKER-*) over parsed build stages. Pure: no I/O.

Limits: RUN commands are matched with patterns, not a shell parser, so such findings are POTENTIAL; facts
read directly from an instruction (USER root, FROM tag, EXPOSE) are CONFIRMED. Findings about something
that is absent (no USER, no HEALTHCHECK) are POTENTIAL: the base image may provide it. USER and HEALTHCHECK are
judged for the final stage only, following ``FROM <earlier stage alias>`` chains inside the file.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, Finding, FindingStatus, Severity
from vulnix.scanners.infrastructure.common import (
    SENSITIVE_PORTS,
    is_literal_secret,
    is_secret_name,
    make_finding,
    port_range,
    secret_snippet,
    sensitive_in,
    split_image,
)
from vulnix.scanners.infrastructure.dockerfile import Instruction, Stage, split_pairs

_DOCS = "https://docs.docker.com/build/building/best-practices/"
_REF_FROM = "https://docs.docker.com/reference/dockerfile/#from"
_REF_USER = "https://docs.docker.com/reference/dockerfile/#user"
_REF_SECRETS = "https://docs.docker.com/build/building/secrets/"
_CIS = "https://www.cisecurity.org/benchmark/docker"

_CURL_PIPE = re.compile(
    r"\b(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?(?:<\(|\$\()\s*(?:curl|wget)\b"
)
_SUDO = re.compile(r"(?m)(?:^\s*|[;&|]\s*|\$\(\s*)sudo\s")
_NO_VERIFY = [
    (re.compile(r"--allow-unauthenticated|--force-yes|--allow-untrusted|--nogpgcheck"), "package signatures"),
    (re.compile(r"--no-check-certificate"), "TLS certificates (wget)"),
    (re.compile(r"\bcurl\b[^|;&\n]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?=\s|$)"), "TLS certificates (curl)"),
    (re.compile(r"--trusted-host"), "TLS certificates (pip)"),
    (re.compile(r"\bnpm\s+(?:config\s+)?set\s+strict-ssl\s+false|\byarn\s+config\s+set\s+strict-ssl\s+false"),
     "TLS certificates (npm)"),
    (re.compile(r"\bgit\s+config\s+.*http\.sslverify\s+false", re.IGNORECASE), "TLS certificates (git)"),
]
_CHMOD = re.compile(r"\bchmod\s+(?:-\w+\s+)*(?:0?777|a\+rwx|ugo\+rwx|a=rwx|o\+w\w*)(?=\s|$)")

# End-of-life base images. Table reviewed 2026-11; keep it small and only list clearly EOL lines.
#   node <= 18 (18 EOL 2025-04), python 2.x and <= 3.9 (3.9 EOL 2025-10), ubuntu 14.04/16.04/18.04,
#   debian <= 10 (buster LTS ended 2024-06), centos (all, 7 EOL 2024-06), alpine < 3.18, php <= 8.0.
_EOL_CODENAMES = {
    "ubuntu": {"trusty", "xenial", "bionic"},
    "debian": {"jessie", "stretch", "buster", "wheezy"},
}


def _is_eol(name: str, tag: str) -> bool:
    base = name.rsplit("/", 1)[-1].lower()
    m = re.match(r"v?(\d+)(?:\.(\d+))?", tag)
    major, minor = (int(m.group(1)), int(m.group(2) or 0)) if m else (None, 0)
    if tag.split("-")[0].lower() in _EOL_CODENAMES.get(base, ()):
        return True
    if major is None:
        return False
    has_minor = bool(m and m.group(2))
    if base == "node":
        return major <= 18
    if base == "python":
        return major == 2 or (major == 3 and has_minor and minor <= 9)
    if base == "ubuntu":
        return (major, minor) in {(14, 4), (16, 4), (18, 4)}
    if base == "debian":
        return major <= 10
    if base == "centos":
        return True
    if base == "alpine":
        return major < 3 or (major == 3 and has_minor and minor < 18)
    if base == "php":
        return major <= 7 or (major == 8 and has_minor and minor == 0)
    return False


class DockerRules:
    def __init__(self, text: str, rel: str, stages: list[Stage], has_dockerignore: bool | None) -> None:
        self.text, self.rel, self.stages, self.has_dockerignore = text, rel, stages, has_dockerignore
        self.findings: list[Finding] = []

    def _add(self, rule: str, title: str, severity: Severity, line: int, description: str, remediation: str,
             *, impact: str, cwe: tuple[str, ...] = (), refs: tuple[str, ...] = (_DOCS,),
             potential: bool = False, snippet: str | None = None) -> None:
        self.findings.append(make_finding(
            f"INFRA-DOCKER-{rule}", title, severity, self.rel, line, self.text, description=description,
            impact=impact, remediation=remediation, cwe=cwe, refs=refs, snippet=snippet,
            redacted=snippet is not None,
            status=FindingStatus.POTENTIAL if potential else FindingStatus.CONFIRMED,
            confidence=Confidence.MEDIUM if potential else Confidence.HIGH,
        ))

    def run(self) -> list[Finding]:
        aliases: set[str] = set()
        for stage in self.stages:
            self._base_image(stage, aliases)
            if stage.alias:
                aliases.add(stage.alias.lower())
            for ins in stage.instructions:
                self._instruction(ins)
        self._final_stage(self.stages[-1])
        return self.findings

    def _inherited(self, stage: Stage) -> tuple[list[Instruction], str]:
        """Instructions effective in ``stage`` including the earlier stages it is built FROM (by alias),
        oldest first, plus the external image the chain starts from."""
        chain = [stage]
        index = self.stages.index(stage)
        while True:
            parent = next((i for i in range(index - 1, -1, -1)
                           if (self.stages[i].alias or "").lower() == chain[0].image.lower()), None)
            if parent is None:
                break
            chain.insert(0, self.stages[parent])
            index = parent
        return [ins for st in chain for ins in st.instructions], chain[0].image

    # -- FROM ----------------------------------------------------------------------------------
    def _base_image(self, stage: Stage, aliases: set[str]) -> None:
        image = stage.image
        if not stage.resolved or image.lower() == "scratch" or image.lower() in aliases:
            return
        name, tag, digest = split_image(image)
        if tag and _is_eol(name, tag):
            self._add("EOL-BASE", f"End-of-life base image {name}:{tag}", Severity.MEDIUM, stage.line,
                      f"The base image {name}:{tag} belongs to a release line that no longer receives security "
                      "updates (per the scanner's built-in table, reviewed 2026-11).",
                      "Move to a supported release of the base image and rebuild.",
                      impact="Vulnerabilities in the base system stay unpatched.", cwe=("CWE-1104",),
                      refs=(_REF_FROM,))
        if digest:
            return
        if tag is None or tag == "latest":
            self._add("LATEST-TAG", f"Base image {name} is not pinned to a version", Severity.LOW, stage.line,
                      "FROM uses no tag or the mutable ':latest' tag, so each build may pull a different image.",
                      "Pin a specific version tag, ideally with an @sha256 digest.",
                      impact="Builds are not reproducible and can silently pick up an unreviewed image.",
                      cwe=("CWE-1357",), refs=(_REF_FROM, _DOCS))
        else:
            self._add("UNPINNED-DIGEST", f"Base image {name}:{tag} is not pinned by digest", Severity.INFO,
                      stage.line, "The tag can be re-pointed by the registry owner; only a digest is immutable.",
                      "Append the image digest: FROM name:tag@sha256:<digest>.",
                      impact="A re-tagged or compromised upstream image is pulled without notice.", cwe=("CWE-494",),
                      refs=(_REF_FROM,))

    # -- per instruction -----------------------------------------------------------------------
    def _instruction(self, ins: Instruction) -> None:
        if ins.cmd in ("ENV", "ARG"):
            for name, value in split_pairs(ins.args):
                if value is not None and is_secret_name(name) and is_literal_secret(value):
                    self._add("SECRET-ENV", f"Secret-like {ins.cmd} '{name}' has a literal value", Severity.HIGH,
                              ins.line, f"{ins.cmd} {name} is set to a literal value. ENV and ARG values are "
                              "stored in the image metadata and history.",
                              "Pass secrets at build time with RUN --mount=type=secret and at run time through "
                              "the orchestrator's secret store; rotate the exposed value.",
                              impact="Anyone who can pull the image can read the value.", cwe=("CWE-798",),
                              refs=(_REF_SECRETS,), potential=True, snippet=f"{ins.cmd} {secret_snippet(name)}")
        elif ins.cmd in ("ADD", "COPY"):
            self._copy(ins)
        elif ins.cmd == "RUN":
            self._run(ins)
        elif ins.cmd == "EXPOSE":
            for token in ins.args.split():
                rng = port_range(token.split("/")[0])
                for port in sensitive_in(*rng) if rng else []:
                    self._add("EXPOSED-SENSITIVE-PORT", f"EXPOSE declares {SENSITIVE_PORTS[port]} port {port}",
                              Severity.LOW, ins.line, f"The image declares port {port} ({SENSITIVE_PORTS[port]}), "
                              "an administration or data-store port.",
                              "Do not run remote-administration services in application images; keep data-store "
                              "ports on an internal network.",
                              impact="With -P or a careless port mapping the service becomes reachable from outside.",
                              cwe=("CWE-668",))

    def _copy(self, ins: Instruction) -> None:
        sources = (ins.json_args if ins.json_args is not None else ins.args.split())[:-1]
        if ins.cmd == "ADD" and "checksum" not in ins.flags and any(
            re.match(r"(?i)https?://", s) for s in sources
        ):
            self._add("ADD-REMOTE", "ADD downloads a remote URL without integrity check", Severity.MEDIUM, ins.line,
                      "ADD fetches a remote file at build time and no --checksum is given.",
                      "Use ADD --checksum=sha256:<digest> or download in a RUN step and verify a pinned checksum.",
                      impact="A changed or tampered remote file is baked into the image unnoticed.",
                      cwe=("CWE-494",), refs=("https://docs.docker.com/reference/dockerfile/#add",))
        if self.has_dockerignore is False and "from" not in ins.flags and any(s in (".", "./") for s in sources):
            self._add("COPY-ALL", f"{ins.cmd} copies the whole build context and no .dockerignore exists",
                      Severity.LOW, ins.line, "The entire build context is copied into the image and there is no "
                      ".dockerignore to keep out .git, .env files, keys or local artefacts.",
                      "Add a .dockerignore, or copy only the paths the image needs.",
                      impact="Secrets and repository history present in the context can end up in the image.",
                      cwe=("CWE-538",), refs=("https://docs.docker.com/build/concepts/context/#dockerignore-files",))
        if re.fullmatch(r"0?777", ins.flags.get("chmod", "")):
            self._chmod(ins)

    def _chmod(self, ins: Instruction) -> None:
        self._add("CHMOD-777", "World-writable permissions set in the image", Severity.MEDIUM, ins.line,
                  "A build step makes files or directories writable by every user.",
                  "Grant the minimum mode needed (for example 755 for directories, 644 for files).",
                  impact="Any process in the container can replace those files, easing privilege escalation.",
                  cwe=("CWE-732",), potential=True)

    def _run(self, ins: Instruction) -> None:
        cmd = " ".join(ins.json_args) if ins.json_args is not None else ins.args
        if ins.heredoc:
            cmd = f"{cmd}\n{ins.heredoc}"
        if _CURL_PIPE.search(cmd):
            self._add("CURL-PIPE-SH", "Downloaded script piped straight into a shell", Severity.MEDIUM, ins.line,
                      "A RUN step pipes the output of curl/wget into a shell without verifying it.",
                      "Download to a file, verify a pinned checksum or signature, then execute it.",
                      impact="Whoever controls the URL or the connection controls what runs in the build.",
                      cwe=("CWE-494",), potential=True)
        if _SUDO.search(cmd):
            self._add("SUDO", "sudo used in a RUN step", Severity.LOW, ins.line,
                      "RUN invokes sudo. Build steps already run as the configured USER; sudo in an image leaves a "
                      "privilege-escalation tool behind and has unpredictable TTY/signal behaviour.",
                      "Switch users with the USER instruction (or gosu for entrypoints) instead of sudo.",
                      impact="A sudo binary left in the image helps an attacker escalate inside the container.",
                      cwe=("CWE-250",), potential=True)
        for pattern, what in _NO_VERIFY:
            if pattern.search(cmd):
                self._add("APT-NO-VERIFY", f"Build step disables verification of {what}", Severity.MEDIUM, ins.line,
                          f"A RUN step turns off verification of {what}.",
                          "Remove the option and fix the trust chain (install CA certificates / repository keys).",
                          impact="Packages or files fetched during the build can be tampered with in transit.",
                          cwe=("CWE-295",) if "TLS" in what else ("CWE-347",), potential=True)
                break
        if _CHMOD.search(cmd):
            self._chmod(ins)

    # -- final stage ---------------------------------------------------------------------------
    def _final_stage(self, stage: Stage) -> None:
        instructions, root_image = self._inherited(stage)
        users = [i for i in instructions if i.cmd == "USER"]
        if not users:
            if "nonroot" not in root_image.lower():
                self._add("ROOT-USER", "Final image stage does not set a non-root USER", Severity.MEDIUM, stage.line,
                          "The final build stage has no USER instruction, so the container runs as the base "
                          "image's default user, which is root for most images.",
                          "Create an unprivileged user and add 'USER <name>' before CMD/ENTRYPOINT.",
                          impact="A compromise of the application yields root inside the container.",
                          cwe=("CWE-250",), refs=(_REF_USER, _CIS), potential=True)
        else:
            user = users[-1].args.strip().split(":")[0].strip("\"'").lower()
            if user in ("root", "0"):
                self._add("ROOT-USER", "Final image stage runs as root", Severity.MEDIUM, users[-1].line,
                          "The last USER instruction of the final stage selects root.",
                          "End the final stage with an unprivileged USER.",
                          impact="A compromise of the application yields root inside the container.",
                          cwe=("CWE-250",), refs=(_REF_USER, _CIS))
        checks = [i for i in instructions if i.cmd == "HEALTHCHECK"]
        if not checks or checks[-1].args.strip().upper() == "NONE":
            self._add("NO-HEALTHCHECK", "Image defines no HEALTHCHECK", Severity.INFO, stage.line,
                      "The final stage has no HEALTHCHECK, so Docker cannot tell a hung container from a healthy "
                      "one (orchestrators with their own probes do not need it).",
                      "Add a HEALTHCHECK or rely on orchestrator liveness/readiness probes.",
                      impact="A hung or broken container keeps receiving traffic and is not restarted.",
                      refs=("https://docs.docker.com/reference/dockerfile/#healthcheck",), potential=True)
