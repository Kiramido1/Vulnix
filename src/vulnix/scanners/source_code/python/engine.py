"""Python static analysis engine (stdlib ``ast`` only; the scanned code is never imported or run).

One pass over the module in statement order. Every function body (and the module body) gets its
own taint scope (see ``taint.Scope``); calls are matched by fully qualified name after resolving
import aliases. Findings are always ``POTENTIAL``: the engine sees patterns, not reachability.
"""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath
from typing import Any

from vulnix.models import Component, Confidence, Finding, Severity
from vulnix.scanners.secrets.context import EXAMPLE_KEYS, is_dev_only_phrase
from vulnix.scanners.source_code.findings import SNIPPET_MAX, finalize, make_finding
from vulnix.scanners.source_code.python.names import (
    FunctionNode,
    Route,
    collect_aliases,
    const_str,
    is_const,
    keyword,
    leaf_name,
    qualname,
    route_of,
    tainted_params,
    tokens,
)
from vulnix.scanners.source_code.python.taint import Scope, Taint, unparse
from vulnix.scanners.source_code.rules import rule
from vulnix.utils.redact import MASK

_HI, _MED, _LOW = Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW

_SQL_METHODS = {"execute", "executemany", "executescript", "raw", "extra"}
_SQL_FUNCS = {"RawSQL", "text"}
_SHELL_FUNCS = {
    "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput",
    "commands.getstatusoutput",
}
_SUBPROCESS = {
    "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call", "subprocess.Popen",
    "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
}
_PATH_SINKS = {
    "open", "io.open", "codecs.open", "pathlib.Path", "pathlib.PurePath", "pathlib.PosixPath",
    "flask.send_file", "os.remove", "os.unlink", "os.rmdir", "os.mkdir", "os.makedirs", "os.listdir",
    "os.rename", "os.replace", "os.chmod", "os.scandir",
}
_DESERIALIZERS = {
    "pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.load", "cPickle.loads", "_pickle.load",
    "_pickle.loads", "marshal.load", "marshal.loads", "shelve.open", "yaml.unsafe_load",
    "yaml.unsafe_load_all", "jsonpickle.decode", "jsonpickle.loads", "dill.load", "dill.loads",
}
_YAML_LOADS = {"yaml.load", "yaml.load_all"}
_SAFE_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
_HTTP_VERBS = {"get", "post", "put", "delete", "patch", "head", "options", "request", "stream"}
_HTTP_CLIENTS = {"Client", "AsyncClient", "Session", "send"}
_URLOPEN = {
    "urllib.request.urlopen", "urllib.request.Request", "urllib.urlopen", "urllib2.urlopen",
    "urllib.request.urlretrieve",
}
_TLS_REFS = {"ssl._create_unverified_context", "ssl.CERT_NONE"}
_XSS_FUNCS = {"Markup", "mark_safe", "render_template_string"}
_WEAK_CIPHER = re.compile(
    r"^(?:Crypto|Cryptodome)\.Cipher\.(?:DES3?|ARC4|ARC2|Blowfish)\.new$"
    r"|^cryptography\..*\balgorithms\.(?:TripleDES|Blowfish|ARC4|IDEA|CAST5)$"
    r"|^cryptography\..*\bmodes\.ECB$"
)

_PASSWORD_TOKENS = {"password", "passwd", "pwd"}
_CRED_TOKENS = _PASSWORD_TOKENS | {"secret", "apikey", "token", "passphrase"}
_CRED_PAIRS = ({"api", "key"}, {"secret", "key"}, {"access", "key"}, {"private", "key"}, {"auth", "key"})
_CRED_EXCLUDE = {
    "url", "uri", "endpoint", "name", "header", "field", "param", "type", "file", "path", "id", "prefix",
    "suffix", "length", "len", "expiry", "expires", "expire", "ttl", "algorithm", "alg", "label", "env", "var",
    "regex", "pattern", "format", "message", "msg", "error", "prompt", "hint", "placeholder", "min", "max",
    "input", "reset", "column", "attr", "attribute", "location", "lifetime", "timeout", "help", "text",
    "title", "description", "required", "policy", "class", "form", "view", "template", "page", "route",
    "scheme", "kind", "backend", "hasher", "hashers", "validators", "cookie", "dir", "salt",
}
_PLACEHOLDER = re.compile(
    r"(?i)change[-_ ]?me|example|xxx|placeholder|dummy|your[-_]|todo|redacted|\*{3,}|^<.*>$|\$\{|\{\{|%\("
    r"|^(?:none|null|true|false|test|password|passwd|secret|token|n/a|tbd|default|\.+)$|^env:|^\$\w+$"
)
_RANDOM_NAME_TOKENS = {
    "token", "secret", "password", "passwd", "otp", "session", "key", "nonce", "salt", "csrf", "apikey",
}
_EXAMPLE_KEYS = EXAMPLE_KEYS  # a literal under one of these keys is sample data for API documentation
# CONSTANT_CASE words (``PASSWORD_CHANGE``, ``TOKEN_REUSE``): an enum member or event name, not a credential
_LABEL_VALUE = re.compile(r"^[A-Z]+(?:_[A-Z]+)+$")
_PASSWORD_ROLE_NEW = {"new"}
_PASSWORD_ROLE_OLD = {"current", "old", "previous", "prev", "existing", "original"}
_SCHEMA_SUFFIXES = (
    "request", "response", "create", "update", "patch", "schema", "body", "payload", "form", "model", "data",
    "params", "query", "filter", "in", "out", "read", "list",
)
_AUTH_ALIAS_WORD = re.compile(r"(?i)auth|user|principal|permission|admin|role|token|actor")
_AUTH_ALIAS_SHAPE = re.compile(
    r"(?i)(?:dep|dependency|guard|required)$|^(?:current|require|authenticated|active|admin|logged|verified)"
)


def _is_migration(rel_path: str) -> bool:
    low = f"/{rel_path.lower()}"
    return any(part in low for part in ("/migrations/", "/alembic/", "/versions/", "/migrate/"))


_AUTHZ_WORDS = ("admin", "delete", "update", "remove", "user")
_AUTHZ_PUBLIC = ("login", "logout", "register", "signup", "sign_up", "health")
_AUTH_DECORATOR = (
    "login_required", "permission", "jwt_required", "user_passes_test", "auth", "require", "protected",
    "staff_member", "roles", "admin_only", "verify_token", "token_required",
)
_AUTH_DEPENDENCY = ("current_user", "auth", "user", "token", "permission", "admin", "verify", "api_key", "role")
_AUTH_BODY = (
    "current_user", "is_authenticated", "is_admin", "is_staff", "is_superuser", "has_perm", "check_permission",
    "authorize", "login_required", "verify_token", "get_jwt_identity", "permission", "require_",
)
_AUTH_MIXINS = ("LoginRequired", "PermissionRequired", "UserPassesTest", "AccessMixin")
_WEAK_SETTINGS = {"SESSION_COOKIE_SECURE", "WTF_CSRF_ENABLED", "CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT"}
_AUTHZ_DETAIL = "no authorization check detected in this handler (heuristic)"


def analyze(text: str, rel_path: str) -> tuple[list[Finding], str | None]:
    """Findings of one Python file plus a parse error message (``None`` when the file parsed)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return [], f"{type(exc).__name__}: {getattr(exc, 'msg', None) or exc}"
    analyzer = _Analyzer(tree, text, rel_path)
    try:
        analyzer.run()
    except RecursionError:
        return finalize(analyzer.findings, analyzer.lines), "RecursionError: nesting too deep, file partly analyzed"
    return finalize(analyzer.findings, analyzer.lines), None


class _Analyzer:
    def __init__(self, tree: ast.Module, text: str, rel_path: str) -> None:
        self.tree = tree
        self.rel_path = rel_path
        self.lines = text.splitlines()
        self.aliases = collect_aliases(tree)
        self.findings: list[Finding] = []
        name = PurePosixPath(rel_path).name
        self.is_settings = name.startswith("settings") and name.endswith(".py")
        self._route: Route | None = None
        self._fn: FunctionNode | None = None
        self._exc: set[str] = set()
        self._class_auth = False
        self._guarded_routers: set[str] = set()
        self._global_auth = False
        self._dep_aliases: dict[str, str] = {}  # Name = Annotated[T, Depends(dep)] -> lower-case name of dep
        self._examples: set[int] = set()  # id() of literals that are documentation examples

    # -- driver --------------------------------------------------------------------------------
    def run(self) -> None:
        self._prescan()
        scope = Scope(self.aliases, set())
        for local, full in self.aliases.items():
            if full == "sys.argv":
                scope.tainted[local] = Taint(1, "sys.argv")
        self._stmts(self.tree.body, scope)

    def _prescan(self) -> None:
        """File-level authorization context: guarded routers and before_request hooks."""
        self._collect_examples()
        for node in self.tree.body:
            target, value = _alias_assignment(node)
            if target and value is not None:
                dep = self._dependency_name(value)
                if dep is not None:
                    self._dep_aliases[target] = dep
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                if keyword(node.value, "dependencies") is not None:
                    self._guarded_routers.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                for dec in node.decorator_list:
                    q = qualname(dec.func if isinstance(dec, ast.Call) else dec, self.aliases) or ""
                    if q.endswith((".before_request", ".before_app_request", ".middleware")):
                        self._global_auth = True

    def _collect_examples(self) -> None:
        """Mark literals under ``examples=`` / ``json_schema_extra`` and similar: sample data for API docs."""
        roots: list[ast.AST] = []
        for node in ast.walk(self.tree):
            if isinstance(node, ast.keyword) and node.arg in _EXAMPLE_KEYS:
                roots.append(node.value)
            elif isinstance(node, ast.Dict):
                roots.extend(v for k, v in zip(node.keys, node.values, strict=True) if const_str(k) in _EXAMPLE_KEYS)
            elif isinstance(node, ast.Assign | ast.AnnAssign) and node.value is not None:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                if any(isinstance(t, ast.Name) and t.id in _EXAMPLE_KEYS for t in targets):
                    roots.append(node.value)
        for root in roots:
            self._examples.update(id(sub) for sub in ast.walk(root))

    def _dependency_name(self, node: ast.AST) -> str | None:
        """Lower-case name of the callable inside the first ``Depends(...)``/``Security(...)`` under ``node``."""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and (qualname(sub.func, self.aliases) or "").rsplit(".", 1)[-1] in (
                "Depends", "Security",
            ):
                target = sub.args[0] if sub.args else keyword(sub, "dependency")
                while isinstance(target, ast.Call):  # Depends(require_permission("users", "delete"))
                    target = target.func
                return (qualname(target, self.aliases) or "" if target is not None else "").lower()
        return None

    def _stmts(self, body: list[ast.stmt], sc: Scope) -> None:
        for stmt in body:
            self._stmt(stmt, sc)

    def _stmt(self, s: ast.stmt, sc: Scope) -> None:
        if isinstance(s, ast.FunctionDef | ast.AsyncFunctionDef):
            self._function(s, sc)
        elif isinstance(s, ast.ClassDef):
            self._class(s, sc)
        elif isinstance(s, ast.Assign):
            self._expr(s.value, sc)
            for target in s.targets:
                self._assign(target, s.value, sc)
                sc.bind(target, s.value, s.lineno)
        elif isinstance(s, ast.AnnAssign):
            if s.value is not None:
                self._expr(s.value, sc)
                self._assign(s.target, s.value, sc)
                sc.bind(s.target, s.value, s.lineno)
        elif isinstance(s, ast.AugAssign):
            self._expr(s.value, sc)
            sc.bind(s.target, s.value, s.lineno, augmented=True)
        elif isinstance(s, ast.For | ast.AsyncFor):
            self._expr(s.iter, sc)
            sc.bind(s.target, s.iter, s.lineno)
            self._stmts(s.body, sc)
            self._stmts(s.orelse, sc)
        elif isinstance(s, ast.If):
            self._expr(s.test, sc)
            inside, after = sc.guard(s.test, s.body, s.orelse)
            scoped = inside is not None and inside not in sc.path_checked
            if scoped:
                sc.path_checked.add(inside)
            self._stmts(s.body, sc)
            if scoped:
                sc.path_checked.discard(inside)
            self._stmts(s.orelse, sc)
            if after is not None and after in sc.normalized:
                sc.path_checked.add(after)
        elif isinstance(s, ast.While):
            self._expr(s.test, sc)
            self._stmts(s.body, sc)
            self._stmts(s.orelse, sc)
        elif isinstance(s, ast.With | ast.AsyncWith):
            for item in s.items:
                self._expr(item.context_expr, sc)
                if item.optional_vars is not None:
                    sc.bind(item.optional_vars, item.context_expr, s.lineno)
            self._stmts(s.body, sc)
        elif isinstance(s, ast.Try | ast.TryStar):
            self._stmts(s.body, sc)
            for handler in s.handlers:
                if handler.name:
                    self._exc.add(handler.name)
                self._stmts(handler.body, sc)
            self._stmts(s.orelse, sc)
            self._stmts(s.finalbody, sc)
        elif isinstance(s, ast.Match):
            self._expr(s.subject, sc)
            for case in s.cases:
                self._stmts(case.body, sc)
        elif isinstance(s, ast.Return):
            if s.value is not None:
                self._expr(s.value, sc)
                self._return(s)
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self._expr(child, sc)

    def _class(self, cls: ast.ClassDef, parent: Scope) -> None:
        for dec in cls.decorator_list:
            self._decorator(dec)
        body_names = {
            t.id for s in cls.body if isinstance(s, ast.Assign) for t in s.targets if isinstance(t, ast.Name)
        }
        bases = " ".join(qualname(b, self.aliases) or "" for b in cls.bases)
        decorated = any(self._is_auth_decorator(d) for d in cls.decorator_list)
        saved = self._class_auth
        self._class_auth = (
            decorated or "permission_classes" in body_names or any(m in bases for m in _AUTH_MIXINS)
        )
        self._stmts(cls.body, self._child_scope(parent))
        self._class_auth = saved

    def _child_scope(self, parent: Scope) -> Scope:
        sc = Scope(self.aliases, parent.consts)
        sc.tainted = dict(parent.tainted)
        sc.dynamic = set(parent.dynamic)
        sc.html = set(parent.html)
        sc.normalized = set(parent.normalized)
        sc.path_checked = set(parent.path_checked)
        return sc

    def _function(self, fn: FunctionNode, parent: Scope) -> None:
        sc = self._child_scope(parent)
        args = fn.args
        for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
            if a is not None:
                sc.tainted.pop(a.arg, None)
                sc.consts.discard(a.arg)
                sc.dynamic.discard(a.arg)
        for dec in fn.decorator_list:
            self._decorator(dec)
        route = route_of(fn, self.aliases)
        if route is not None and route.kind == "decorator":
            typed = set(re.findall(r"<(?:int|float|uuid):(\w+)>", route.path))
            typed |= set(re.findall(r"\{(\w+):(?:int|float|uuid)\}", route.path))
            for a in tainted_params(fn, self.aliases):
                if a.arg not in typed:
                    sc.tainted[a.arg] = Taint(a.lineno, f"parameter {a.arg}")
        saved = (self._route, self._fn, self._exc)
        self._route, self._fn, self._exc = route, fn, set()
        if route is not None:
            self._authz(fn, route)
        self._stmts(fn.body, sc)
        self._route, self._fn, self._exc = saved

    # -- reporting -----------------------------------------------------------------------------
    def _emit(
        self, kind: str, line: int, *, confidence: Confidence = _MED, severity: Severity | None = None,
        detail: str = "", cwe: str | None = None, data: dict[str, Any] | None = None,
        secret: ast.Constant | None = None,
    ) -> None:
        mask = None
        raw_line = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        if secret is not None and secret.lineno == line == secret.end_lineno:
            encoded = raw_line.encode()
            start = len(encoded[: secret.col_offset].decode(errors="ignore"))
            end = len(encoded[: secret.end_col_offset or 0].decode(errors="ignore"))
            mask = (start, end)
        finding = make_finding(
            rule("PY", kind), self.rel_path, line, self.lines, component=Component.BACKEND,
            confidence=confidence, severity=severity, detail=detail, cwe=cwe, data=data, mask=mask,
        )
        ev = finding.evidence[0]
        if secret is not None:
            value = secret.value.decode("latin-1") if isinstance(secret.value, bytes) else str(secret.value)
            if value and ev.snippet and value in ev.snippet:
                ev.snippet = ev.snippet.replace(value, MASK)
        plain = raw_line.strip()
        if len(plain) > SNIPPET_MAX:
            plain = plain[: SNIPPET_MAX - 3] + "..."
        ev.redacted = ev.snippet != plain
        self.findings.append(finding)

    def _sink(
        self, kind: str, call: ast.Call, taint: Taint | None, *, tainted_detail: str, plain_detail: str = "",
        plain: tuple[Severity, Confidence] | None = None, tainted_confidence: Confidence = _HI,
        cwe: str | None = None,
    ) -> None:
        """Report a sink: HIGH with flow data when tainted, the weaker ``plain`` grade otherwise."""
        line = _line(call)
        if taint is not None:
            data = {
                "source": {"line": taint.line, "expr": taint.expr},
                "sink": {"line": line, "call": self._name(call)},
                "flow": [step.split(" = ", 1)[0] for _, step in taint.flow],
            }
            detail = f"{tainted_detail} Source: {taint.expr} (line {taint.line})."
            self._emit(kind, line, confidence=tainted_confidence, severity=Severity.HIGH, detail=detail,
                       data=data, cwe=cwe)
        elif plain is not None:
            self._emit(kind, line, severity=plain[0], confidence=plain[1], detail=plain_detail, cwe=cwe,
                       data={"sink": {"line": line, "call": self._name(call)}})

    def _name(self, call: ast.Call) -> str:
        return qualname(call.func, self.aliases) or unparse(call.func)

    # -- expressions ---------------------------------------------------------------------------
    def _expr(self, node: ast.expr, sc: Scope) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                self._call(sub, sc)
            elif isinstance(sub, ast.Attribute):
                if sub.attr in ("CERT_NONE", "_create_unverified_context", "MODE_ECB"):
                    self._reference(qualname(sub, self.aliases) or sub.attr, sub)
            elif isinstance(sub, ast.Name):
                full = self.aliases.get(sub.id)
                if full in _TLS_REFS:
                    self._reference(full, sub)
            elif isinstance(sub, ast.Compare):
                self._compare(sub)
            elif isinstance(sub, ast.Dict):
                self._dict(sub)
            elif isinstance(sub, ast.NamedExpr):
                sc.bind(sub.target, sub.value, sub.lineno)

    def _reference(self, q: str, node: ast.expr) -> None:
        if q in _TLS_REFS:
            self._emit("TLS-VERIFY", node.lineno, confidence=_HI, detail=f"{q} disables certificate checks.")
        elif q.endswith(".MODE_ECB"):
            self._emit("WEAK-CIPHER", node.lineno, confidence=_HI,
                       detail="ECB mode encrypts equal blocks to equal ciphertext.")

    def _compare(self, node: ast.Compare) -> None:
        if len(node.ops) != 1 or not isinstance(node.ops[0], ast.Eq | ast.NotEq):
            return
        if self._fn is not None and self._fn.name in ("__eq__", "__ne__"):
            return  # value equality of two objects, not a login check
        left, right = node.left, node.comparators[0]
        for side, other in ((left, right), (right, left)):
            if not isinstance(side, ast.Name | ast.Attribute | ast.Subscript):
                continue
            toks = tokens(leaf_name(side) or "")
            if not toks & _PASSWORD_TOKENS:
                continue
            if toks & {"hash", "hashed", "digest", "confirm", "confirmation", "repeat", "again", "length", "len",
                       "field", "min", "max", "type"}:
                continue
            other_toks = tokens(leaf_name(other) or "")
            if other_toks & {"confirm", "confirmation", "repeat", "again"}:
                continue
            if isinstance(other, ast.Constant) and not (isinstance(other.value, str) and other.value):
                continue
            if isinstance(side, ast.Name) and isinstance(other, ast.Name) and other_toks & _PASSWORD_TOKENS and (
                (toks & _PASSWORD_ROLE_NEW and other_toks & _PASSWORD_ROLE_OLD)
                or (toks & _PASSWORD_ROLE_OLD and other_toks & _PASSWORD_ROLE_NEW)
            ):
                return  # "the new password must differ from the current one": two inputs, nothing stored
            self._emit(
                "AUTH-WEAK", node.lineno,
                detail="A password is compared with ==, which implies plaintext storage or a comparison "
                "that is not constant-time.",
                secret=other if isinstance(other, ast.Constant) else None,
            )
            return

    def _dict(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values, strict=True):
            name = const_str(key)
            if name and _is_credential_name(name):
                self._credential(name, value)

    # -- assignments ---------------------------------------------------------------------------
    def _assign(self, target: ast.expr, value: ast.expr, sc: Scope) -> None:
        name = leaf_name(target)
        if not name:
            return
        if _is_credential_name(name):
            self._credential(name, value)
        if name in _WEAK_SETTINGS and is_const(value, False):
            self._emit("AUTH-WEAK", value.lineno, confidence=_HI, detail=f"{name} is set to False.")
        if self.is_settings and self._fn is None and isinstance(target, ast.Name):
            if name == "DEBUG" and is_const(value, True):
                self._emit("DEBUG", value.lineno, confidence=_HI, detail="DEBUG = True in a settings module.")
            elif name == "ALLOWED_HOSTS" and isinstance(value, ast.List | ast.Tuple | ast.Set) and any(
                const_str(e) == "*" for e in value.elts
            ):
                self._emit("DEBUG", value.lineno, confidence=_HI,
                           detail="ALLOWED_HOSTS accepts any Host header ('*').")
        if tokens(name) & _RANDOM_NAME_TOKENS:
            for sub in ast.walk(value):
                if isinstance(sub, ast.Call):
                    q = qualname(sub.func, self.aliases) or ""
                    if q.startswith("random.") and "SystemRandom" not in q and q != "random.seed":
                        self._emit(
                            "WEAK-RANDOM", _line(sub), cwe="CWE-330",
                            detail=f"{q}() is not a cryptographic generator but its result is stored in '{name}'.",
                        )
                        break

    def _credential(self, name: str, value: ast.expr) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str | bytes):
            return
        text = value.value.decode("latin-1") if isinstance(value.value, bytes) else value.value
        if len(text) < 4 or any(c.isspace() for c in text) or _PLACEHOLDER.search(text):
            return
        if text.startswith(("/", "./", "http://", "https://")) and "@" not in text:
            return
        if text.lower() == name.lower() or _LABEL_VALUE.match(text) or id(value) in self._examples:
            return
        if is_dev_only_phrase(text):
            return  # says in words that it is a development default; the secrets scanner checks whether it is in use
        self._emit(
            "HARDCODED-CREDENTIAL", value.lineno, confidence=_MED, secret=value,
            detail=f"'{name}' is assigned a string literal.",
        )

    # -- returns / decorators / handlers -------------------------------------------------------
    def _return(self, s: ast.Return) -> None:
        if self._route is None or s.value is None:
            return
        for sub in ast.walk(s.value):
            if isinstance(sub, ast.Name) and sub.id in self._exc:
                self._emit("INFO-LEAK", s.lineno, detail="Exception text is returned to the client.")
                return
            if isinstance(sub, ast.Call) and qualname(sub.func, self.aliases) in (
                "traceback.format_exc", "traceback.format_exception",
            ):
                self._emit("INFO-LEAK", s.lineno, detail="A stack trace is returned to the client.")
                return

    def _decorator(self, dec: ast.expr) -> None:
        q = qualname(dec.func if isinstance(dec, ast.Call) else dec, self.aliases) or ""
        if q.rsplit(".", 1)[-1] == "csrf_exempt":
            self._emit("AUTH-WEAK", dec.lineno, confidence=_HI, detail="CSRF protection is disabled (csrf_exempt).")

    def _is_auth_decorator(self, dec: ast.expr) -> bool:
        q = (qualname(dec.func if isinstance(dec, ast.Call) else dec, self.aliases) or "").lower()
        return any(word in q for word in _AUTH_DECORATOR)

    def _authz(self, fn: FunctionNode, route: Route) -> None:
        label = f"{route.path} {fn.name}".lower()
        if not any(w in label for w in _AUTHZ_WORDS) or any(w in label for w in _AUTHZ_PUBLIC):
            return
        if self._global_auth or self._class_auth:
            return
        if not fn.decorator_list and any(
            isinstance(sub, ast.Call) and (qualname(sub.func, self.aliases) or "").rsplit(".", 1)[-1] in ("Depends", "Security")
            for sub in ast.walk(fn.args)
        ):
            return  # an undecorated function taking Depends(...) is itself a dependency (e.g. get_current_user), not an endpoint
        for dec in fn.decorator_list:
            if self._is_auth_decorator(dec):
                return
            if isinstance(dec, ast.Call):
                if keyword(dec, "dependencies") is not None:
                    return
                root = dec.func
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in self._guarded_routers:
                    return
        for sub in ast.walk(fn.args):
            if isinstance(sub, ast.Call) and (qualname(sub.func, self.aliases) or "").rsplit(".", 1)[-1] in (
                "Depends", "Security",
            ):
                dep = self._dependency_name(sub) or ""
                if any(word in dep for word in _AUTH_DEPENDENCY):
                    return
            elif isinstance(sub, ast.Name | ast.Attribute):  # actor: Remover, where Remover = Annotated[User, Depends(...)]
                ident = sub.id if isinstance(sub, ast.Name) else sub.attr
                dep = self._dep_aliases.get(ident) if isinstance(sub, ast.Name) else None
                if dep is not None:
                    if any(word in dep for word in _AUTH_DEPENDENCY):
                        return
                elif _is_imported_auth_alias(ident, sub, self.aliases):
                    return
        for stmt in fn.body:
            for sub in ast.walk(stmt):
                ident = sub.id if isinstance(sub, ast.Name) else sub.attr if isinstance(sub, ast.Attribute) else ""
                if not ident:
                    continue
                low = ident.lower()
                if any(word in low for word in _AUTH_BODY):
                    return
                if isinstance(sub, ast.Name) and self.aliases.get(ident) == "flask.session":
                    return
                if isinstance(sub, ast.Attribute) and ident == "user" and isinstance(sub.value, ast.Name) and (
                    sub.value.id in ("request", "g")
                ):
                    return
        self._emit("AUTHZ-MISSING", fn.lineno, severity=Severity.LOW, confidence=_LOW, detail=_AUTHZ_DETAIL)

    # -- calls ---------------------------------------------------------------------------------
    def _call(self, call: ast.Call, sc: Scope) -> None:
        q = qualname(call.func, self.aliases) or ""
        method = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        last = q.rsplit(".", 1)[-1]
        arg0 = call.args[0] if call.args else None
        line = _line(call)

        for kw in call.keywords:
            if kw.arg and _is_credential_name(kw.arg):
                self._credential(kw.arg, kw.value)
            if kw.arg in _WEAK_SETTINGS and is_const(kw.value, False):
                self._emit("AUTH-WEAK", kw.value.lineno, confidence=_HI, detail=f"{kw.arg} is set to False.")

        # SQL injection
        if method in _SQL_METHODS or (last in _SQL_FUNCS and (q == last or "sql" in q.lower() or last == "RawSQL")):
            if last == "text" and "sqlalchemy" not in q:
                candidates: list[ast.expr] = []
            elif method == "extra":
                candidates = [*call.args, *(k.value for k in call.keywords)]
            else:
                candidates = [a for a in (arg0, keyword(call, "sql"), keyword(call, "statement")) if a is not None]
            for cand in candidates:
                taint = sc.taint_of(cand)
                dynamic = sc.is_dynamic_str(cand)
                if taint is not None or dynamic:
                    self._sink(
                        "SQLI", call, taint,
                        tainted_detail="Request data reaches the SQL text without bound parameters.",
                        plain=(Severity.LOW if _is_migration(self.rel_path) else Severity.MEDIUM, _LOW),
                        plain_detail=(
                            "The SQL text is built dynamically in a schema-migration script; no request source was traced "
                            "to it. Migrations normally interpolate identifiers defined in the same file, so check that "
                            "none of the values comes from outside."
                            if _is_migration(self.rel_path)
                            else "The SQL text is built dynamically; no request source was traced to it."
                        ),
                    )
                    break

        # command injection
        if q in _SHELL_FUNCS:
            cmd = arg0 or keyword(call, "cmd") or keyword(call, "command")
            if cmd is not None and not sc.is_safe(cmd):
                self._sink(
                    "CMDI", call, sc.taint_of(cmd), tainted_detail="Request data reaches a shell command.",
                    plain=(Severity.MEDIUM, _LOW),
                    plain_detail="A shell command is built from a non-constant value; no request source was traced.",
                )
        elif q in _SUBPROCESS:
            cmd = arg0 or keyword(call, "args")
            shell = is_const(keyword(call, "shell"), True) or q.endswith("_shell")
            taint = sc.taint_of(cmd) if cmd is not None else None
            if cmd is not None and q.endswith("_exec"):
                taint = sc.taint_of(ast.Tuple(elts=list(call.args)))
            if cmd is not None and shell and not sc.is_safe(cmd):
                self._sink(
                    "CMDI", call, taint, tainted_detail="Request data reaches a command run through the shell.",
                    plain=(Severity.MEDIUM, _LOW),
                    plain_detail="shell=True with a non-constant command; no request source was traced.",
                )
            elif taint is not None:
                # No shell: metacharacters are inert, so this is argument injection (CWE-88), not CWE-78.
                self._emit(
                    "ARG-INJECTION", _line(call), severity=Severity.LOW, confidence=_LOW,
                    detail=f"Request data is passed as a process argument without a shell. Source: {taint.expr} "
                           f"(line {taint.line}).",
                    data={"source": {"line": taint.line, "expr": taint.expr},
                          "sink": {"line": _line(call), "call": self._name(call)},
                          "flow": [step.split(" = ", 1)[0] for _, step in taint.flow]},
                )

        # files
        if q in ("open", "io.open", "codecs.open"):
            path = const_str(arg0)
            mode_node = call.args[1] if len(call.args) > 1 else keyword(call, "mode")
            mode = const_str(mode_node) or ""
            if path and path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and set(mode) & set("wax"):
                self._emit("TEMPFILE", line, detail="A fixed file name in a shared temporary directory is written.")
        if q == "tempfile.mktemp":
            self._emit("TEMPFILE", line, confidence=_HI,
                       detail="tempfile.mktemp returns a name without creating the file (race condition).")
        if q in _PATH_SINKS or q.startswith("shutil."):
            cands = call.args if (q.startswith("shutil.") or "Path" in q or q in ("os.rename", "os.replace")) else (
                call.args[:1]
            )
            named = [k.value for k in call.keywords if k.arg in ("file", "path", "path_or_file", "src", "dst")]
            taint = sc.path_taint_of([*cands, *named])
            if taint is not None:
                self._sink("PATH-TRAVERSAL", call, taint, tainted_confidence=_MED,
                           tainted_detail="Request data is used as a filesystem path.")
        if method == "save" and arg0 is not None:
            taint = sc.taint_of(arg0)
            if taint is not None and (
                sc.taint_of(call.func.value) is not None or "files" in taint.expr.lower()  # type: ignore[union-attr]
            ):
                self._sink("UPLOAD", call, taint, tainted_confidence=_MED,
                           tainted_detail="An upload is stored under a path built from the client-supplied name.")

        # deserialization
        if q in _DESERIALIZERS:
            self._deserialization(call, q, sc)
        elif q in _YAML_LOADS:
            loader = keyword(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
            loader_name = (qualname(loader, self.aliases) or "").rsplit(".", 1)[-1] if loader is not None else ""
            if loader_name not in _SAFE_LOADERS:
                self._deserialization(call, q, sc)

        # dynamic code
        if q in ("eval", "exec", "compile", "builtins.eval", "builtins.exec"):
            if arg0 is not None and not sc.is_safe(arg0):
                self._sink(
                    "EVAL", call, sc.taint_of(arg0), tainted_detail=f"Request data reaches {last}().",
                    plain=(Severity.MEDIUM, _LOW),
                    plain_detail=f"{last}() receives a non-constant value; no request source was traced.",
                )
        elif q in ("__import__", "importlib.import_module") and arg0 is not None:
            self._sink("EVAL", call, sc.taint_of(arg0), tainted_detail="Request data selects the imported module.")

        # crypto
        if q in ("hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512", "hashlib.new"):
            algo = last if q != "hashlib.new" else (const_str(arg0) or "").lower().replace("-", "")
            data_args = call.args if q != "hashlib.new" else call.args[1:]
            hashes_password = any(
                tokens(leaf_name(sub) or "") & _PASSWORD_TOKENS
                for a in data_args for sub in ast.walk(a)
                if isinstance(sub, ast.Name | ast.Attribute | ast.Subscript)
            )
            if hashes_password and algo in ("md5", "sha1", "sha256", "sha512"):
                self._emit("AUTH-WEAK", line,
                           detail=f"A password is hashed with plain {algo}, a fast hash without work factor.")
            elif algo in ("md5", "sha1") and not is_const(keyword(call, "usedforsecurity"), False):
                self._emit("WEAK-HASH", line, detail=f"hashlib {algo} is used.")
        if _WEAK_CIPHER.match(q):
            self._emit("WEAK-CIPHER", line, confidence=_HI, detail=f"{q} is a weak cipher or mode.")

        # TLS
        if is_const(keyword(call, "verify"), False) and (
            q.startswith(("requests.", "httpx.", "urllib3.", "aiohttp.")) or method in _HTTP_VERBS | _HTTP_CLIENTS
        ):
            self._emit("TLS-VERIFY", line, confidence=_HI, detail="verify=False disables certificate checks.")
        if q.endswith("urllib3.disable_warnings"):
            self._emit("TLS-VERIFY", line, detail="TLS warnings are silenced (urllib3.disable_warnings).")

        # debug
        if method == "run" and is_const(keyword(call, "debug"), True) and not q.startswith(("subprocess.", "asyncio.")):
            self._emit("DEBUG", line, confidence=_HI, detail="The application is started with debug=True.")

        # JWT
        if q.endswith("jwt.decode") or q == "jwt.decode":
            self._jwt(call, line)

        # SSRF
        http_q = q.split(".", 1)
        if (http_q[0] in ("requests", "httpx") and len(http_q) == 2 and http_q[1] in _HTTP_VERBS) or q in _URLOPEN:
            url = keyword(call, "url") or (
                call.args[1] if last in ("request", "stream") and len(call.args) > 1 else None
            )
            if url is None and last not in ("request", "stream"):
                url = arg0
            if url is not None:
                self._sink("SSRF", call, sc.taint_of(url), tainted_confidence=_MED,
                           tainted_detail="Request data determines the URL of a server-side request.")

        # XSS
        if last in _XSS_FUNCS and arg0 is not None:
            taint = sc.taint_of(arg0)
            if taint is not None and taint.html_safe:
                taint = None
            elif taint is not None or sc.is_dynamic_str(arg0):
                self._sink(
                    "XSS", call, taint, tainted_detail=f"Request data is passed to {last}() unescaped.",
                    plain=(Severity.MEDIUM, _LOW),
                    plain_detail=f"{last}() receives a formatted string; no request source was traced.",
                )
        if last == "Environment" and "jinja2" in q and is_const(keyword(call, "autoescape"), False):
            self._emit("XSS", line, confidence=_HI, detail="Jinja2 Environment created with autoescape=False.")

    def _deserialization(self, call: ast.Call, q: str, sc: Scope) -> None:
        taint = sc.taint_of(ast.Tuple(elts=list(call.args)))
        self._sink(
            "DESERIALIZATION", call, taint, tainted_detail=f"Request data is deserialized with {q}.",
            plain=(Severity.HIGH, _MED), plain_detail=f"{q} can instantiate arbitrary objects.",
        )

    def _jwt(self, call: ast.Call, line: int) -> None:
        reason = ""
        if is_const(keyword(call, "verify"), False):
            reason = "verify=False"
        options = keyword(call, "options")
        if isinstance(options, ast.Dict):
            for key, value in zip(options.keys, options.values, strict=True):
                if const_str(key) == "verify_signature" and is_const(value, False):
                    reason = "verify_signature is False"
        algorithms = keyword(call, "algorithms") or (call.args[2] if len(call.args) > 2 else None)
        if algorithms is not None and any(
            (const_str(sub) or "").lower() == "none" for sub in ast.walk(algorithms)
        ):
            reason = "the 'none' algorithm is accepted"
        if reason:
            self._emit("JWT-NOVERIFY", line, confidence=_HI, detail=f"jwt.decode: {reason}.")


def _line(call: ast.Call) -> int:
    """Line of the called name (the method name for chained calls spanning several lines)."""
    func = call.func
    return (func.end_lineno or call.lineno) if isinstance(func, ast.Attribute) else call.lineno


def _alias_assignment(node: ast.stmt) -> tuple[str | None, ast.expr | None]:
    """(name, value) of a module-level ``Name = ...`` / ``Name: TypeAlias = ...`` / ``type Name = ...``."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
        return node.targets[0].id, node.value
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return node.target.id, node.value
    type_alias = getattr(ast, "TypeAlias", None)  # ``type Name = ...`` exists from Python 3.12
    if type_alias is not None and isinstance(node, type_alias):
        return node.name.id, node.value
    return None, None


def _is_imported_auth_alias(ident: str, node: ast.expr, aliases: dict[str, str]) -> bool:
    """An imported annotation such as ``AuthDep`` or ``CurrentUser``: a dependency alias defined elsewhere.

    The alias cannot be resolved from this file, so its name decides; request/response models
    (``UserCreate``, ``AuthRequest``) are not dependency aliases.
    """
    imported = isinstance(node, ast.Attribute) or ident in aliases
    if not imported or not (_AUTH_ALIAS_WORD.search(ident) and _AUTH_ALIAS_SHAPE.search(ident)):
        return False
    words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", ident)]
    return not words or words[-1] not in _SCHEMA_SUFFIXES


def _is_credential_name(name: str) -> bool:
    toks = tokens(name)
    if toks & _CRED_EXCLUDE or toks & {"hashed", "hash", "digest"}:
        return False  # a stored hash is not a usable credential
    return bool(toks & _CRED_TOKENS) or any(pair <= toks for pair in _CRED_PAIRS)
