"""Logging setup with a redacting filter so secrets cannot leak through log lines."""

from __future__ import annotations

import logging
from pathlib import Path

from vulnix.utils.redact import redact_text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_text(record.getMessage())
            record.args = None
        except Exception:  # noqa: BLE001 - logging must never break a scan...
            # ...but an unredacted line must never be written either: withhold the message instead.
            record.msg, record.args = "[log message withheld: redaction failed]", None
        return True


def setup_logging(verbose: bool = False, quiet: bool = False, audit_file: Path | None = None) -> None:
    level = logging.DEBUG if verbose else (logging.ERROR if quiet else logging.WARNING)
    root = logging.getLogger("vulnix")
    root.handlers.clear()
    root.setLevel(logging.DEBUG)
    root.propagate = False
    console = logging.StreamHandler()
    console.setLevel(level)
    console.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    console.addFilter(RedactingFilter())
    root.addHandler(console)
    if audit_file is not None:
        audit_file.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.FileHandler(audit_file, encoding="utf-8")
        fh.setLevel(logging.INFO)
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
        fh.addFilter(RedactingFilter())
        root.addHandler(fh)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"vulnix.{name}")


def audit(event: str, **fields: object) -> None:
    """Audit trail of security-relevant actions (targets contacted, scope decisions, SSH use)."""
    detail = " ".join(f"{k}={v!r}" for k, v in fields.items())
    logging.getLogger("vulnix.audit").info("%s %s", event, detail)
