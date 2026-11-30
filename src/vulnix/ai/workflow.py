"""Workflow state machine and audit trail, persisted in SQLite so a run can be inspected or resumed."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from sqlalchemy import select

from vulnix.core.errors import VulnixError
from vulnix.database import Database, utcnow
from vulnix.database import models as m


class WorkflowState(StrEnum):
    DISCOVERING = "DISCOVERING"
    PLANNING = "PLANNING"
    WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL"
    RUNNING = "RUNNING"
    REVIEWING = "REVIEWING"
    CORRECTING = "CORRECTING"
    COMPLETED = "COMPLETED"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


S = WorkflowState
TERMINAL = {S.COMPLETED, S.PARTIALLY_COMPLETED, S.FAILED, S.CANCELLED}
TRANSITIONS: dict[WorkflowState, set[WorkflowState]] = {
    S.DISCOVERING: {S.PLANNING, S.FAILED, S.CANCELLED},
    S.PLANNING: {S.WAITING_FOR_APPROVAL, S.RUNNING, S.COMPLETED, S.FAILED, S.CANCELLED},
    S.WAITING_FOR_APPROVAL: {S.RUNNING, S.PARTIALLY_COMPLETED, S.CANCELLED},
    S.RUNNING: {S.REVIEWING, S.FAILED, S.CANCELLED},
    S.REVIEWING: {S.CORRECTING, S.COMPLETED, S.PARTIALLY_COMPLETED, S.FAILED, S.CANCELLED},
    S.CORRECTING: {S.REVIEWING, S.FAILED, S.CANCELLED},
    S.COMPLETED: set(), S.PARTIALLY_COMPLETED: set(), S.FAILED: set(), S.CANCELLED: set(),
}


class WorkflowStore:
    """Creates, advances and audits workflows. Every AI action goes through ``event``."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, root: str, request: str | None) -> int:
        with self.db.session() as s:
            row = m.AIWorkflowRow(root=root, request=request, state=S.DISCOVERING.value, data={"pending": [], "done": []},
                                  created_at=utcnow(), updated_at=utcnow())
            s.add(row)
            s.flush()
            s.add(m.AIEventRow(workflow_id=row.id, at=utcnow(), kind="state", detail={"to": S.DISCOVERING.value}))
            return row.id

    def transition(self, workflow_id: int, to: WorkflowState, **detail: Any) -> None:
        with self.db.session() as s:
            row = s.get(m.AIWorkflowRow, workflow_id)
            current = WorkflowState(row.state)
            if to is not current and to not in TRANSITIONS[current]:
                raise VulnixError(f"invalid workflow transition {current.value} -> {to.value}")
            row.state, row.updated_at = to.value, utcnow()
            s.add(m.AIEventRow(workflow_id=workflow_id, at=utcnow(), kind="state", detail={"from": current.value, "to": to.value, **detail}))

    def event(self, workflow_id: int, kind: str, **detail: Any) -> None:
        with self.db.session() as s:
            s.add(m.AIEventRow(workflow_id=workflow_id, at=utcnow(), kind=kind[:32], detail=detail))

    def update(self, workflow_id: int, *, ai_used: bool | None = None, model: str | None = None,
               scan_run_id: int | None = None, **data: Any) -> None:
        with self.db.session() as s:
            row = s.get(m.AIWorkflowRow, workflow_id)
            if ai_used is not None:
                row.ai_used = ai_used
            if model is not None:
                row.model = model
            if scan_run_id is not None:
                row.scan_run_id = scan_run_id
            if data:
                row.data = {**(row.data or {}), **data}
            row.updated_at = utcnow()

    def get(self, workflow_id: int) -> dict[str, Any] | None:
        with self.db.session() as s:
            row = s.get(m.AIWorkflowRow, workflow_id)
            return None if row is None else self._dict(row)

    def latest(self, root: str | None = None) -> dict[str, Any] | None:
        with self.db.session() as s:
            q = select(m.AIWorkflowRow).order_by(m.AIWorkflowRow.id.desc()).limit(1)
            if root is not None:
                q = q.where(m.AIWorkflowRow.root == root)
            row = s.scalar(q)
            return None if row is None else self._dict(row)

    def list(self, limit: int = 10) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.scalars(select(m.AIWorkflowRow).order_by(m.AIWorkflowRow.id.desc()).limit(limit))
            return [self._dict(r, events=False) for r in rows]

    def interrupted(self, root: str) -> dict[str, Any] | None:
        """The most recent workflow for this root if it stopped before producing its final result.

        That covers a process that died mid-run (non-terminal state) and a run aborted by Ctrl-C or a
        crash (CANCELLED / FAILED without a final summary). A run that finished, whatever its
        outcome, wrote a summary and is not interrupted.
        """
        latest = self.latest(root)
        if latest is None or latest["data"].get("summary") is not None:
            return None
        return latest if WorkflowState(latest["state"]) not in (S.COMPLETED, S.PARTIALLY_COMPLETED) else None

    @staticmethod
    def _dict(row: m.AIWorkflowRow, events: bool = True) -> dict[str, Any]:
        out = {"id": row.id, "root": row.root, "request": row.request, "state": row.state, "ai_used": bool(row.ai_used),
               "model": row.model, "scan_run_id": row.scan_run_id, "data": dict(row.data or {}),
               "created_at": row.created_at, "updated_at": row.updated_at}
        if events:
            out["events"] = [{"at": e.at, "kind": e.kind, "detail": dict(e.detail or {})} for e in row.events]
        return out
