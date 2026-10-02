from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class GovernanceLog:
    """Bitácora de gobernanza persistida en disco."""

    def __init__(self, path: Optional[str | Path] = None) -> None:
        self.path = Path(path) if path else None
        self.entries: List[Dict[str, Any]] = []
        self._load()

    def append(self, record: Dict[str, Any]) -> None:
        self.entries.append(record)
        self._save()

    def _load(self) -> None:
        if self.path and self.path.exists():
            self.entries = json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self) -> None:
        if self.path:
            self.path.write_text(json.dumps(self.entries, indent=2, ensure_ascii=False), encoding="utf-8")


class HITLQueue:
    """Cola persistente de aprobación humana (DPO / auditor líder)."""

    def __init__(
        self,
        path: Optional[str | Path] = None,
        governance: Optional[GovernanceLog] = None,
        ropa_final_path: Optional[str | Path] = None,
    ) -> None:
        self.path = Path(path) if path else None
        self.ropa_final_path = Path(ropa_final_path) if ropa_final_path else None
        self.governance = governance or GovernanceLog()
        self.pending: List[Dict[str, Any]] = []
        self.decisions: List[Dict[str, Any]] = []
        self._load()

    def send_for_approval(self, record: Dict[str, Any]) -> str:
        ticket = f"HITL-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{len(self.pending) + 1:03d}"
        self.pending.append({
            "ticket": ticket,
            "record": record,
            "status": "PENDIENTE_APROBACION_DPO",
            "created_at": _now(),
            "decision": None,
        })
        self._save()
        return ticket

    def _find(self, ticket: str) -> Optional[Dict[str, Any]]:
        for item in self.pending:
            if item["ticket"] == ticket:
                return item
        return None

    def approve(self, ticket: str, approver: str, note: str = "") -> bool:
        return self._decide(ticket, approver, "APROBADO", note)

    def reject(self, ticket: str, approver: str, note: str = "") -> bool:
        return self._decide(ticket, approver, "RECHAZADO", note)

    def _decide(self, ticket: str, approver: str, status: str, note: str) -> bool:
        item = self._find(ticket)
        if item is None or item["status"] != "PENDIENTE_APROBACION_DPO":
            return False
        decision = {"status": status, "approver": approver, "note": note, "decided_at": _now()}
        item["status"] = status
        item["decision"] = decision
        item["record"]["audit_controls"]["A.1.2.9_ropa_status"] = status
        self.decisions.append({"ticket": ticket, **decision})
        self._save()
        return True

    def list_pending(self) -> List[Dict[str, Any]]:
        return [item for item in self.pending if item["status"] == "PENDIENTE_APROBACION_DPO"]

    def consolidate(self) -> List[Dict[str, Any]]:
        approved = [item["record"] for item in self.pending if item["status"] == "APROBADO"]
        for record in approved:
            self.governance.append(record)
        if self.ropa_final_path:
            self.ropa_final_path.write_text(json.dumps(approved, indent=2, ensure_ascii=False), encoding="utf-8")
        return approved

    def _load(self) -> None:
        if self.path and self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.pending = data.get("pending", [])
            self.decisions = data.get("decisions", [])

    def _save(self) -> None:
        if self.path:
            payload = {"pending": self.pending, "decisions": self.decisions}
            self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
