from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

PENDIENTE = "PENDIENTE_APROBACION_DPO"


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

    def contains(self, inventory_id: str, generated_at: Optional[str] = None) -> bool:
        return any(e.get("inventory_id") == inventory_id and (generated_at is None or e.get("generated_at") == generated_at)
                   for e in self.entries)

    def _load(self) -> None:
        if self.path and self.path.exists():
            self.entries = json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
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
        # Antes: HITL-<segundos>-<n.º de la cola>. Dos colas abiertas a la vez (panel y servidor MCP)
        # o una cola recargada podían repetir el ticket. Ahora lleva un sufijo aleatorio.
        ticket = f"HITL-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
        record.setdefault("hitl_trigger", {})["ticket"] = ticket
        self.pending.append({
            "ticket": ticket,
            "record": record,
            "status": PENDIENTE,
            "created_at": _now(),
            "decision": None,
            "consolidated": False,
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
        if item is None or item["status"] != PENDIENTE or not str(approver or "").strip():
            return False  # sin responsable identificado no hay decisión válida
        decision = {"status": status, "approver": approver.strip(), "note": note, "decided_at": _now()}
        item["status"] = status
        item["decision"] = decision
        item["record"]["audit_controls"]["A.1.2.9_ropa_status"] = status
        item["record"]["hitl_trigger"]["decision"] = decision
        self.decisions.append({"ticket": ticket, "inventory_id": item["record"].get("inventory_id"), **decision})
        self._save()
        return True

    def list_pending(self) -> List[Dict[str, Any]]:
        return [item for item in self.pending if item["status"] == PENDIENTE]

    def consolidate(self) -> List[Dict[str, Any]]:
        """Pasa los aprobados a la bitácora una sola vez.

        Antes cada llamada volvía a añadir todos los aprobados, así que la bitácora se llenaba de
        duplicados cada vez que el DPO decidía otro ticket.
        """
        approved = [item["record"] for item in self.pending if item["status"] == "APROBADO"]
        for item in self.pending:
            if item["status"] == "APROBADO" and not item.get("consolidated"):
                self.governance.append(item["record"])
                item["consolidated"] = True
        if self.ropa_final_path:
            self.ropa_final_path.parent.mkdir(parents=True, exist_ok=True)
            self.ropa_final_path.write_text(json.dumps(approved, indent=2, ensure_ascii=False), encoding="utf-8")
        self._save()
        return approved

    def _load(self) -> None:
        if self.path and self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            self.pending = data.get("pending", [])
            self.decisions = data.get("decisions", [])

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {"pending": self.pending, "decisions": self.decisions}
            self.path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
