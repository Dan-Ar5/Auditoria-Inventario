from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional

AGENT_ID = "AGT-DATA-INV-01"
CONTROLS = ("A.1.2.2", "A.1.2.9", "A.1.5.4")
SENSITIVITY_RANK = {"Baja": 1, "Media": 2, "Alta": 3, "Crítica": 4}


@dataclass
class MCPResponse:
    tool: str
    ok: bool
    data: Any
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {"tool": self.tool, "ok": self.ok, "data": self.data, "error": self.error}
