from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

from agente.backends import build_backend
from agente.classification import PIIEngine
from agente.config_readers import VendorRegistry
from agente.hitl import GovernanceLog

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover
    FastMCP = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parent
CONFIG_DIR = BASE_DIR / "config"
OUT_DIR = BASE_DIR / "out"

_BACKEND = None


def _backend():
    global _BACKEND
    if _BACKEND is None:
        engine = PIIEngine.from_file(CONFIG_DIR / "pii_rules.json")
        vendors = VendorRegistry.from_file(CONFIG_DIR / "vendors.yaml")
        governance = GovernanceLog(OUT_DIR / "governance_log.json")
        mode = os.environ.get("MCP_BACKEND_MODE", "mock")
        kwargs: Dict[str, Any] = {"vendor_registry": vendors, "governance_log": governance, "pii_engine": engine}
        if mode == "postgres":
            kwargs["db_uri"] = os.environ.get("AUDIT_DB_URI", "")
        _BACKEND = build_backend(mode, **kwargs)
    return _BACKEND


def mcp_tool_inspect_schema(db_uri: str, target_schema: str) -> Dict[str, Any]:
    """Extrae tablas, columnas y tipos del information_schema (PostgreSQL)."""
    return _backend().mcp_tool_inspect_schema(db_uri, target_schema).to_dict()


def mcp_tool_scan_pii_patterns(sample_data: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Etiqueta PII en muestras de datos mediante regex y heurística."""
    return _backend().mcp_tool_scan_pii_patterns(sample_data).to_dict()


def mcp_tool_read_vendor_registry() -> Dict[str, Any]:
    """Cruza endpoints externos con el catálogo de proveedores y contratos firmados."""
    return _backend().mcp_tool_read_vendor_registry().to_dict()


def mcp_tool_emit_ropa_entry(activity_record: Dict[str, Any]) -> Dict[str, Any]:
    """Envía el borrador de la actividad de tratamiento a la Capa de Gobernanza."""
    return _backend().mcp_tool_emit_ropa_entry(activity_record).to_dict()


def create_server():
    if FastMCP is None:
        raise RuntimeError("El paquete 'mcp' no está instalado. Ejecuta: pip install -r requirements.txt")
    server = FastMCP("data-inventory-mcp")
    server.tool()(mcp_tool_inspect_schema)
    server.tool()(mcp_tool_scan_pii_patterns)
    server.tool()(mcp_tool_read_vendor_registry)
    server.tool()(mcp_tool_emit_ropa_entry)
    return server


def main() -> None:
    create_server().run()


if __name__ == "__main__":
    main()
