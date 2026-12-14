from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, List

from agente.backends import build_backend
from agente.cases import CASES_DIR, list_cases, load_case
from agente.classification import PIIEngine
from agente.config_readers import VendorRegistry
from agente.consent_bridge import ConsentBridge
from agente.factory import build_agent
from agente.hitl import GovernanceLog

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:  # pragma: no cover
    FastMCP = None  # type: ignore[assignment]

BASE_DIR = Path(__file__).resolve().parent
CONFIG_DIR = BASE_DIR / "config"
OUT_DIR = BASE_DIR / "out"

_BACKEND = None
_AGENT = None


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


def _agent():
    global _AGENT
    if _AGENT is None:
        _AGENT, _ = build_agent(out_dir=OUT_DIR / "mcp")
    return _AGENT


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
    """Envía a la Capa de Gobernanza una actividad generada por el agente (rechaza registros externos o alterados)."""
    return _agent().mcp.mcp_tool_emit_ropa_entry(activity_record).to_dict()


def mcp_tool_list_cases() -> Dict[str, Any]:
    """Lista los casos (empresas) disponibles en casos/."""
    return {"tool": "mcp_tool_list_cases", "ok": True,
            "data": [{k: c[k] for k in ("archivo", "id", "organizacion", "sector", "tablas")} for c in list_cases(CASES_DIR)]}


def mcp_tool_audit_case(case_file: str) -> Dict[str, Any]:
    """Audita un caso completo de casos/ (inventario, transferencias, consentimiento) y deja las observaciones al DPO."""
    path = (CASES_DIR / Path(case_file).name).resolve()
    if not path.exists():
        return {"tool": "mcp_tool_audit_case", "ok": False, "data": None, "error": f"No existe {path.name} en casos/."}
    result = _agent().audit_case(load_case(path))
    return {"tool": "mcp_tool_audit_case", "ok": True, "data": result}


def mcp_tool_check_consent(evidence_file: str) -> Dict[str, Any]:
    """Pide al Supervisor de Consentimientos (AGT-CONSENT-01) que revise una evidencia de casos/evidencias/."""
    path = (CASES_DIR / "evidencias" / Path(evidence_file).name).resolve()
    return {"tool": "mcp_tool_check_consent", "ok": path.exists(),
            "data": ConsentBridge(out_dir=OUT_DIR / "mcp" / "consentimiento").verify(path)}


def mcp_tool_ask_pims(case_file: str, question: str) -> Dict[str, Any]:
    """Audita un caso y responde una pregunta sobre su inventario (solo con los hechos encontrados)."""
    from agente.qa import answer
    from agente.agent import summarize

    path = (CASES_DIR / Path(case_file).name).resolve()
    if not path.exists():
        return {"tool": "mcp_tool_ask_pims", "ok": False, "data": None, "error": f"No existe {path.name} en casos/."}
    result = _agent().audit_case(load_case(path))
    result["summary"] = summarize(result)
    return {"tool": "mcp_tool_ask_pims", "ok": True, "data": answer(question, result, _agent().reasoner)}


def mcp_tool_process_map(case_file: str) -> Dict[str, Any]:
    """Procesos de tratamiento del caso en BPMN 2.0 (XML) con los datos personales que toca cada paso."""
    path = (CASES_DIR / Path(case_file).name).resolve()
    if not path.exists():
        return {"tool": "mcp_tool_process_map", "ok": False, "data": None, "error": f"No existe {path.name} en casos/."}
    result = _agent().audit_case(load_case(path))
    return {"tool": "mcp_tool_process_map", "ok": True,
            "data": [{k: v for k, v in proc.items() if k != "svg"} for proc in result.get("procesos", [])]}


def mcp_tool_risk_matrix(case_file: str) -> Dict[str, Any]:
    """Matriz de riesgos (probabilidad × impacto) y controles ISO 27701/27002 recomendados del caso."""
    path = (CASES_DIR / Path(case_file).name).resolve()
    if not path.exists():
        return {"tool": "mcp_tool_risk_matrix", "ok": False, "data": None, "error": f"No existe {path.name} en casos/."}
    result = _agent().audit_case(load_case(path))
    return {"tool": "mcp_tool_risk_matrix", "ok": True, "data": result.get("riesgos", {})}


def create_server():
    if FastMCP is None:
        raise RuntimeError("El paquete 'mcp' no está instalado. Ejecuta: pip install -r requirements.txt")
    server = FastMCP("data-inventory-mcp")
    for tool in (mcp_tool_inspect_schema, mcp_tool_scan_pii_patterns, mcp_tool_read_vendor_registry,
                 mcp_tool_emit_ropa_entry, mcp_tool_list_cases, mcp_tool_audit_case, mcp_tool_check_consent,
                 mcp_tool_ask_pims, mcp_tool_process_map, mcp_tool_risk_matrix):
        server.tool()(tool)
    return server


def main() -> None:
    create_server().run()


if __name__ == "__main__":
    main()
