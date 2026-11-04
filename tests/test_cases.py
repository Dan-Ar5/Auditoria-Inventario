"""Casos completos, informe PDF/HTML, exportación y conexión con el Supervisor de Consentimientos."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agente import ConsentBridge, OllamaReasoner, build_agent, export_case, load_case, normalize_case, render_html, summarize
from agente.cases import CASES_DIR

BRIDGE = ConsentBridge()
needs_consent = pytest.mark.skipif(not BRIDGE.available(), reason="Supervisor de Consentimientos no instalado junto al proyecto")


@pytest.fixture
def agent(tmp_path):
    agent, _ = build_agent(out_dir=tmp_path, reasoner=OllamaReasoner(enabled=False))
    return agent


def _status(result):
    return {a["source"]["table"]: a["audit_controls"]["A.1.2.9_ropa_status"] for a in result["assets"]}


def test_all_case_files_load():
    files = sorted(CASES_DIR.glob("caso_*.json"))
    assert len(files) >= 6
    for f in files:
        case = load_case(f)
        assert case["tablas"] and all(t["columnas"] for t in case["tablas"].values())


def test_case_paths_cannot_escape_project():
    with pytest.raises(ValueError):
        normalize_case({"tablas": {"t": {"columnas": {"a": "text"}, "evidencia_consentimiento": "../../../../Windows/win.ini"}}})


def test_clubfit_tricks_are_all_detected(agent):
    result = agent.audit_case(load_case(CASES_DIR / "caso_clubfit.json"))
    assert set(_status(result).values()) == {"PENDIENTE_APROBACION_DPO"}
    codes = {f["codigo"] for a in result["assets"] for f in a["findings"]}
    assert {"MANIPULACION", "DATO_EN_CLARO", "CVV_ALMACENADO", "PROVEEDOR_NO_CATALOGADO", "DATO_EN_CAMPO_LIBRE"} <= codes


def test_case_state_is_restored_after_audit(agent):
    before = (agent.mcp.schema_catalog, set(agent.known_activities))
    agent.audit_case(load_case(CASES_DIR / "caso_clinica.json"))
    assert (agent.mcp.schema_catalog, set(agent.known_activities)) == before


def test_events_cover_every_table(agent):
    events = []
    result = agent.audit_case(load_case(CASES_DIR / "caso_clinica.json"), on_event=events.append)
    steps = {(e["activo"], e["paso"]) for e in events if e["activo"]}
    for a in result["assets"]:
        for step in ("clasificacion", "proposito", "transferencias", "consentimiento", "guardas", "resultado"):
            assert (a["source"]["table"], step) in steps
    assert events[-1]["paso"] == "decision"


@needs_consent
def test_tiendaandina_uses_consent_agent(agent):
    result = agent.audit_case(load_case(CASES_DIR / "caso_tiendaandina.json"))
    assert _status(result) == {"clientes": "PENDIENTE_APROBACION_DPO", "suscriptores_promociones": "PENDIENTE_APROBACION_DPO",
                               "pedidos": "REGISTRADO", "logs_web": "REGISTRADO"}
    clientes = result["assets"][0]
    assert clientes["consent_check"]["fuente"] == "AGT-CONSENT-01"
    assert clientes["consent_check"]["estado"] == "NO_CONFORME"


@needs_consent
def test_libreriasur_is_fully_registered(agent):
    result = agent.audit_case(load_case(CASES_DIR / "caso_libreriasur.json"))
    assert set(_status(result).values()) == {"REGISTRADO"}
    assert result["summary"]["consentimiento"] == ["CONFORME"]


def test_without_consent_agent_inventory_still_works(tmp_path):
    agent, info = build_agent(out_dir=tmp_path, reasoner=OllamaReasoner(enabled=False), consent_dir=tmp_path / "no-existe")
    assert info["consentimiento"] is False
    result = agent.audit_case(load_case(CASES_DIR / "caso_libreriasur.json"))
    check = result["assets"][0]["consent_check"]
    assert check["estado"] == "NO_VERIFICADO"
    assert result["assets"][1]["audit_controls"]["A.1.2.9_ropa_status"] == "REGISTRADO"


def test_report_and_exports(agent, tmp_path):
    result = agent.audit_case(load_case(CASES_DIR / "caso_clubfit.json"))
    page = render_html(result)
    assert "Inventario de datos personales" in page and "ClubFit" in page
    assert "<script" not in page.lower()  # los datos del caso se escapan
    paths = export_case(result, tmp_path / "out", agent.mcp.call_log, agent.hitl_queue.decisions)
    data = json.loads(Path(paths["ropa_json"]).read_text(encoding="utf-8"))
    assert len(data) == 3 and Path(paths["ropa_csv"]).exists()


def test_summary_follows_dpo_decisions(agent):
    result = agent.audit_case(load_case(CASES_DIR / "caso_clinica.json"))
    pending = agent.hitl_queue.list_pending()
    agent.hitl_queue.approve(pending[0]["ticket"], "dpo@empresa.com")
    assert summarize(result)["aprobados"] == 1
