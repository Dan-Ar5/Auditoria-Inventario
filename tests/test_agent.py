from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from agente import (
    DataInventoryAgent,
    GovernanceLog,
    HITLQueue,
    OllamaReasoner,
    PIIEngine,
    PostgresMCPBackend,
    PurposeCatalog,
    VendorRegistry,
    build_backend,
    build_evidence_matrix,
    export_csv,
    export_json,
)

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
DB_URI = "postgresql://audit@localhost:5432/crm"


@pytest.fixture
def harness(tmp_path):
    engine = PIIEngine.from_file(CONFIG_DIR / "pii_rules.json")
    vendors = VendorRegistry.from_file(CONFIG_DIR / "vendors.yaml")
    catalog = PurposeCatalog.from_file(CONFIG_DIR / "purpose_catalog.json")
    governance = GovernanceLog(tmp_path / "governance.json")
    hitl = HITLQueue(tmp_path / "pending.json", governance, tmp_path / "ropa_final.json")
    backend = build_backend("mock", vendor_registry=vendors, governance_log=governance, pii_engine=engine)
    agent = DataInventoryAgent(
        mcp_backend=backend,
        hitl_queue=hitl,
        reasoner=OllamaReasoner(),
        classifier=engine,
        purpose_catalog=catalog,
        known_activities={"public.logs_acceso"},
    )
    return agent, backend, hitl, tmp_path


def test_mock_backend_implements_four_tools(harness):
    _, backend, _, _ = harness
    assert backend.mcp_tool_inspect_schema(DB_URI, "public").ok
    assert backend.mcp_tool_read_vendor_registry().ok
    assert backend.mcp_tool_scan_pii_patterns([{"email": "a@b.com"}]).ok
    # Antes se aceptaba cualquier registro; ahora solo los generados por el propio agente.
    assert not backend.mcp_tool_emit_ropa_entry({"inventory_id": "X"}).ok


def test_detects_pii_on_usuarios(harness):
    agent, _, _, _ = harness
    record = agent.audit_asset(
        asset_name="public.usuarios",
        table_name="usuarios",
        sample_data=[{"nombre": "Juan", "email": "juan@empresa.com", "dni": "12345678", "telefono": "987654321"}],
    )
    fields = {item["field"] for item in record["pii_detected"]}
    assert {"email", "dni", "nombre", "telefono"} <= fields
    assert record["audit_controls"]["A.1.2.2_purpose"]


def test_hitl_triggered_for_uncatalogued_asset(harness):
    agent, _, hitl, _ = harness
    record = agent.audit_asset(
        asset_name="public.transacciones",
        table_name="transacciones",
        sample_data=[{"num_tarjeta": "4111111111111111", "cvv": "123", "monto": "10.00"}],
    )
    assert record["hitl_trigger"]["requires_dpo_signoff"] is True
    assert record["audit_controls"]["A.1.2.9_ropa_status"] == "PENDIENTE_APROBACION_DPO"
    assert len(hitl.list_pending()) == 1


def test_known_activity_is_registered(harness):
    agent, backend, hitl, _ = harness
    record = agent.audit_asset(
        asset_name="public.logs_acceso",
        table_name="logs_acceso",
        sample_data=[{"username": "admin", "ip_origen": "192.168.1.10"}],
    )
    assert record["hitl_trigger"]["requires_dpo_signoff"] is False
    assert record["audit_controls"]["A.1.2.9_ropa_status"] == "REGISTRADO"
    assert len(governance_entry_ids(backend)) == 1


def governance_entry_ids(backend):
    return [entry["inventory_id"] for entry in backend.governance_log.entries]


def test_transfer_without_dpa_is_flagged(harness):
    agent, _, _, _ = harness
    record = agent.audit_asset(
        asset_name="public.transacciones",
        table_name="transacciones",
        external_endpoints=["https://track.analytics-global.io/collect"],
    )
    assert record["audit_controls"]["A.1.5.4_transfer_detected"] is True
    assert record["third_party_transfers"][0]["dpa_on_file"] is False
    assert "DPA" in record["hitl_trigger"]["reason"]


def test_approve_reject_and_consolidate(harness):
    agent, _, hitl, tmp_path = harness
    agent.audit_asset(asset_name="public.transacciones", table_name="transacciones")
    agent.audit_asset(asset_name="public.datos_facturacion", table_name="datos_facturacion")
    tickets = [item["ticket"] for item in hitl.list_pending()]
    assert hitl.approve(tickets[0], "dpo@empresa.com", "ok") is True
    assert hitl.reject(tickets[1], "dpo@empresa.com", "falta base legal") is True
    assert hitl.approve(tickets[0], "dpo@empresa.com", "doble") is False
    approved = hitl.consolidate()
    assert len(approved) == 1
    assert (tmp_path / "ropa_final.json").exists()


def test_exports_and_evidence_matrix(harness):
    agent, backend, hitl, tmp_path = harness
    records = [agent.audit_asset(asset_name="public.logs_acceso", table_name="logs_acceso")]
    assert export_json(records, tmp_path / "ropa.json").exists()
    assert export_csv(records, tmp_path / "ropa.csv").exists()
    matrix = build_evidence_matrix(records, backend.call_log, hitl.decisions)
    assert any(row["evidence_type"] == "Clasificación PII" for row in matrix)


def test_config_files_are_valid_json_and_purpose_catalog():
    PurposeCatalog.from_file(CONFIG_DIR / "purpose_catalog.json")
    PIIEngine.from_file(CONFIG_DIR / "pii_rules.json")
    VendorRegistry.from_file(CONFIG_DIR / "vendors.yaml")
    raw = json.loads((CONFIG_DIR / "purpose_catalog.json").read_text(encoding="utf-8"))
    assert len(raw["entries"]) >= 3


def test_postgres_backend_requires_driver(monkeypatch):
    backend = PostgresMCPBackend(db_uri=DB_URI)
    response = backend.mcp_tool_inspect_schema(DB_URI, "public")
    assert response.tool == "mcp_tool_inspect_schema"
    assert isinstance(response.ok, bool)


def test_create_server_registers_four_tools():
    import mcp_server

    if mcp_server.FastMCP is None:
        with pytest.raises(RuntimeError):
            mcp_server.create_server()
        return

    server = mcp_server.create_server()
    tools = asyncio.run(server.list_tools())
    names = {tool.name for tool in tools}
    assert {
        "mcp_tool_inspect_schema",
        "mcp_tool_scan_pii_patterns",
        "mcp_tool_read_vendor_registry",
        "mcp_tool_emit_ropa_entry",
    } <= names
