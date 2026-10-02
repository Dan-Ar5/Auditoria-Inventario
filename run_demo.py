from __future__ import annotations

import json
from pathlib import Path

from agente import (
    DataInventoryAgent,
    EnvReader,
    GovernanceLog,
    HITLQueue,
    OllamaReasoner,
    OpenAPIReader,
    PurposeCatalog,
    PIIEngine,
    VendorRegistry,
    build_backend,
    build_evidence_matrix,
    export_csv,
    export_json,
    export_xlsx,
)

BASE_DIR = Path(__file__).resolve().parent
CONFIG_DIR = BASE_DIR / "config"
OUT_DIR = BASE_DIR / "out"

DB_URI = "postgresql://audit@localhost:5432/crm"

SAMPLE_DATA = {
    "transacciones": [
        {"num_tarjeta": "4111111111111111", "cvv": "123", "monto": "150.00"},
        {"num_tarjeta": "5500000000000004", "cvv": "456", "monto": "89.90"},
    ],
    "usuarios": [
        {"nombre": "Juan Perez", "email": "juan.perez@empresa.com", "dni": "12345678", "telefono": "987654321"},
        {"nombre": "Ana Gomez", "email": "ana@empresa.com", "dni": "87654321", "telefono": "912345678"},
    ],
    "datos_facturacion": [
        {"dni": "12345678", "correo_corp": "juan.perez@empresa.com", "num_tarjeta_hash": "4111111111111111"},
    ],
    "logs_acceso": [
        {"username": "admin", "ip_origen": "192.168.1.10"},
    ],
    "perfiles_biometricos": [],
}


def main() -> None:
    OUT_DIR.mkdir(exist_ok=True)
    pii_engine = PIIEngine.from_file(CONFIG_DIR / "pii_rules.json")
    vendors = VendorRegistry.from_file(CONFIG_DIR / "vendors.yaml")
    purpose_catalog = PurposeCatalog.from_file(CONFIG_DIR / "purpose_catalog.json")
    governance = GovernanceLog(OUT_DIR / "governance_log.json")
    hitl = HITLQueue(OUT_DIR / "pending_reviews.json", governance, OUT_DIR / "ropa_final.json")
    reasoner = OllamaReasoner()

    backend = build_backend("mock", vendor_registry=vendors, governance_log=governance, pii_engine=pii_engine)
    agent = DataInventoryAgent(
        mcp_backend=backend,
        hitl_queue=hitl,
        reasoner=reasoner,
        classifier=pii_engine,
        purpose_catalog=purpose_catalog,
        env_reader=EnvReader({
            "SERVICE_NAME": "user-service",
            "SERVICE_PURPOSE": "Gestión de cuentas y autenticación de usuarios",
            "BASE_LEGAL": "Consentimiento",
        }),
        known_activities={"public.logs_acceso"},
    )

    print(f"[i] Ollama disponible: {reasoner.is_available()} (modelo={reasoner.model})")
    print(f"[i] Modo backend: mock | proveedores cargados: {len(vendors.all())}")

    openapi_context = OpenAPIReader(CONFIG_DIR / "billing-service.yaml").read()
    schema = backend.mcp_tool_inspect_schema(DB_URI, "public")
    tables = [table["name"] for table in schema.data["tables"]]

    records = []
    for table in tables:
        context = openapi_context if table == "transacciones" else None
        endpoints = openapi_context.get("endpoints") if table == "transacciones" else None
        records.append(agent.audit_asset(
            asset_name=f"public.{table}",
            table_name=table,
            db_uri=DB_URI,
            service_context=context,
            sample_data=SAMPLE_DATA.get(table),
            external_endpoints=endpoints,
        ))

    export_json(records, OUT_DIR / "ropa_draft.json")
    export_csv(records, OUT_DIR / "ropa_draft.csv")
    try:
        export_xlsx(records, OUT_DIR / "ropa_draft.xlsx")
        xlsx_status = "ropa_draft.xlsx"
    except RuntimeError as exc:
        xlsx_status = f"no disponible ({exc})"

    evidence = build_evidence_matrix(records, backend.call_log, hitl.decisions)
    export_json(evidence, OUT_DIR / "matriz_evidencias.json")

    print(f"\n[entregables] {len(records)} activos auditados")
    print(f"  - ropa_draft.json / ropa_draft.csv / {xlsx_status}")
    print(f"  - matriz_evidencias.json ({len(evidence)} evidencias)")

    print("\n[cola HITL]")
    for item in hitl.list_pending():
        reason = item["record"]["hitl_trigger"]["reason"]
        print(f"  - {item['ticket']}: {item['record']['asset_name']} -> {reason}")

    tickets = [item["ticket"] for item in hitl.list_pending()]
    if tickets:
        hitl.approve(tickets[0], approver="dpo@empresa.com", note="Propósito validado y DPA verificado.")
    if len(tickets) > 1:
        hitl.reject(tickets[-1], approver="dpo@empresa.com", note="Falta base legal; se devuelve al área dueña.")

    approved = hitl.consolidate()
    print(f"\n[gobernanza] {len(approved)} registros aprobados consolidados en ropa_final.json")
    print(json.dumps([r["inventory_id"] for r in approved], indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
