from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

from .classification import PIIEngine
from .config_readers import VendorRegistry
from .hitl import GovernanceLog
from .models import MCPResponse


def _fingerprint(record: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()

SQL_INSPECT_SCHEMA = """
SELECT table_schema, table_name, column_name, data_type
FROM information_schema.columns
WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
  AND table_schema = %s
ORDER BY table_name, ordinal_position;
"""

DEFAULT_SCHEMA_CATALOG: Dict[str, Dict[str, Dict[str, List[Dict[str, str]]]]] = {
    "public": {
        "usuarios": {"columns": [
            {"name": "id", "type": "integer"},
            {"name": "nombre", "type": "character varying(120)"},
            {"name": "email", "type": "character varying(160)"},
            {"name": "dni", "type": "character varying(8)"},
            {"name": "telefono", "type": "character varying(20)"},
            {"name": "password_hash", "type": "character varying(128)"},
        ]},
        "transacciones": {"columns": [
            {"name": "id", "type": "bigint"},
            {"name": "usuario_id", "type": "integer"},
            {"name": "num_tarjeta", "type": "character varying(16)"},
            {"name": "cvv", "type": "character varying(4)"},
            {"name": "monto", "type": "numeric(12,2)"},
            {"name": "moneda", "type": "character varying(3)"},
            {"name": "created_at", "type": "timestamp"},
        ]},
        "logs_acceso": {"columns": [
            {"name": "id", "type": "bigint"},
            {"name": "username", "type": "character varying(60)"},
            {"name": "ip_origen", "type": "inet"},
            {"name": "user_agent", "type": "text"},
        ]},
        "datos_facturacion": {"columns": [
            {"name": "id", "type": "integer"},
            {"name": "dni", "type": "character varying(8)"},
            {"name": "nombres", "type": "character varying(120)"},
            {"name": "correo_corp", "type": "character varying(160)"},
            {"name": "num_tarjeta_hash", "type": "character varying(64)"},
            {"name": "saldo_pendiente", "type": "numeric(12,2)"},
        ]},
        "perfiles_biometricos": {"columns": [
            {"name": "id", "type": "uuid"},
            {"name": "usuario_id", "type": "integer"},
            {"name": "huella_template", "type": "bytea"},
            {"name": "rostro_embedding", "type": "bytea"},
        ]},
    }
}


class MockMCPBackend:
    """Simulador local del bus MCP (modo por defecto, sin BD externa)."""

    def __init__(
        self,
        schema_catalog: Optional[Dict[str, Any]] = None,
        vendor_registry: Optional[VendorRegistry] = None,
        governance_log: Optional[GovernanceLog] = None,
        pii_engine: Optional[PIIEngine] = None,
    ) -> None:
        self.schema_catalog = schema_catalog or DEFAULT_SCHEMA_CATALOG
        self.vendor_registry = vendor_registry or VendorRegistry()
        self.governance_log = governance_log or GovernanceLog()
        self.pii_engine = pii_engine or PIIEngine()
        self.call_log: List[MCPResponse] = []
        self._staged: Dict[str, str] = {}

    def mcp_tool_inspect_schema(self, db_uri: str, target_schema: str) -> MCPResponse:
        catalog = self.schema_catalog.get(target_schema)
        if catalog is None:
            return self._logged(MCPResponse("mcp_tool_inspect_schema", False, None, f"Esquema '{target_schema}' no encontrado en {db_uri}"))
        tables = [{"name": name, "columns": meta.get("columns", [])} for name, meta in catalog.items()]
        return self._logged(MCPResponse("mcp_tool_inspect_schema", True, {"db_uri": db_uri, "schema": target_schema, "tables": tables}))

    def mcp_tool_scan_pii_patterns(self, sample_data: Iterable[Dict[str, Any]]) -> MCPResponse:
        return self._logged(MCPResponse("mcp_tool_scan_pii_patterns", True, self.pii_engine.scan_values(sample_data)))

    def mcp_tool_read_vendor_registry(self) -> MCPResponse:
        return self._logged(MCPResponse("mcp_tool_read_vendor_registry", True, self.vendor_registry.all()))

    def stage_record(self, record: Dict[str, Any]) -> None:
        """El agente marca como emitible un registro que generó él mismo y que no requiere al DPO."""
        self._staged[record["inventory_id"]] = _fingerprint(record)

    def mcp_tool_emit_ropa_entry(self, activity_record: Dict[str, Any]) -> MCPResponse:
        """Envía al RoPA un registro generado por el propio flujo.

        Antes aceptaba cualquier JSON: un cliente MCP podía inscribir una actividad inventada (o una
        que el agente había mandado al DPO) sin aprobación humana. Ahora solo se emite lo que el
        agente preparó, sin cambios y sin alertas pendientes.
        """
        record = activity_record or {}
        inventory_id = str(record.get("inventory_id") or "")
        staged = self._staged.get(inventory_id)
        if staged is None or staged != _fingerprint(record):
            return self._logged(MCPResponse("mcp_tool_emit_ropa_entry", False, None,
                                            "Registro rechazado: solo se emiten actividades generadas por el agente y sin modificar."))
        if record.get("hitl_trigger", {}).get("requires_dpo_signoff"):
            return self._logged(MCPResponse("mcp_tool_emit_ropa_entry", False, None,
                                            "Registro rechazado: la actividad requiere aprobación del DPO."))
        if self.governance_log.contains(inventory_id, record.get("generated_at")):
            return self._logged(MCPResponse("mcp_tool_emit_ropa_entry", True, {"stored": False, "duplicate": True,
                                                                                 "log_size": len(self.governance_log.entries)}))
        self.governance_log.append(record)
        return self._logged(MCPResponse("mcp_tool_emit_ropa_entry", True, {"stored": True, "log_size": len(self.governance_log.entries)}))

    def resolve_vendor(self, destination: str) -> Optional[Dict[str, Any]]:
        return self.vendor_registry.resolve(destination)

    def _logged(self, response: MCPResponse) -> MCPResponse:
        self.call_log.append(response)
        return response


class PostgresMCPBackend(MockMCPBackend):
    """Backend real: consulta information_schema vía psycopg2 y reutiliza la lógica MCP."""

    def __init__(
        self,
        db_uri: str,
        vendor_registry: Optional[VendorRegistry] = None,
        governance_log: Optional[GovernanceLog] = None,
        pii_engine: Optional[PIIEngine] = None,
    ) -> None:
        super().__init__(vendor_registry=vendor_registry, governance_log=governance_log, pii_engine=pii_engine)
        self.db_uri = db_uri

    def mcp_tool_inspect_schema(self, db_uri: str, target_schema: str) -> MCPResponse:
        try:
            import psycopg2
        except ImportError:
            return self._logged(MCPResponse("mcp_tool_inspect_schema", False, None, "psycopg2 no instalado; usa el backend simulado."))
        try:
            with psycopg2.connect(db_uri or self.db_uri) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(SQL_INSPECT_SCHEMA, (target_schema,))
                    rows = cursor.fetchall()
        except Exception as exc:  # noqa: BLE001
            return self._logged(MCPResponse("mcp_tool_inspect_schema", False, None, str(exc)))

        tables: Dict[str, Dict[str, List[Dict[str, str]]]] = {}
        for table_schema, table_name, column_name, data_type in rows:
            table = tables.setdefault(table_name, {"columns": []})
            table["columns"].append({"name": column_name, "type": data_type})
        payload = {
            "db_uri": db_uri or self.db_uri,
            "schema": target_schema,
            "tables": [{"name": name, "columns": meta["columns"]} for name, meta in tables.items()],
        }
        return self._logged(MCPResponse("mcp_tool_inspect_schema", True, payload))


def build_backend(mode: str = "mock", **kwargs: Any) -> MockMCPBackend:
    if mode == "postgres":
        return PostgresMCPBackend(**kwargs)
    return MockMCPBackend(**kwargs)
