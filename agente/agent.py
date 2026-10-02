from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from .backends import MockMCPBackend
from .classification import PIIEngine
from .config_readers import EnvReader, PurposeCatalog
from .hitl import HITLQueue
from .models import AGENT_ID, MCPResponse
from .reasoner import OllamaReasoner


class DataInventoryAgent:
    """Agente AGT-DATA-INV-01: inventario, clasificación y RoPA de PII."""

    def __init__(
        self,
        mcp_backend: MockMCPBackend,
        hitl_queue: HITLQueue,
        reasoner: Optional[OllamaReasoner] = None,
        classifier: Optional[PIIEngine] = None,
        purpose_catalog: Optional[PurposeCatalog] = None,
        env_reader: Optional[EnvReader] = None,
        known_activities: Optional[Iterable[str]] = None,
    ) -> None:
        self.mcp = mcp_backend
        self.hitl_queue = hitl_queue
        self.reasoner = reasoner or OllamaReasoner()
        self.classifier = classifier or PIIEngine()
        self.purpose_catalog = purpose_catalog
        self.env_reader = env_reader
        self.known_activities = set(known_activities or [])

    def audit_asset(
        self,
        asset_name: str,
        table_name: str,
        db_uri: str = "postgresql://audit@localhost:5432/crm",
        target_schema: str = "public",
        service_context: Optional[Dict[str, Any]] = None,
        sample_data: Optional[List[Dict[str, Any]]] = None,
        external_endpoints: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        context = self._resolve_context(table_name, service_context)
        schema = self.mcp.mcp_tool_inspect_schema(db_uri, target_schema)
        columns = self._find_columns(schema, table_name)

        pii_detected = self.classifier.classify_columns(columns)
        if sample_data:
            pii_detected = self._merge_value_hits(pii_detected, sample_data)

        endpoints = external_endpoints if external_endpoints is not None else context.get("endpoints", [])
        transfers = self._map_transfers(endpoints or [])
        purpose = self.reasoner.infer_purpose(asset_name, context)

        record = self._build_ropa_entry(
            asset_name=asset_name,
            table_name=table_name,
            db_uri=db_uri,
            target_schema=target_schema,
            context=context,
            pii_detected=pii_detected,
            transfers=transfers,
            purpose=purpose,
        )

        if record["hitl_trigger"]["requires_dpo_signoff"]:
            record["hitl_trigger"]["ticket"] = self.hitl_queue.send_for_approval(record)
        else:
            self.mcp.mcp_tool_emit_ropa_entry(record)
            record["audit_controls"]["A.1.2.9_ropa_status"] = "REGISTRADO"

        return record

    def audit_schema(
        self,
        db_uri: str,
        target_schema: str,
        service_context: Optional[Dict[str, Any]] = None,
        sample_data_by_table: Optional[Dict[str, List[Dict[str, Any]]]] = None,
        endpoints_by_table: Optional[Dict[str, List[str]]] = None,
    ) -> List[Dict[str, Any]]:
        schema = self.mcp.mcp_tool_inspect_schema(db_uri, target_schema)
        if not schema.ok:
            return []
        sample_data_by_table = sample_data_by_table or {}
        endpoints_by_table = endpoints_by_table or {}
        results: List[Dict[str, Any]] = []
        for table in schema.data["tables"]:
            results.append(self.audit_asset(
                asset_name=f"{target_schema}.{table['name']}",
                table_name=table["name"],
                db_uri=db_uri,
                target_schema=target_schema,
                service_context=service_context,
                sample_data=sample_data_by_table.get(table["name"]),
                external_endpoints=endpoints_by_table.get(table["name"]),
            ))
        return results

    def _resolve_context(self, table_name: str, service_context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        context = dict(service_context or {})
        if self.purpose_catalog and not context.get("purpose_declared"):
            match = self.purpose_catalog.lookup(table_name)
            if match:
                context.update(match)
        if self.env_reader and not context.get("purpose_declared"):
            env_context = self.env_reader.read()
            if env_context.get("purpose_declared"):
                context.update(env_context)
            elif env_context.get("endpoints") and not context.get("endpoints"):
                context["endpoints"] = env_context["endpoints"]
        return context

    def _find_columns(self, schema: MCPResponse, table_name: str) -> List[Dict[str, str]]:
        if not schema.ok:
            return []
        for table in schema.data["tables"]:
            if table["name"] == table_name:
                return table.get("columns", [])
        return []

    def _merge_value_hits(self, detected: List[Dict[str, Any]], sample_data: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        scan = self.mcp.mcp_tool_scan_pii_patterns(sample_data)
        known_fields = {item["field"].lower() for item in detected}
        if scan.ok:
            for hit in scan.data:
                if hit["column"].lower() not in known_fields:
                    detected.append({
                        "field": hit["column"],
                        "category": hit["match_type"],
                        "sensitivity": "Alta",
                        "pii_class": "PII Básico",
                        "detection": "regex_valor",
                    })
                    known_fields.add(hit["column"].lower())
        return detected

    def _map_transfers(self, endpoints: List[str]) -> List[Dict[str, Any]]:
        transfers: List[Dict[str, Any]] = []
        for endpoint in endpoints:
            vendor = self.mcp.resolve_vendor(endpoint)
            if vendor:
                transfers.append({
                    "endpoint": endpoint,
                    "destination": vendor.get("name"),
                    "country": vendor.get("country", "Desconocido"),
                    "dpa_on_file": vendor.get("dpa_on_file", False),
                    "contract_id": vendor.get("contract_id"),
                })
            else:
                transfers.append({
                    "endpoint": endpoint,
                    "destination": "Proveedor no catalogado",
                    "country": "Desconocido",
                    "dpa_on_file": False,
                    "contract_id": None,
                })
        return transfers

    def _build_ropa_entry(
        self,
        asset_name: str,
        table_name: str,
        db_uri: str,
        target_schema: str,
        context: Dict[str, Any],
        pii_detected: List[Dict[str, Any]],
        transfers: List[Dict[str, Any]],
        purpose: Dict[str, Any],
    ) -> Dict[str, Any]:
        activity_key = f"{target_schema}.{table_name}"
        previously_catalogued = activity_key in self.known_activities
        transfer_detected = len(transfers) > 0
        has_critical = any(item["sensitivity"] == "Crítica" for item in pii_detected)
        missing_dpa = any(not t["dpa_on_file"] for t in transfers)

        reasons: List[str] = []
        if not previously_catalogued:
            reasons.append("Actividad de tratamiento no registrada previamente en el RoPA base.")
        if purpose.get("ambiguous"):
            reasons.append("Propósito de tratamiento ambiguo o no declarado (Control A.1.2.2).")
        if transfer_detected and missing_dpa:
            reasons.append("Transferencia a tercero sin acuerdo de tratamiento de datos (DPA) vigente.")
        if has_critical and not previously_catalogued:
            reasons.append("Datos de sensibilidad Crítica detectados en activo no catalogado.")

        requires_hitl = len(reasons) > 0
        return {
            "inventory_id": self._inventory_id(target_schema, table_name),
            "agent_id": AGENT_ID,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "asset_name": asset_name,
            "source": {"db_uri": db_uri, "schema": target_schema, "table": table_name},
            "audit_controls": {
                "A.1.2.2_purpose": purpose.get("purpose"),
                "A.1.2.2_base_legal": purpose.get("base_legal"),
                "A.1.2.2_confidence": purpose.get("confidence"),
                "A.1.2.2_source": context.get("purpose_source", "desconocido"),
                "A.1.2.9_ropa_status": "PENDIENTE_APROBACION_DPO" if requires_hitl else "REGISTRADO",
                "A.1.5.4_transfer_detected": transfer_detected,
            },
            "pii_detected": pii_detected,
            "third_party_transfers": transfers,
            "hitl_trigger": {
                "requires_dpo_signoff": requires_hitl,
                "reason": " ".join(reasons) if reasons else "Sin observaciones: actividad catalogada y propósito declarado.",
            },
            "llm_reasoning": purpose.get("reasoning"),
        }

    @staticmethod
    def _inventory_id(schema: str, table: str) -> str:
        digest = re.sub(r"[^a-z0-9]", "", table.lower())[:6].upper() or "ASSET"
        stamp = datetime.now(timezone.utc).strftime("%Y")
        return f"INV-{stamp}-{schema.upper()[:2]}-{digest}"
