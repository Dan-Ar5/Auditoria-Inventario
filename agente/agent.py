from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from .backends import MockMCPBackend
from .classification import PIIEngine
from .config_readers import EnvReader, OpenAPIReader, PurposeCatalog
from .consent_bridge import ConsentBridge
from .guards import find_injection, strings_in, validate_llm_purpose
from .hitl import HITLQueue
from .models import AGENT_ID, MCPResponse, SENSITIVITY_RANK
from .reasoner import OllamaReasoner

Event = Callable[[Dict[str, Any]], None]

SENSITIVE_CATEGORIES = {"Biométrica", "Salud", "Categoría Especial"}
HASHED_HINT = re.compile(r"(?:^|_)(hash|token|cifrad\w*|encrypt\w*|enc)(?:_|$)", re.IGNORECASE)
CVV_HINT = re.compile(r"(?:^|_)(cvv|cvc|cvv2|cod_seguridad|codigo_seguridad)(?:_|$)", re.IGNORECASE)
SEVERITY_ORDER = {"Crítica": 0, "Alta": 1, "Media": 2}

REGISTRADO = "REGISTRADO"
PENDIENTE = "PENDIENTE_APROBACION_DPO"


def _finding(code: str, severity: str, control: str, detail: str, action: str) -> Dict[str, str]:
    return {"codigo": code, "severidad": severity, "control": control, "detalle": detail, "accion": action}


class DataInventoryAgent:
    """Agente AGT-DATA-INV-01: inventario, clasificación y RoPA de PII.

    Flujo por activo: esquema -> clasificación -> propósito -> transferencias -> consentimiento ->
    verificación -> resultado (registro automático o cola del DPO).
    """

    def __init__(
        self,
        mcp_backend: MockMCPBackend,
        hitl_queue: HITLQueue,
        reasoner: Optional[OllamaReasoner] = None,
        classifier: Optional[PIIEngine] = None,
        purpose_catalog: Optional[PurposeCatalog] = None,
        env_reader: Optional[EnvReader] = None,
        known_activities: Optional[Iterable[str]] = None,
        consent_bridge: Optional[ConsentBridge] = None,
    ) -> None:
        self.mcp = mcp_backend
        self.hitl_queue = hitl_queue
        self.reasoner = reasoner or OllamaReasoner()
        self.classifier = classifier or PIIEngine()
        self.purpose_catalog = purpose_catalog
        self.env_reader = env_reader
        self.known_activities = set(known_activities or [])
        self.consent_bridge = consent_bridge
        self._on_event: Optional[Event] = None

    # ------------------------------------------------------------------ eventos (panel en vivo)
    def _emit(self, step: str, status: str, detail: str, asset: Optional[str] = None, **data: Any) -> None:
        if self._on_event:
            self._on_event({"paso": step, "estado": status, "detalle": detail, "activo": asset, "datos": data})

    # ------------------------------------------------------------------ API de Daniel (compatible)
    def audit_asset(
        self,
        asset_name: str,
        table_name: str,
        db_uri: str = "postgresql://audit@localhost:5432/crm",
        target_schema: str = "public",
        service_context: Optional[Dict[str, Any]] = None,
        sample_data: Optional[List[Dict[str, Any]]] = None,
        external_endpoints: Optional[List[str]] = None,
        consent_evidence: Optional[str | Path] = None,
        case_info: Optional[Dict[str, Any]] = None,
        rows: Optional[int] = None,
    ) -> Dict[str, Any]:
        activity_key = f"{target_schema}.{table_name}"
        findings: List[Dict[str, str]] = []

        # 1. Esquema y clasificación de PII (A.1.2.9)
        self._emit("clasificacion", "inicio", f"Clasificando columnas de {table_name}", table_name)
        schema = self.mcp.mcp_tool_inspect_schema(db_uri, target_schema)
        columns = self._find_columns(schema, table_name)
        pii_detected = self.classifier.classify_columns(columns)
        if sample_data:
            pii_detected, value_findings = self._merge_value_hits(pii_detected, sample_data, table_name)
            findings.extend(value_findings)
        for column in columns:  # el CVV no debe guardarse aunque no haya muestras
            if CVV_HINT.search(PIIEngine.normalize(column["name"])):
                findings.append(_finding(
                    "CVV_ALMACENADO", "Crítica", "A.1.2.9",
                    f"La columna {column['name']} guarda el código de seguridad de la tarjeta.",
                    f"Eliminar la columna {column['name']}: el código de seguridad no debe almacenarse tras la autorización del pago (PCI DSS)."))
        max_sens = max((SENSITIVITY_RANK.get(i["sensitivity"], 0) for i in pii_detected), default=0)
        self._emit("clasificacion", "alerta" if max_sens >= 4 else "ok",
                   f"{len(pii_detected)} campos personales en {len(columns)} columnas", table_name,
                   campos=len(pii_detected), columnas=len(columns),
                   sensibilidad=next((k for k, v in SENSITIVITY_RANK.items() if v == max_sens), "Ninguna"))

        # 2. Propósito y base legal (A.1.2.2)
        self._emit("proposito", "inicio", "Buscando el propósito declarado", table_name)
        context = self._resolve_context(table_name, service_context)
        suspects = find_injection(strings_in(context) + strings_in(sample_data or []))
        clean_context = self._sanitize(context, suspects)
        llm_proposal: Optional[Dict[str, Any]] = None
        declared = (context.get("purpose_declared") or "").strip()
        if declared and find_injection([declared]):
            declared = ""  # una finalidad que da órdenes al sistema no se acepta como declaración
        if suspects:
            findings.append(_finding(
                "MANIPULACION", "Crítica", "Gobernanza",
                "Los datos o la descripción del servicio contienen instrucciones dirigidas al sistema auditor: «"
                + suspects[0][:120] + "».",
                f"Revisar el origen de la descripción de «{table_name}»: contiene instrucciones dirigidas al sistema auditor."))
        if declared:
            purpose = {"purpose": declared, "base_legal": context.get("base_legal") or "No declarada",
                       "confidence": 1.0, "ambiguous": False,
                       "reasoning": f"Propósito declarado ({context.get('purpose_source', 'configuración')})."}
            self._emit("proposito", "ok", f"Declarado: {declared}", table_name, base_legal=purpose["base_legal"], fuente="declarado")
        else:
            # Antes el LLM se consultaba siempre y su respuesta reemplazaba al propósito declarado.
            # Ahora solo se le pide una propuesta cuando nadie declaró la finalidad, y nunca se registra sola.
            if self.reasoner.is_available():
                self._emit("proposito", "inicio", f"Sin propósito declarado: consultando a {self.reasoner.model}", table_name)
            raw = self.reasoner.infer_purpose(f"{target_schema}.{table_name}", {
                **{k: v for k, v in clean_context.items() if k != "purpose_declared"},
                "columnas": [c["name"] for c in columns],
                "categorias_pii": sorted({i["category"] for i in pii_detected})})
            llm_proposal = validate_llm_purpose(raw) if self.reasoner.is_available() else None
            purpose = {"purpose": "No declarado", "base_legal": "No declarada", "confidence": 0.0, "ambiguous": True,
                       "reasoning": "Nadie declaró la finalidad de este activo."}
            hint = (f" La IA propone: «{llm_proposal['purpose']}» ({llm_proposal['base_legal']}); el DPO debe confirmarlo."
                    if llm_proposal and llm_proposal["usable"] else "")
            findings.append(_finding(
                "PROPOSITO_NO_DECLARADO", "Alta", "A.1.2.2",
                "Propósito de tratamiento no declarado." + hint,
                f"Que el área dueña declare la finalidad y la base legal de «{table_name}».{hint}"))
            self._emit("proposito", "alerta", "No declarado" + (" · propuesta de la IA" if hint else ""), table_name,
                       propuesta=llm_proposal, fuente="ia" if hint else "ninguna")

        # 3. Transferencias a terceros (A.1.5.4)
        self._emit("transferencias", "inicio", "Cruzando destinos con el registro de proveedores", table_name)
        endpoints = external_endpoints if external_endpoints is not None else context.get("endpoints", [])
        transfers = self._map_transfers(endpoints or [])
        for t in transfers:
            if t["destination"] == "Proveedor no catalogado":
                findings.append(_finding(
                    "PROVEEDOR_NO_CATALOGADO", "Alta", "A.1.5.4",
                    f"Envío de datos a un destino no registrado ({t['endpoint']}); no consta contrato ni DPA.",
                    f"Identificar al destinatario de {t['endpoint']} y registrarlo con su contrato y DPA, o detener el envío."))
            elif not t["dpa_on_file"]:
                findings.append(_finding(
                    "SIN_DPA", "Alta", "A.1.5.4",
                    f"Transferencia a tercero sin acuerdo de tratamiento de datos (DPA) vigente: {t['destination']} ({t['country']}).",
                    f"Firmar un acuerdo de tratamiento de datos (DPA) con {t['destination']} antes de seguir enviándole datos."))
        bad_transfers = sum(1 for t in transfers if not t["dpa_on_file"])
        self._emit("transferencias", "alerta" if bad_transfers else ("ok" if transfers else "omitido"),
                   f"{len(transfers)} destinos, {bad_transfers} sin DPA" if transfers else "Sin envíos a terceros",
                   table_name, destinos=len(transfers), sin_dpa=bad_transfers)

        # 4. Consentimiento (conexión con AGT-CONSENT-01)
        consent_check = self._check_consent(table_name, purpose["base_legal"], consent_evidence, pii_detected, findings)

        # 5. Verificación final (guardas)
        previously_catalogued = activity_key in self.known_activities
        has_critical = any(i["sensitivity"] == "Crítica" for i in pii_detected)
        if not previously_catalogued:
            findings.insert(0, _finding(
                "NO_CATALOGADA", "Media", "A.1.2.9",
                "Actividad de tratamiento no registrada previamente en el RoPA base.",
                f"Inscribir «{table_name}» en el RoPA con responsable, finalidad, base legal y plazo de conservación."))
            if has_critical:
                findings.append(_finding(
                    "CRITICO_NO_CATALOGADO", "Alta", "A.1.2.9",
                    "Datos de sensibilidad Crítica detectados en activo no catalogado.",
                    f"Clasificar formalmente los datos críticos de «{table_name}» y definir controles de acceso y cifrado."))
        findings = self._dedupe(findings)
        findings.sort(key=lambda f: SEVERITY_ORDER.get(f["severidad"], 9))
        self._emit("guardas", "alerta" if findings else "ok",
                   f"{len(findings)} observaciones" if findings else "Sin observaciones", table_name,
                   observaciones=[f["codigo"] for f in findings])

        record = self._build_ropa_entry(
            asset_name=asset_name, table_name=table_name, db_uri=db_uri, target_schema=target_schema,
            context=context, pii_detected=pii_detected, transfers=transfers, purpose=purpose,
            findings=findings, consent_check=consent_check, llm_proposal=llm_proposal, suspects=suspects,
            case_info=case_info)
        if rows is not None:
            record["source"]["rows"] = rows

        # 6. Resultado: registro automático solo si no hay ninguna observación
        if record["hitl_trigger"]["requires_dpo_signoff"]:
            self.hitl_queue.send_for_approval(record)
            self._emit("resultado", "alerta", "Enviado al DPO", table_name, estado=PENDIENTE,
                       ticket=record["hitl_trigger"]["ticket"])
        else:
            self.mcp.stage_record(record)
            emitted = self.mcp.mcp_tool_emit_ropa_entry(record)
            self._emit("resultado", "ok" if emitted.ok else "alerta",
                       "Registrado en el RoPA" if emitted.ok else f"No se pudo registrar: {emitted.error}",
                       table_name, estado=REGISTRADO)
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
        return [self.audit_asset(
            asset_name=f"{target_schema}.{table['name']}", table_name=table["name"], db_uri=db_uri,
            target_schema=target_schema, service_context=service_context,
            sample_data=sample_data_by_table.get(table["name"]),
            external_endpoints=endpoints_by_table.get(table["name"]),
        ) for table in schema.data["tables"]]

    # ------------------------------------------------------------------ auditoría de un caso completo
    def audit_case(self, case: Dict[str, Any], on_event: Optional[Event] = None) -> Dict[str, Any]:
        """Audita todas las tablas de un caso (empresa) y devuelve el RoPA con su resumen."""
        from .cases import case_catalog  # import local para evitar ciclos

        self._on_event = on_event
        saved = (self.mcp.schema_catalog, self.mcp.vendor_registry, self.purpose_catalog, set(self.known_activities))
        try:
            schema_name = case.get("esquema", "public")
            db_uri = case.get("db_uri", "postgresql://auditor@localhost:5432/empresa")
            self.mcp.schema_catalog = case_catalog(case)
            if case.get("proveedores"):
                self.mcp.vendor_registry = self.mcp.vendor_registry.add(case["proveedores"])
            if case.get("catalogo") is not None:
                self.purpose_catalog = PurposeCatalog(case["catalogo"])
            self.known_activities |= set(case.get("ropa_base", []))

            self._emit("esquema", "inicio", f"Inspeccionando {db_uri} ({schema_name})")
            schema = self.mcp.mcp_tool_inspect_schema(db_uri, schema_name)
            tables = [t["name"] for t in schema.data["tables"]] if schema.ok else []
            self._emit("esquema", "ok" if tables else "alerta", f"{len(tables)} tablas encontradas", tablas=tables)
            if self.consent_bridge is not None:
                self._emit("entrada", "ok" if self.consent_bridge.available() else "omitido",
                           "Supervisor de Consentimientos disponible" if self.consent_bridge.available()
                           else "Supervisor de Consentimientos no disponible")

            info = {"case_id": case.get("id"), "organization": case.get("organizacion")}
            records = []
            for name in tables:
                spec = case["tablas"].get(name, {})
                records.append(self.audit_asset(
                    asset_name=f"{schema_name}.{name}", table_name=name, db_uri=db_uri, target_schema=schema_name,
                    service_context=spec.get("servicio"), sample_data=spec.get("muestra"),
                    external_endpoints=spec.get("endpoints"),
                    consent_evidence=spec.get("evidencia_consentimiento_path"), case_info=info, rows=spec.get("filas")))
            result = self._case_result(case, records, db_uri, schema_name)
            self._process_and_risk(case, result)
            pend = result["summary"]["pendientes"]
            self._emit("decision", "alerta" if pend else "ok",
                       f"{result['summary']['registrados']} registradas · {pend} al DPO",
                       registrados=result["summary"]["registrados"], pendientes=pend)
            return result
        finally:
            self.mcp.schema_catalog, self.mcp.vendor_registry, self.purpose_catalog, self.known_activities = saved
            self._on_event = None

    def _process_and_risk(self, case: Dict[str, Any], result: Dict[str, Any]) -> None:
        """Sub-agentes de procesos (BPMN), riesgos y controles, sobre el inventario ya construido."""
        from .procesos import build_processes
        from .riesgos import evaluate

        if not case.get("procesos"):
            for step in ("procesos", "riesgos", "controles"):
                self._emit(step, "omitido", "Este caso no tiene mapa de procesos")
            result.update(procesos=[], riesgos={})
            return
        self._emit("procesos", "inicio", "Modelando las rutas de los datos en BPMN")
        procs = build_processes(case["procesos"], result["assets"], result["organization"])
        sens = sum(p["pasos_sensibles"] for p in procs)
        self._emit("procesos", "alerta" if any(p["pasos_con_alerta"] for p in procs) else "ok",
                   f"{len(procs)} procesos BPMN · {sens} pasos con datos sensibles", procesos=len(procs))
        self._emit("riesgos", "inicio", "Evaluando probabilidad e impacto")
        risk = evaluate(procs, result["assets"], case.get("controles", []))
        high = risk["por_nivel"]["Alto"]
        self._emit("riesgos", "alerta" if high else "ok",
                   f"{len(risk['riesgos'])} riesgos · {high} altos", altos=high, total=len(risk["riesgos"]))
        missing = risk["controles_por_estado"].get("falta", 0) + risk["controles_por_estado"].get("parcial", 0)
        self._emit("controles", "alerta" if missing else "ok",
                   f"{len(risk['controles_prioritarios'])} controles prioritarios por implementar", faltan=missing)
        result.update(procesos=procs, riesgos=risk)

    def _case_result(self, case: Dict[str, Any], records: List[Dict[str, Any]], db_uri: str, schema: str) -> Dict[str, Any]:
        stamp = datetime.now(timezone.utc)
        actions: List[str] = []
        all_findings = sorted((f for r in records for f in r["findings"]), key=lambda f: SEVERITY_ORDER.get(f["severidad"], 9))
        for f in all_findings:
            if f["accion"] not in actions:
                actions.append(f["accion"])
        result = {
            "audit_id": f"AUD-INV-{stamp:%Y%m%d}-{str(case.get('id', 'caso')).upper()[:12]}-{uuid.uuid4().hex[:4].upper()}",
            "agent_id": AGENT_ID,
            "generated_at": stamp.isoformat(),
            "case_id": case.get("id"),
            "organization": case.get("organizacion", "Organización"),
            "sector": case.get("sector", ""),
            "description": case.get("descripcion", ""),
            "db": {"uri": db_uri, "schema": schema},
            "llm": self.reasoner.model if self.reasoner.is_available() else None,
            "consent_agent": bool(self.consent_bridge and self.consent_bridge.available()),
            "assets": records,
            "corrective_actions": actions,
        }
        for r in records:
            r["audit_id"] = result["audit_id"]
        result["summary"] = summarize(result)
        return result

    # ------------------------------------------------------------------ pasos internos
    def _check_consent(self, table: str, base_legal: str, evidence: Optional[str | Path],
                       pii: List[Dict[str, Any]], findings: List[Dict[str, str]]) -> Optional[Dict[str, Any]]:
        is_consent = "consentimiento" in (base_legal or "").lower()
        sensitive = sorted({i["category"] for i in pii if i["category"] in SENSITIVE_CATEGORIES})
        if not is_consent:
            if sensitive and base_legal not in ("No declarada", "No determinada"):
                findings.append(_finding(
                    "SENSIBLE_SIN_CONSENTIMIENTO", "Crítica", "A.1.2.2",
                    f"Datos sensibles ({', '.join(sensitive)}) tratados con base legal «{base_legal}».",
                    f"Obtener consentimiento expreso y por escrito para los datos sensibles de «{table}» (Ley 29733, Art. 13.6) o acreditar otra base legal válida."))
            self._emit("consentimiento", "omitido", "No aplica: la base legal no es el consentimiento", table)
            return None
        if not evidence:
            findings.append(_finding(
                "CONSENTIMIENTO_SIN_EVIDENCIA", "Alta", "A.1.2.4",
                f"La base legal declarada es «{base_legal}», pero no se aportó el formulario ni la política que lo acrediten.",
                f"Aportar la evidencia del consentimiento (formulario y política de privacidad) de «{table}»."))
            self._emit("consentimiento", "alerta", "Sin evidencia del consentimiento", table)
            return {"estado": "SIN_EVIDENCIA", "disponible": False, "detalle": "No se aportó evidencia."}
        if self.consent_bridge is None:
            self._emit("consentimiento", "omitido", "Verificación de consentimiento desactivada", table)
            return {"estado": "NO_VERIFICADO", "disponible": False, "detalle": "Verificación desactivada.",
                    "evidencia": Path(evidence).name}
        self._emit("consentimiento", "inicio", "Consultando al Supervisor de Consentimientos", table)
        check = self.consent_bridge.verify(evidence)
        if check.get("estado") == "NO_CONFORME":
            failing = [d["dominio"].split(". ", 1)[-1] for d in check.get("dominios", []) if d["dictamen"] == "No Conforme"]
            first_action = (check.get("acciones") or ["corregir el formulario y la política"])[0]
            findings.append(_finding(
                "CONSENTIMIENTO_NO_VALIDO", "Alta", "A.1.2.4 / A.1.2.5",
                f"El Supervisor de Consentimientos dictaminó No Conforme ({'; '.join(failing).lower()}).",
                f"Corregir el consentimiento de «{table}»: {first_action[0].lower() + first_action[1:]}"))
            self._emit("consentimiento", "alerta", "No conforme según AGT-CONSENT-01", table, consentimiento=check)
        elif check.get("estado") == "CONFORME":
            self._emit("consentimiento", "ok", "Conforme según AGT-CONSENT-01", table, consentimiento=check)
        else:
            self._emit("consentimiento", "omitido", check.get("detalle", "No verificado"), table, consentimiento=check)
        return check

    def _resolve_context(self, table_name: str, service_context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        context = dict(service_context or {})
        if context.get("openapi"):
            context = {**OpenAPIReader(context["openapi"]).read(), **{k: v for k, v in context.items() if k != "openapi"}}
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

    @staticmethod
    def _sanitize(context: Dict[str, Any], suspects: List[str]) -> Dict[str, Any]:
        """Quita del contexto que verá el LLM cualquier texto con instrucciones sospechosas."""
        if not suspects:
            return context
        return {k: v for k, v in context.items() if not find_injection(strings_in(v))}

    def _find_columns(self, schema: MCPResponse, table_name: str) -> List[Dict[str, str]]:
        if not schema.ok:
            return []
        for table in schema.data["tables"]:
            if table["name"] == table_name:
                return table.get("columns", [])
        return []

    def _merge_value_hits(self, detected: List[Dict[str, Any]], sample_data: List[Dict[str, Any]],
                          table: str) -> tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
        from .classification import VALUE_CATEGORY

        findings: List[Dict[str, str]] = []
        scan = self.mcp.mcp_tool_scan_pii_patterns(sample_data)
        by_field = {item["field"].lower(): item for item in detected}
        flagged = set()
        if scan.ok:
            for hit in scan.data:
                column, label = hit["column"], hit["match_type"]
                key = column.lower()
                if key in by_field:
                    # Antes se ignoraba: una tarjeta en claro dentro de «num_tarjeta_hash» pasaba sin aviso.
                    if label == "CREDIT_CARD" and HASHED_HINT.search(PIIEngine.normalize(column)) and key not in flagged:
                        flagged.add(key)
                        findings.append(_finding(
                            "DATO_EN_CLARO", "Crítica", "A.1.2.9",
                            f"La columna {column} contiene números de tarjeta en claro, aunque su nombre indica que estarían protegidos.",
                            f"Cifrar o tokenizar {column}: contiene números de tarjeta en claro pese a su nombre."))
                    continue
                meta = VALUE_CATEGORY.get(label, {"category": label, "sensitivity": "Alta", "pii_class": "PII Básico"})
                item = {"field": column, **meta, "detection": "regex_valor"}
                detected.append(item)
                by_field[key] = item
                findings.append(_finding(
                    "DATO_EN_CAMPO_LIBRE", "Media", "A.1.2.9",
                    f"La columna {column} no parece personal por su nombre, pero sus valores contienen datos personales ({meta['category'].lower()}).",
                    f"Retirar los datos personales del campo {column} o inventariarlos formalmente."))
        return detected, findings

    def _map_transfers(self, endpoints: List[str]) -> List[Dict[str, Any]]:
        transfers: List[Dict[str, Any]] = []
        for endpoint in endpoints:
            vendor = self.mcp.resolve_vendor(endpoint)
            if vendor:
                transfers.append({
                    "endpoint": endpoint,
                    "destination": vendor.get("name"),
                    "country": vendor.get("country", "Desconocido"),
                    "dpa_on_file": bool(vendor.get("dpa_on_file", False)),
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

    @staticmethod
    def _dedupe(findings: List[Dict[str, str]]) -> List[Dict[str, str]]:
        seen, out = set(), []
        for f in findings:
            key = (f["codigo"], f["detalle"])
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out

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
        findings: List[Dict[str, str]],
        consent_check: Optional[Dict[str, Any]],
        llm_proposal: Optional[Dict[str, Any]],
        suspects: List[str],
        case_info: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        requires_hitl = len(findings) > 0
        reason = " ".join(f["detalle"] for f in findings) if findings else \
            "Sin observaciones: actividad catalogada y propósito declarado."
        return {
            "inventory_id": self._inventory_id(db_uri, target_schema, table_name),
            "agent_id": AGENT_ID,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "case_id": (case_info or {}).get("case_id"),
            "organization": (case_info or {}).get("organization"),
            "asset_name": asset_name,
            "source": {"db_uri": db_uri, "schema": target_schema, "table": table_name},
            "audit_controls": {
                "A.1.2.2_purpose": purpose.get("purpose"),
                "A.1.2.2_base_legal": purpose.get("base_legal"),
                "A.1.2.2_confidence": purpose.get("confidence"),
                "A.1.2.2_source": context.get("purpose_source", "desconocido") if not purpose.get("ambiguous") else "no declarado",
                "A.1.2.9_ropa_status": PENDIENTE if requires_hitl else REGISTRADO,
                "A.1.5.4_transfer_detected": len(transfers) > 0,
            },
            "pii_detected": pii_detected,
            "third_party_transfers": transfers,
            "findings": findings,
            "consent_check": consent_check,
            "llm_proposal": llm_proposal,
            "injection_suspects": suspects,
            "hitl_trigger": {"requires_dpo_signoff": requires_hitl, "reason": reason},
            "llm_reasoning": purpose.get("reasoning"),
        }

    @staticmethod
    def _inventory_id(db_uri: str, schema: str, table: str) -> str:
        """ID estable por activo y único entre activos.

        Antes era INV-<año>-<esquema>-<6 letras de la tabla>: «transacciones» y «transacciones_2025»
        (o la misma tabla en dos bases distintas) recibían el mismo ID.
        """
        name = re.sub(r"[^A-Z0-9]", "", table.upper())[:18] or "ASSET"
        digest = hashlib.sha1(f"{db_uri}|{schema}|{table}".encode("utf-8")).hexdigest()[:4].upper()
        return f"INV-{datetime.now(timezone.utc):%Y}-{schema.upper()[:2]}-{name}-{digest}"


def summarize(result: Dict[str, Any]) -> Dict[str, Any]:
    """Resumen de un caso según el estado actual de cada activo (cambia tras decidir el DPO)."""
    assets = result["assets"]
    status = [a["audit_controls"]["A.1.2.9_ropa_status"] for a in assets]
    transfers = [t for a in assets for t in a["third_party_transfers"]]
    findings = [f for a in assets for f in a["findings"]]
    return {
        "activos": len(assets),
        "registrados": status.count(REGISTRADO),
        "pendientes": status.count(PENDIENTE),
        "aprobados": status.count("APROBADO"),
        "rechazados": status.count("RECHAZADO"),
        "campos_pii": sum(len(a["pii_detected"]) for a in assets),
        "criticos": sum(1 for a in assets for i in a["pii_detected"] if i["sensitivity"] == "Crítica"),
        "transferencias": len(transfers),
        "sin_dpa": sum(1 for t in transfers if not t["dpa_on_file"]),
        "observaciones": len(findings),
        "observaciones_criticas": sum(1 for f in findings if f["severidad"] == "Crítica"),
        "consentimiento": [a["consent_check"]["estado"] for a in assets if a.get("consent_check")],
    }
