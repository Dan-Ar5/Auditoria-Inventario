from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List

ROPA_COLUMNS = [
    "inventory_id",
    "asset_name",
    "pii_fields",
    "pii_categories",
    "max_sensitivity",
    "A.1.2.2_purpose",
    "A.1.2.2_base_legal",
    "A.1.2.9_ropa_status",
    "A.1.5.4_transfer_destination",
    "A.1.5.4_country",
    "dpa_on_file",
    "hitl_requires_signoff",
    "observaciones",
    "consentimiento",
    "scan_date",
]

SENSITIVITY_RANK = {"Baja": 1, "Media": 2, "Alta": 3, "Crítica": 4}


def _max_sensitivity(items: Iterable[Dict[str, Any]]) -> str:
    ranked = sorted(items, key=lambda item: SENSITIVITY_RANK.get(item.get("sensitivity", "Baja"), 0))
    return ranked[-1]["sensitivity"] if ranked else "N/A"


def rows_from_records(records: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for record in records:
        controls = record.get("audit_controls", {})
        transfers = record.get("third_party_transfers", [])
        pii = record.get("pii_detected", [])
        primary = transfers[0] if transfers else {}
        rows.append({
            "inventory_id": record.get("inventory_id"),
            "asset_name": record.get("asset_name"),
            "pii_fields": "; ".join(item["field"] for item in pii),
            "pii_categories": "; ".join(sorted({item["category"] for item in pii})),
            "max_sensitivity": _max_sensitivity(pii),
            "A.1.2.2_purpose": controls.get("A.1.2.2_purpose"),
            "A.1.2.2_base_legal": controls.get("A.1.2.2_base_legal"),
            "A.1.2.9_ropa_status": controls.get("A.1.2.9_ropa_status"),
            "A.1.5.4_transfer_destination": primary.get("destination", "N/A"),
            "A.1.5.4_country": primary.get("country", "N/A"),
            "dpa_on_file": primary.get("dpa_on_file", None),
            "hitl_requires_signoff": record.get("hitl_trigger", {}).get("requires_dpo_signoff"),
            "observaciones": "; ".join(f["codigo"] for f in record.get("findings", [])),
            "consentimiento": (record.get("consent_check") or {}).get("estado", "N/A"),
            "scan_date": record.get("generated_at"),
        })
    return rows


def export_json(records: Iterable[Dict[str, Any]], path: str | Path) -> Path:
    target = Path(path)
    target.write_text(json.dumps(list(records), indent=2, ensure_ascii=False), encoding="utf-8")
    return target


def export_csv(records: Iterable[Dict[str, Any]], path: str | Path) -> Path:
    target = Path(path)
    rows = rows_from_records(records)
    with target.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=ROPA_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return target


def export_xlsx(records: Iterable[Dict[str, Any]], path: str | Path) -> Path:
    try:
        from openpyxl import Workbook
    except ImportError as exc:
        raise RuntimeError("openpyxl es requerido para exportar Excel. Instala requirements.txt") from exc
    target = Path(path)
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "RoPA"
    sheet.append(ROPA_COLUMNS)
    records = list(records)
    for row in rows_from_records(records):
        sheet.append([row[column] for column in ROPA_COLUMNS])
    obs = workbook.create_sheet("Observaciones")
    obs.append(["inventory_id", "asset_name", "codigo", "severidad", "control", "detalle", "accion"])
    for record in records:
        for f in record.get("findings", []):
            obs.append([record.get("inventory_id"), record.get("asset_name"), f["codigo"], f["severidad"],
                        f["control"], f["detalle"], f["accion"]])
    tr = workbook.create_sheet("Transferencias")
    tr.append(["inventory_id", "asset_name", "endpoint", "destino", "pais", "dpa_on_file", "contract_id"])
    for record in records:
        for t in record.get("third_party_transfers", []):
            tr.append([record.get("inventory_id"), record.get("asset_name"), t["endpoint"], t["destination"],
                       t["country"], t["dpa_on_file"], t.get("contract_id")])
    workbook.save(target)
    return target


def build_evidence_matrix(
    records: Iterable[Dict[str, Any]],
    call_log: Iterable[Any],
    decisions: Iterable[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    evidence: List[Dict[str, Any]] = []
    for response in call_log:
        payload = response.to_dict() if hasattr(response, "to_dict") else dict(response)
        if payload.get("tool") == "mcp_tool_inspect_schema" and payload.get("ok"):
            data = payload.get("data", {})
            evidence.append({
                "asset_name": f"{data.get('schema')}.*",
                "control": "A.1.2.9",
                "evidence_type": "Consulta information_schema",
                "detail": f"Esquema inspeccionado: {data.get('schema')} en {data.get('db_uri')}",
                "reference": payload.get("tool"),
            })
    for record in records:
        asset = record.get("asset_name")
        for item in record.get("pii_detected", []):
            evidence.append({
                "asset_name": asset,
                "control": "A.1.2.9",
                "evidence_type": "Clasificación PII",
                "detail": f"{item['field']} -> {item['category']} ({item['sensitivity']})",
                "reference": item.get("detection"),
            })
        for transfer in record.get("third_party_transfers", []):
            evidence.append({
                "asset_name": asset,
                "control": "A.1.5.4",
                "evidence_type": "Transferencia a tercero",
                "detail": f"{transfer['endpoint']} -> {transfer['destination']} ({transfer['country']}) DPA={transfer['dpa_on_file']}",
                "reference": transfer.get("contract_id"),
            })
    for record in records:
        for f in record.get("findings", []):
            evidence.append({
                "asset_name": record.get("asset_name"),
                "control": f["control"],
                "evidence_type": f"Observación {f['severidad']}",
                "detail": f"{f['codigo']}: {f['detalle']}",
                "reference": record.get("inventory_id"),
            })
        check = record.get("consent_check") or {}
        if check.get("disponible"):
            evidence.append({
                "asset_name": record.get("asset_name"),
                "control": "A.1.2.4 / A.1.2.5",
                "evidence_type": "Verificación de consentimiento (AGT-CONSENT-01)",
                "detail": f"{check.get('estado')} sobre {check.get('evidencia')}",
                "reference": check.get("audit_id"),
            })
    for decision in decisions:
        evidence.append({
            "asset_name": decision.get("ticket"),
            "control": "HITL",
            "evidence_type": "Decisión DPO",
            "detail": f"{decision.get('status')} por {decision.get('approver')}: {decision.get('note', '')}",
            "reference": decision.get("decided_at"),
        })
    return evidence


def export_case(result: Dict[str, Any], out_dir: str | Path, call_log: Iterable[Any] = (),
                decisions: Iterable[Dict[str, Any]] = ()) -> Dict[str, str]:
    """Todos los entregables de un caso: RoPA (JSON/CSV/Excel), matriz de evidencias y resultado completo."""
    folder = Path(out_dir)
    folder.mkdir(parents=True, exist_ok=True)
    case = result.get("case_id") or "caso"
    records = result["assets"]
    paths = {
        "resultado": export_json([result], folder / f"resultado_{case}.json"),
        "ropa_json": export_json(records, folder / f"ropa_{case}.json"),
        "ropa_csv": export_csv(records, folder / f"ropa_{case}.csv"),
        "matriz": export_json(build_evidence_matrix(records, call_log, decisions), folder / f"matriz_evidencias_{case}.json"),
    }
    try:
        paths["ropa_xlsx"] = export_xlsx(records, folder / f"ropa_{case}.xlsx")
    except RuntimeError:
        pass
    if result.get("procesos"):
        bpmn_dir = folder / "bpmn"
        bpmn_dir.mkdir(exist_ok=True)
        for proc in result["procesos"]:
            (bpmn_dir / f"{proc['id']}.bpmn").write_text(proc["bpmn"], encoding="utf-8")
        paths["bpmn"] = bpmn_dir
    if result.get("riesgos"):
        paths["riesgos"] = export_json([result["riesgos"]], folder / f"matriz_riesgos_{case}.json")
        try:
            paths["riesgos_xlsx"] = export_risks_xlsx(result["riesgos"], folder / f"matriz_riesgos_{case}.xlsx")
        except RuntimeError:
            pass
    return {k: str(v) for k, v in paths.items()}


def export_risks_xlsx(risk: Dict[str, Any], path: str | Path) -> Path:
    """Matriz de riesgos y controles en Excel (hojas Riesgos y Controles)."""
    try:
        from openpyxl import Workbook
    except ImportError as exc:
        raise RuntimeError("openpyxl es requerido para exportar Excel.") from exc
    wb = Workbook()
    ws = wb.active
    ws.title = "Riesgos"
    ws.append(["ID", "Proceso", "Amenaza", "Probabilidad", "Impacto", "Puntaje", "Nivel", "Motivo",
               "Controles existentes", "Controles recomendados", "Puntaje residual", "Nivel residual"])
    for r in risk["riesgos"]:
        ws.append([r["id"], r["proceso"], r["amenaza"], r["probabilidad"], r["impacto"], r["puntaje"], r["nivel"], r["motivo"],
                   "; ".join(r["controles_existentes"]), "; ".join(r["controles_recomendados"]), r["residual_puntaje"], r["residual_nivel"]])
    wc = wb.create_sheet("Controles")
    wc.append(["Control", "Norma", "Estado en la organización", "Amenazas que mitiga"])
    for c in risk["controles"]:
        wc.append([c["nombre"], c["norma"], c.get("estado"), ", ".join(c.get("amenazas", []))])
    target = Path(path)
    wb.save(target)
    return target
