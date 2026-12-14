"""Agentes de riesgos y de controles.

Riesgos: por cada proceso y amenaza calcula probabilidad (1-5) × impacto (1-5), usando como evidencia
lo que encontró el inventario (sensibilidad, envíos sin DPA, tarjetas en claro, falta de base legal...).
Controles: asigna a cada riesgo los controles del catálogo (ISO/IEC 27701 / 27002), separa los que la
organización ya tiene de los que faltan y calcula el riesgo residual.
"""
from __future__ import annotations

from typing import Any, Dict, List

AMENAZAS = {
    "acceso": "Acceso no autorizado a los datos",
    "divulgacion": "Divulgación o transferencia indebida a terceros",
    "legalidad": "Tratamiento sin base legal o sin consentimiento válido",
    "perdida": "Pérdida, alteración o destrucción de los datos",
}
IMPACTO = {"Crítica": 5, "Alta": 4, "Media": 3, "Baja": 2}
ORDER = ["Baja", "Media", "Alta", "Crítica"]


def nivel(score: int) -> str:
    return "Alto" if score >= 15 else ("Medio" if score >= 7 else "Bajo")


def _proc_evidence(proc: Dict[str, Any], by_table: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    assets = [by_table[t] for t in proc["tablas"] if t in by_table]
    sens = [i["sensitivity"] for a in assets for i in a["pii_detected"]]
    cats = {i["category"] for a in assets for i in a["pii_detected"]}
    codes = {f["codigo"] for a in assets for f in a["findings"]}
    transfers = [t for a in assets for t in a["third_party_transfers"]]
    rows = sum(a["source"].get("rows") or 0 for a in assets)
    return {"assets": assets, "max_sens": max(sens, key=ORDER.index) if sens else None, "cats": cats,
            "codes": codes, "transfers": transfers, "rows": rows}


def _probability(threat: str, ev: Dict[str, Any]) -> tuple[int, List[str]]:
    p, why, codes = 2, [], ev["codes"]
    if threat == "acceso":
        if codes & {"DATO_EN_CLARO", "CVV_ALMACENADO"}:
            p += 2; why.append("datos de tarjeta guardados sin protección")
        if "Credencial de Acceso" in ev["cats"]:
            p += 1; why.append("almacena credenciales")
        if "MANIPULACION" in codes:
            p += 1; why.append("datos manipulados")
    elif threat == "divulgacion":
        if not ev["transfers"]:
            return 1, ["no envía datos a terceros"]
        if codes & {"SIN_DPA", "PROVEEDOR_NO_CATALOGADO"}:
            p += 2; why.append("envío a terceros sin acuerdo (DPA) o a un destino no registrado")
        if any(t["country"] not in ("Perú", "Peru") for t in ev["transfers"]):
            p += 1; why.append("transferencia internacional")
    elif threat == "legalidad":
        if "PROPOSITO_NO_DECLARADO" in codes:
            p += 2; why.append("finalidad no declarada")
        if "SENSIBLE_SIN_CONSENTIMIENTO" in codes:
            p += 2; why.append("datos sensibles sin consentimiento expreso")
        if codes & {"CONSENTIMIENTO_NO_VALIDO", "CONSENTIMIENTO_SIN_EVIDENCIA"}:
            p += 2; why.append("consentimiento no válido o sin evidencia")
        if "NO_CATALOGADA" in codes:
            p += 1; why.append("actividad no inscrita en el RoPA")
        if not why:
            p = 1
    elif threat == "perdida":
        if ev["rows"] >= 50:
            p += 1; why.append("volumen alto de registros")
    return min(p, 5), why or ["sin evidencia agravante"]


def evaluate(processes: List[Dict[str, Any]], assets: List[Dict[str, Any]], controls: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_table = {a["source"]["table"]: a for a in assets}
    risks: List[Dict[str, Any]] = []
    for proc in processes:
        ev = _proc_evidence(proc, by_table)
        if not ev["max_sens"]:
            continue
        impact = IMPACTO[ev["max_sens"]]
        if ev["cats"] & {"Salud", "Biométrica"}:
            impact = 5
        for key, name in AMENAZAS.items():
            p, why = _probability(key, ev)
            if key == "divulgacion" and not ev["transfers"]:
                continue
            relevant = [c for c in controls if key in c.get("amenazas", [])]
            have = [c for c in relevant if c.get("estado") == "implementado"]
            missing = [c for c in relevant if c.get("estado") != "implementado"]
            residual_p = max(1, p - min(2, len(have)))
            score = p * impact
            risks.append({
                "id": f"R-{proc['id']}-{key}", "proceso": proc["nombre"], "proceso_id": proc["id"],
                "amenaza": name, "amenaza_id": key, "probabilidad": p, "impacto": impact,
                "puntaje": score, "nivel": nivel(score), "motivo": "; ".join(why),
                "controles_existentes": [f"{c['norma']} {c['nombre']}" for c in have],
                "controles_recomendados": [f"{c['norma']} {c['nombre']}" + (" (parcial)" if c.get("estado") == "parcial" else "")
                                           for c in missing],
                "residual_probabilidad": residual_p, "residual_puntaje": residual_p * impact,
                "residual_nivel": nivel(residual_p * impact),
                "evidencia": sorted(ev["codes"]),
            })
    risks.sort(key=lambda r: -r["puntaje"])
    heat = [[0] * 5 for _ in range(5)]
    for r in risks:
        heat[r["probabilidad"] - 1][r["impacto"] - 1] += 1
    status = {"implementado": 0, "parcial": 0, "falta": 0}
    for c in controls:
        status[c.get("estado", "falta")] = status.get(c.get("estado", "falta"), 0) + 1
    return {
        "riesgos": risks,
        "mapa_calor": heat,
        "por_nivel": {n: sum(1 for r in risks if r["nivel"] == n) for n in ("Alto", "Medio", "Bajo")},
        "controles": controls,
        "controles_por_estado": status,
        "controles_prioritarios": _priorities(risks, controls),
    }


def _priorities(risks: List[Dict[str, Any]], controls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Controles que faltan, ordenados por la suma de los riesgos que reducirían."""
    out = []
    for c in controls:
        if c.get("estado") == "implementado":
            continue
        hits = [r for r in risks if r["amenaza_id"] in c.get("amenazas", [])]
        if hits:
            # Pesa más un control que resuelve un hallazgo concreto del inventario (p. ej., cifrado ante tarjetas en claro).
            solves = [r for r in hits if set(r.get("evidencia", [])) & set(c.get("hallazgos", []))]
            out.append({"control": f"{c['norma']} {c['nombre']}", "estado": c.get("estado"),
                        "riesgos": len(hits), "peso": sum(r["puntaje"] for r in hits) + 40 * len(solves),
                        "resuelve_hallazgos": sorted({h for r in solves for h in set(r["evidencia"]) & set(c.get("hallazgos", []))}),
                        "procesos": sorted({r["proceso"] for r in (solves or hits)})})
    # Primero los que resuelven hallazgos concretos del inventario; luego el resto, por peso.
    return sorted(out, key=lambda x: (not x["resuelve_hallazgos"], -x["peso"]))[:10]
