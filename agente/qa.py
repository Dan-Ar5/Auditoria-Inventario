"""«Pregúntale al PIMS»: responde preguntas sobre el inventario usando solo los hechos auditados.

1. Se buscan los hechos pertinentes en el resultado del inventario (reglas, sin IA): qué tablas,
   qué datos, finalidades, destinatarios, estado y observaciones.
2. Con esos hechos se arma una respuesta determinista.
3. Si Llama 3 está disponible, redacta la respuesta en lenguaje natural a partir de esos mismos hechos.
   Si su texto menciona cifras que no están en los hechos, se descarta y queda la respuesta determinista.
"""
from __future__ import annotations

import json
import re
import unicodedata
from typing import Any, Dict, List, Optional

from .reasoner import OllamaReasoner

SENSITIVE = {"Salud", "Biométrica", "Categoría Especial"}

QA_PROMPT = """Eres el asistente del PIMS (sistema de gestión de privacidad, ISO/IEC 27701) de la organización.
Responde la PREGUNTA en español, en 2 a 5 oraciones claras, usando SOLO los HECHOS del inventario de datos.
Menciona los nombres de las tablas. No inventes datos, cifras, tablas ni proveedores que no estén en los HECHOS.
Si los HECHOS no alcanzan para responder, dilo."""

QA_SCHEMA = {"type": "object", "properties": {"respuesta": {"type": "string"}}, "required": ["respuesta"]}


def _norm(text: str) -> str:
    text = unicodedata.normalize("NFD", text.lower())
    return "".join(c for c in text if unicodedata.category(c) != "Mn")


def _facts(asset: Dict[str, Any]) -> Dict[str, Any]:
    c = asset["audit_controls"]
    return {
        "tabla": asset["source"]["table"],
        "registros": asset["source"].get("rows"),
        "datos_personales": [f"{i['field']} ({i['category']}, {i['sensitivity']})" for i in asset["pii_detected"]],
        "finalidad": c["A.1.2.2_purpose"],
        "base_legal": c["A.1.2.2_base_legal"],
        "se_envian_a": [f"{t['destination']} ({t['country']}, DPA: {'sí' if t['dpa_on_file'] else 'no'})" for t in asset["third_party_transfers"]],
        "estado": "inscrita en el RoPA" if c["A.1.2.9_ropa_status"] == "REGISTRADO" else
                  ("pendiente del DPO" if c["A.1.2.9_ropa_status"].startswith("PENDIENTE") else c["A.1.2.9_ropa_status"].lower()),
        "observaciones": [f["detalle"] for f in asset["findings"]],
    }


def _cats(asset: Dict[str, Any]) -> set:
    return {i["category"] for i in asset["pii_detected"]}


def _mentioned_tables(q: str, assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    words = set(re.findall(r"[a-z_]{4,}", q))
    alias = {"alumno": "estudiante", "alumnos": "estudiantes", "profesores": "docentes", "profesor": "docente",
             "salud": "topico_salud", "topico": "topico_salud", "biblioteca": "biblioteca_prestamos",
             "admision": "postulantes_admision", "postulantes": "postulantes_admision", "egresados": "bolsa_trabajo_egresados",
             "bolsa": "bolsa_trabajo_egresados", "planilla": "planilla_docentes", "pagos": "pagos_tramites",
             "aula": "usuarios_campus_virtual", "virtual": "usuarios_campus_virtual", "acceso": "control_acceso"}
    keys = {alias.get(w, w) for w in words}
    found = []
    for a in assets:
        name = a["source"]["table"]
        parts = set(name.split("_")) | {name}
        if keys & parts or any(k.rstrip("s") in parts or k + "s" in parts for k in keys):
            found.append(a)
    return found


def retrieve(question: str, result: Dict[str, Any]) -> Dict[str, Any]:
    """Elige los hechos pertinentes y arma una respuesta determinista."""
    q = _norm(question)
    assets = result["assets"]
    org = result.get("organization", "la organización")
    s = result.get("summary", {})
    named = _mentioned_tables(q, assets)
    pick: List[Dict[str, Any]] = []
    lines: List[str] = []

    def table_list(items):
        return ", ".join(a["source"]["table"] for a in items) or "ninguna"

    if re.search(r"sensib|salud|biometr|huella|discapac|especial", q):
        pick = [a for a in assets if _cats(a) & SENSITIVE]
        for a in pick:
            cats = ", ".join(sorted(_cats(a) & SENSITIVE)).lower()
            campos = ", ".join(i["field"] for i in a["pii_detected"] if i["category"] in SENSITIVE)
            lines.append(f"{a['source']['table']}: datos de {cats} ({campos}); base legal: {a['audit_controls']['A.1.2.2_base_legal']}.")
        lines.insert(0, f"{org} tiene datos sensibles en {len(pick)} tablas.")
    elif re.search(r"\bdpa\b|contrato|sin acuerdo", q):
        pick = [a for a in assets if any(not t["dpa_on_file"] for t in a["third_party_transfers"])]
        lines.append(f"Envíos sin acuerdo de tratamiento (DPA): {len(pick)} tablas.")
        for a in pick:
            for t in a["third_party_transfers"]:
                if not t["dpa_on_file"]:
                    lines.append(f"{a['source']['table']} → {t['destination']} ({t['country']}).")
    elif re.search(r"tercer|envi|proveedor|transfi|compart|destinat|quien", q):
        pick = [a for a in (named or assets) if a["third_party_transfers"]]
        lines.append(f"Se envían datos personales a terceros desde {len(pick)} tabla{'s' if len(pick) != 1 else ''}.")
        for a in pick:
            dests = "; ".join(f"{t['destination']} ({t['country']}, DPA {'sí' if t['dpa_on_file'] else 'no'})" for t in a["third_party_transfers"])
            lines.append(f"{a['source']['table']} → {dests}.")
    elif re.search(r"consentimiento", q):
        pick = [a for a in assets if "consentimiento" in (a["audit_controls"]["A.1.2.2_base_legal"] or "").lower()]
        for a in pick:
            chk = a.get("consent_check") or {}
            est = {"NO_CONFORME": "no válido según el Supervisor de Consentimientos", "CONFORME": "válido según el Supervisor de Consentimientos"}.get(chk.get("estado"), "no verificado")
            lines.append(f"{a['source']['table']}: se basa en el consentimiento, que es {est}.")
        lines.insert(0, f"Actividades basadas en el consentimiento: {len(pick)}.")
    elif re.search(r"\bdpo\b|pendient|problem|observ|riesgo|corregir|revisar|incumpl|hallazgo", q):
        pick = [a for a in assets if a["findings"]]
        lines.append(f"El DPO debe revisar {len(pick)} tablas: {table_list(pick)}.")
        for a in pick:
            lines.append(f"{a['source']['table']}: {a['findings'][0]['detalle']}")
    elif re.search(r"inscrit|registrad|en orden|ropa|aprobad", q) and not named:
        pick = [a for a in assets if a["audit_controls"]["A.1.2.9_ropa_status"] in ("REGISTRADO", "APROBADO")]
        lines.append(f"Están inscritas en el RoPA {len(pick)} tablas: {table_list(pick)}.")
    elif re.search(r"tarjeta|financ|banc|sueldo|cuenta", q):
        pick = [a for a in assets if "Financiera" in _cats(a)]
        for a in pick:
            campos = ", ".join(i["field"] for i in a["pii_detected"] if i["category"] == "Financiera")
            lines.append(f"{a['source']['table']}: {campos}.")
        lines.insert(0, f"Datos financieros en {len(pick)} tablas.")
    elif named:
        pick = named
        for a in named:
            f = _facts(a)
            lines.append(f"{f['tabla']} ({f['registros']} registros): guarda {', '.join(i['field'] for i in a['pii_detected']) or 'ningún dato personal'}; "
                         f"se usa para «{f['finalidad']}» con base legal {f['base_legal']}; "
                         f"se envía a {', '.join(t['destination'] for t in a['third_party_transfers']) or 'nadie'}; estado: {f['estado']}.")
            if a["findings"]:
                lines.append(f"Observación: {a['findings'][0]['detalle']}")
    else:
        pick = assets
        lines.append(f"Inventario de {org}: {s.get('activos', len(assets))} tablas, {s.get('campos_pii', 0)} datos personales, "
                     f"{s.get('registrados', 0)} actividades inscritas en el RoPA y {s.get('pendientes', 0)} pendientes del DPO.")
        lines.append("Puedes preguntar por datos sensibles, envíos a terceros, DPA, consentimiento, lo que debe revisar el DPO o por una tabla.")
    return {"respuesta": " ".join(lines), "fuentes": [a["source"]["table"] for a in pick],
            "hechos": [_facts(a) for a in pick][:12]}


def answer(question: str, result: Dict[str, Any], reasoner: Optional[OllamaReasoner] = None) -> Dict[str, Any]:
    question = (question or "").strip()[:300]
    if not question:
        return {"respuesta": "Escribe una pregunta sobre el inventario.", "fuentes": [], "modo": "reglas"}
    base = retrieve(question, result)
    out = {"respuesta": base["respuesta"], "fuentes": base["fuentes"], "modo": "reglas"}
    if reasoner is None or not reasoner.is_available() or not base["hechos"]:
        return out
    facts_json = json.dumps({"organizacion": result.get("organization"), "resumen": base["respuesta"], "hechos": base["hechos"]},
                            ensure_ascii=False)
    prompt = f"PREGUNTA: {question}\n\nHECHOS: {facts_json}"
    raw = reasoner.chat_json(QA_PROMPT, prompt, QA_SCHEMA)
    text = re.sub(r"\s+", " ", str((raw or {}).get("respuesta") or "")).strip()
    if not text:
        return out
    # Guarda: toda cifra del texto debe existir en los hechos; si no, se queda la respuesta determinista.
    allowed = set(re.findall(r"\d+", facts_json))
    if any(n not in allowed for n in re.findall(r"\d+", text)):
        return out
    out.update(respuesta=text[:1200], modo=reasoner.model)
    return out
