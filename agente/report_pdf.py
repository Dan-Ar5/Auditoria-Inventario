"""Informe del inventario (RoPA) en PDF: HTML A4 impreso con Edge o Chrome sin interfaz."""
from __future__ import annotations

import html
import os
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .agent import summarize

STATUS = {
    "REGISTRADO": ("Registrado", "ok"),
    "PENDIENTE_APROBACION_DPO": ("Pendiente del DPO", "hum"),
    "APROBADO": ("Aprobado por el DPO", "ok"),
    "RECHAZADO": ("Rechazado por el DPO", "bad"),
}
SENS = {"Crítica": "bad", "Alta": "warn", "Media": "na", "Baja": "na"}

CSS = """
@page { size: A4; margin: 15mm 14mm 17mm; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", Arial, sans-serif; color: #2B3443; font-size: 10pt; line-height: 1.45; margin: 0; }
.band { background: #1E2A3A; color: #F4F5F2; padding: 16px 20px; border-radius: 6px; display: flex; justify-content: space-between; align-items: flex-end; }
.band h1 { margin: 0; font-size: 16.5pt; font-weight: 600; }
.band .sub { color: #B9C3D3; font-size: 9.5pt; margin-top: 3px; }
.band .id { text-align: right; font-size: 9pt; color: #CBD3DF; }
.kpis { display: flex; gap: 10px; margin: 14px 0 6px; }
.kpi { flex: 1; border: 1px solid #E1E4E8; border-radius: 6px; padding: 9px 12px; }
.kpi b { display: block; font-size: 17pt; color: #1E2A3A; line-height: 1.1; }
.kpi span { font-size: 8.5pt; color: #6E7887; }
.kpi.alert b { color: #9A4515; }
.chip { display: inline-block; border-radius: 99px; padding: 2px 9px; font-size: 8.3pt; font-weight: 600; white-space: nowrap; }
.chip.hum { background: #EFE9F7; color: #5B3F8E; } .chip.ok { background: #DCEEE2; color: #2F7A4D; }
.chip.bad { background: #F6DCCB; color: #9A4515; } .chip.na { background: #EEF0F3; color: #5E6876; }
.chip.warn { background: #FBF0D9; color: #8A5A0B; }
table { width: 100%; border-collapse: collapse; }
.facts td { padding: 4px 8px; border-bottom: 1px solid #E5E8EC; font-size: 9.3pt; vertical-align: top; }
.facts td:first-child { width: 26%; color: #6E7887; }
h2 { font-size: 12.3pt; color: #1E2A3A; margin: 18px 0 8px; padding-bottom: 4px; border-bottom: 2px solid #1E2A3A; break-after: avoid; page-break-after: avoid; }
.ropa td, .ropa th { padding: 6px 7px; border: 1px solid #E1E4E8; font-size: 8.8pt; text-align: left; vertical-align: top; }
.ropa th { background: #F3F4F1; color: #1E2A3A; font-weight: 600; }
.asset { border: 1px solid #E1E4E8; border-radius: 6px; padding: 11px 14px; margin-bottom: 10px; page-break-inside: avoid; }
.asset .hd { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 4px; }
.asset .hd b { font-size: 11pt; color: #1E2A3A; }
.asset .meta { font-size: 8.6pt; color: #6E7887; margin-bottom: 6px; }
.asset p { margin: 4px 0; }
.lbl { font-weight: 600; color: #1E2A3A; }
.fields { display: flex; flex-wrap: wrap; gap: 4px; margin: 3px 0 5px; }
.obs { margin: 4px 0 0; padding-left: 0; list-style: none; }
.obs li { margin: 3px 0; padding-left: 10px; border-left: 3px solid #E1E4E8; }
.obs li.c { border-color: #B4501A; } .obs li.a { border-color: #D9962A; }
ol.fix { margin: 4px 0 0; padding-left: 20px; } ol.fix li { margin-bottom: 3px; }
.review { border: 1px solid #DCCFEF; background: #FAF7FD; border-radius: 6px; padding: 10px 14px; }
.sign { display: flex; gap: 40px; margin-top: 26px; }
.sign div { flex: 1; border-top: 1px solid #8A93A1; padding-top: 5px; font-size: 9pt; color: #6E7887; }
.small { font-size: 8.5pt; color: #6E7887; }
.foot { margin-top: 18px; font-size: 8pt; color: #8A93A1; text-align: center; }
.print { position: fixed; bottom: 18px; right: 18px; padding: 11px 20px !important; font-size: 15px !important; background: #7A1E2B; box-shadow: 0 2px 8px rgba(0,0,0,.2); color: #fff; border: 0; border-radius: 6px; padding: 8px 14px; font: inherit; font-weight: 600; cursor: pointer; }
@media print { .print { display: none; } }
"""


def _e(text: Any) -> str:
    return html.escape(str(text if text is not None else ""))


def _status(code: str) -> str:
    label, cls = STATUS.get(code, (code, "na"))
    return f'<span class="chip {cls}">{_e(label)}</span>'


def _date(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y %H:%M")
    except (TypeError, ValueError):
        return str(iso or "")


def _max_sens(asset: Dict[str, Any]) -> str:
    order = ["Baja", "Media", "Alta", "Crítica"]
    found = [i["sensitivity"] for i in asset["pii_detected"]]
    return max(found, key=order.index) if found else "Sin datos personales"


def _asset_block(a: Dict[str, Any]) -> str:
    c = a["audit_controls"]
    sens = _max_sens(a)
    fields = "".join(f'<span class="chip {SENS.get(i["sensitivity"], "na")}">{_e(i["field"])} · {_e(i["category"])}</span>'
                     for i in a["pii_detected"]) or '<span class="small">No se detectaron datos personales.</span>'
    transfers = "; ".join(f"{t['destination']} ({t['country']}) — DPA: {'sí' if t['dpa_on_file'] else 'no'}"
                          for t in a["third_party_transfers"]) or "Ninguna"
    parts = [f'<div class="asset"><div class="hd"><b>{_e(a["asset_name"])}</b>{_status(c["A.1.2.9_ropa_status"])}</div>',
             f'<div class="meta">{_e(a["inventory_id"])} · Sensibilidad máxima: {_e(sens)}</div>',
             f'<div class="fields">{fields}</div>',
             f'<p><span class="lbl">Finalidad (A.1.2.2):</span> {_e(c["A.1.2.2_purpose"])} · <span class="lbl">Base legal:</span> {_e(c["A.1.2.2_base_legal"])}</p>',
             f'<p><span class="lbl">Transferencias (A.1.5.4):</span> {_e(transfers)}</p>']
    check = a.get("consent_check")
    if check:
        if check.get("disponible"):
            doms = "; ".join(f"{d['dominio'].split('. ', 1)[-1]}: {d['dictamen']}" for d in check.get("dominios", []))
            parts.append(f'<p><span class="lbl">Consentimiento (AGT-CONSENT-01):</span> '
                         f'{_e("Conforme" if check["estado"] == "CONFORME" else "No conforme")} · {_e(doms)} '
                         f'<span class="small">(informe {_e(check.get("audit_id"))})</span></p>')
        else:
            parts.append(f'<p><span class="lbl">Consentimiento:</span> {_e(check.get("detalle", "No verificado"))}</p>')
    if a.get("llm_proposal") and a["llm_proposal"].get("usable"):
        p = a["llm_proposal"]
        parts.append(f'<p><span class="lbl">Propuesta de la IA:</span> {_e(p["purpose"])} ({_e(p["base_legal"])}) — '
                     f'<span class="small">solo orientativa; requiere confirmación del DPO.</span></p>')
    if a["findings"]:
        items = "".join(f'<li class="{"c" if f["severidad"] == "Crítica" else ("a" if f["severidad"] == "Alta" else "")}">'
                        f'<b>{_e(f["severidad"])}</b> · {_e(f["detalle"])} <span class="small">({_e(f["control"])})</span></li>'
                        for f in a["findings"])
        parts.append(f'<p class="lbl" style="margin-top:6px">Observaciones</p><ul class="obs">{items}</ul>')
    decision = a.get("hitl_trigger", {}).get("decision")
    if decision:
        parts.append(f'<p class="small">Decisión del DPO: {_e(decision["status"].lower())} por {_e(decision["approver"])}'
                     f'{" — " + _e(decision["note"]) if decision.get("note") else ""} ({_e(_date(decision["decided_at"]))}).</p>')
    parts.append("</div>")
    return "".join(parts)


def render_html(result: Dict[str, Any], print_button: bool = False, auto_print: bool = False) -> str:
    s = summarize(result)
    assets: List[Dict[str, Any]] = result["assets"]
    kpis = [(s["activos"], "tablas inventariadas", False), (s["campos_pii"], "datos personales encontrados", False),
            (s["registrados"] + s["aprobados"], "inscritas en el RoPA", False), (s["pendientes"], "para el DPO", s["pendientes"] > 0)]
    kpi_html = "".join(f'<div class="kpi{" alert" if alert else ""}"><b>{n}</b><span>{_e(t)}</span></div>' for n, t, alert in kpis)
    rows = "".join(
        f"<tr><td>{_e(a['source']['table'])}</td><td>{_e(', '.join(i['field'] for i in a['pii_detected']) or '—')}</td>"
        f"<td>{_e(_max_sens(a))}</td><td>{_e(a['audit_controls']['A.1.2.2_purpose'])}</td>"
        f"<td>{_e(a['audit_controls']['A.1.2.2_base_legal'])}</td>"
        f"<td>{_e(', '.join(t['destination'] for t in a['third_party_transfers']) or '—')}</td>"
        f"<td>{_status(a['audit_controls']['A.1.2.9_ropa_status'])}</td></tr>" for a in assets)
    actions = "".join(f"<li>{_e(x)}</li>" for x in result.get("corrective_actions", [])) or "<li>Ninguna.</li>"
    pending = [a for a in assets if a["audit_controls"]["A.1.2.9_ropa_status"] == "PENDIENTE_APROBACION_DPO"]
    review = (f'<div class="review"><b>{len(pending)} actividad(es) esperan la decisión del DPO.</b> '
              "El agente no inscribe por sí mismo actividades nuevas, con finalidad no declarada, transferencias sin DPA, "
              "datos sensibles o consentimiento no válido. El DPO debe aprobarlas o devolverlas al área dueña.</div>"
              if pending else '<div class="review">No hay actividades pendientes de decisión.</div>')
    consent_note = ("Verificación de consentimiento: Supervisor de Consentimientos (AGT-CONSENT-01), consultado sin modificarlo."
                    if result.get("consent_agent") else "Verificación de consentimiento: no disponible en esta ejecución.")
    button = ('<button class="print" onclick="window.print()">Guardar como PDF</button>'
              + ('<script>window.addEventListener("load", () => setTimeout(() => window.print(), 300));</script>' if auto_print else "")
              ) if print_button else ""
    return f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Inventario {_e(result['organization'])}</title>
<style>{CSS}</style></head><body>{button}
<div class="band"><div><h1>Inventario de datos personales (RoPA)</h1>
<div class="sub">{_e(result['organization'])} · {_e(result.get('sector', ''))}</div></div>
<div class="id">{_e(result['audit_id'])}<br>{_e(_date(result['generated_at']))}</div></div>
<div class="kpis">{kpi_html}</div>
<table class="facts">
<tr><td>Fuente auditada</td><td>{_e(result['db']['uri'])} · esquema {_e(result['db']['schema'])}</td></tr>
<tr><td>Alcance</td><td>{_e(result.get('description', ''))}</td></tr>
<tr><td>Controles</td><td>ISO/IEC 27701:2025 A.1.2.2 (finalidad y base legal), A.1.2.9 (registro de tratamientos), A.1.5.4 (transferencias); Ley N.° 29733</td></tr>
<tr><td>Agente</td><td>{_e(result['agent_id'])} · IA: {_e(result.get('llm') or 'no usada')} · {_e(consent_note)}</td></tr>
</table>
<h2>Inventario de datos personales (RoPA)</h2>
<p class="small">Una fila por actividad de tratamiento: dónde están los datos, cuáles son, para qué se usan, con qué base legal y a quién se envían.</p>
<table class="ropa"><tr><th>Dónde (tabla)</th><th>Datos personales</th><th>Sensibilidad</th><th>Para qué</th><th>Base legal</th><th>Se envían a</th><th>Estado</th></tr>{rows}</table>
<h2>Detalle por activo</h2>
{''.join(_asset_block(a) for a in assets)}
<h2>Medidas correctivas priorizadas</h2>
<ol class="fix">{actions}</ol>
<h2>Revisión humana (DPO)</h2>
{review}
<div class="sign"><div>Firma del DPO</div><div>Fecha</div></div>
<div class="foot">Generado por {_e(result['agent_id'])} — Agente de Inventario y Datos · Grupo C · Auditoría de Sistemas.
Documento de apoyo: las actividades se consideran inscritas solo tras la aprobación del DPO.</div>
</body></html>"""


def find_browser() -> Optional[str]:
    """Edge o Chrome instalados (se usan solo para imprimir el HTML a PDF, sin abrir ventanas)."""
    candidates = [os.environ.get("NAVEGADOR_PDF")]
    for base in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles"), os.environ.get("LOCALAPPDATA")):
        if base:
            candidates += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                           os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    candidates += [shutil.which(n) for n in ("msedge", "google-chrome", "chrome", "chromium", "chromium-browser")]
    return next((c for c in candidates if c and os.path.exists(c)), None)


def export_pdf(result: Dict[str, Any], path: str | Path, timeout: int = 60) -> Path:
    """Genera el PDF del informe. Lanza RuntimeError si no hay navegador compatible."""
    browser = find_browser()
    if not browser:
        raise RuntimeError("No se encontró Edge ni Chrome para generar el PDF.")
    target = Path(path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "informe.html"
        source.write_text(render_html(result), encoding="utf-8")
        subprocess.run([browser, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                        f"--user-data-dir={Path(tmp) / 'perfil'}", f"--print-to-pdf={target}", source.as_uri()],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    if not target.exists() or target.stat().st_size == 0:
        raise RuntimeError("El navegador no pudo generar el PDF.")
    return target
