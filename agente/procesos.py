"""Agente de procesos: ruta de los datos personales en BPMN 2.0.

A partir del formato «Mapa de procesos de tratamiento» genera, por cada proceso:
- un archivo BPMN 2.0 estándar (con su diagrama) que se abre en bpmn.io o Camunda Modeler;
- un diagrama SVG para el panel, que resalta los pasos que tocan datos sensibles o con observaciones.
"""
from __future__ import annotations

import html
from typing import Any, Dict, List

SENSITIVE = {"Salud", "Biométrica", "Categoría Especial"}
LANE_H, TASK_W, TASK_H, GAP_X, LABEL_W, START_X = 110, 130, 64, 60, 130, 70


def _e(text: Any) -> str:
    return html.escape(str(text), quote=True)


def _lanes(proc: Dict[str, Any]) -> List[str]:
    lanes: List[str] = []
    for step in proc["pasos"]:
        if step["actor"] not in lanes:
            lanes.append(step["actor"])
    return lanes


def _layout(proc: Dict[str, Any]):
    lanes = _lanes(proc)
    pos = []
    for i, step in enumerate(proc["pasos"]):
        lane = lanes.index(step["actor"])
        x = LABEL_W + START_X + 50 + i * (TASK_W + GAP_X)
        y = lane * LANE_H + (LANE_H - TASK_H) // 2
        pos.append((x, y))
    width = LABEL_W + START_X + 50 + len(proc["pasos"]) * (TASK_W + GAP_X) + 60
    return lanes, pos, width, len(lanes) * LANE_H


def analyze(proc: Dict[str, Any], assets: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Une el proceso con el inventario: qué datos toca cada paso y si hay observaciones."""
    steps = []
    tables, sensitive_steps, alert_steps = set(), 0, 0
    for step in proc["pasos"]:
        cats, fields, findings = set(), [], []
        for t in step.get("tablas", []):
            a = assets.get(t)
            if not a:
                continue
            tables.add(t)
            cats |= {i["category"] for i in a["pii_detected"]}
            fields += [i["field"] for i in a["pii_detected"]]
            findings += [f["codigo"] for f in a["findings"]]
        sens = bool(cats & SENSITIVE)
        alert = bool(findings)
        sensitive_steps += sens
        alert_steps += alert
        steps.append({**step, "sensible": sens, "alerta": alert, "datos": sorted(set(fields)),
                      "observaciones": sorted(set(findings))})
    return {"id": proc["id"], "nombre": proc["nombre"], "responsable": proc.get("responsable", ""),
            "pasos": steps, "tablas": sorted(tables), "carriles": _lanes(proc),
            "pasos_sensibles": sensitive_steps, "pasos_con_alerta": alert_steps}


def to_bpmn(proc: Dict[str, Any], organization: str = "Organización") -> str:
    """BPMN 2.0 (OMG) con colaboración, carriles, tareas, almacenes de datos y su diagrama (DI)."""
    lanes, pos, width, height = _layout(proc)
    pid = f"Proceso_{proc['id']}"
    tasks = [f"Tarea_{i + 1}" for i in range(len(proc["pasos"]))]
    stores: Dict[str, str] = {}
    for step in proc["pasos"]:
        for t in step.get("tablas", []):
            stores.setdefault(t, f"Datos_{t}")
    nodes = ["Inicio"] + tasks + ["Fin"]
    flows = [(f"Flujo_{i + 1}", nodes[i], nodes[i + 1]) for i in range(len(nodes) - 1)]

    lane_xml = []
    for li, lane in enumerate(lanes):
        refs = [tasks[i] for i, s in enumerate(proc["pasos"]) if s["actor"] == lane]
        if li == lanes.index(proc["pasos"][0]["actor"]):
            refs.insert(0, "Inicio")
        if li == lanes.index(proc["pasos"][-1]["actor"]):
            refs.append("Fin")
        lane_xml.append(f'      <bpmn:lane id="Carril_{li + 1}" name="{_e(lane)}">'
                        + "".join(f"<bpmn:flowNodeRef>{r}</bpmn:flowNodeRef>" for r in refs) + "</bpmn:lane>")
    proc_xml = [f'  <bpmn:process id="{pid}" name="{_e(proc["nombre"])}" isExecutable="false">',
                '    <bpmn:laneSet id="Carriles">', *lane_xml, "    </bpmn:laneSet>",
                '    <bpmn:startEvent id="Inicio" name="Inicio"><bpmn:outgoing>Flujo_1</bpmn:outgoing></bpmn:startEvent>']
    for i, step in enumerate(proc["pasos"]):
        assoc = "".join(f'<bpmn:dataOutputAssociation id="Asoc_{i + 1}_{j}"><bpmn:targetRef>{stores[t]}</bpmn:targetRef></bpmn:dataOutputAssociation>'
                        for j, t in enumerate(step.get("tablas", [])))
        proc_xml.append(f'    <bpmn:task id="{tasks[i]}" name="{_e(step["nombre"])}"><bpmn:incoming>Flujo_{i + 1}</bpmn:incoming>'
                        f'<bpmn:outgoing>Flujo_{i + 2}</bpmn:outgoing>{assoc}</bpmn:task>')
    proc_xml.append(f'    <bpmn:endEvent id="Fin" name="Fin"><bpmn:incoming>Flujo_{len(nodes) - 1}</bpmn:incoming></bpmn:endEvent>')
    for fid, a, b in flows:
        proc_xml.append(f'    <bpmn:sequenceFlow id="{fid}" sourceRef="{a}" targetRef="{b}" />')
    for t, sid in stores.items():
        proc_xml.append(f'    <bpmn:dataStoreReference id="{sid}" name="{_e(t)}" />')
    proc_xml.append("  </bpmn:process>")

    # Diagrama (DI)
    first_lane = lanes.index(proc["pasos"][0]["actor"])
    last_lane = lanes.index(proc["pasos"][-1]["actor"])
    sx, sy = LABEL_W + START_X - 30, first_lane * LANE_H + LANE_H // 2 - 18
    ex, ey = pos[-1][0] + TASK_W + 40, last_lane * LANE_H + LANE_H // 2 - 18
    centers = {"Inicio": (sx + 18, sy + 18), "Fin": (ex + 18, ey + 18)}
    di = [f'      <bpmndi:BPMNShape id="Pool_di" bpmnElement="Participante" isHorizontal="true">'
          f'<dc:Bounds x="0" y="0" width="{width}" height="{height}" /></bpmndi:BPMNShape>']
    for li in range(len(lanes)):
        di.append(f'      <bpmndi:BPMNShape id="Carril_{li + 1}_di" bpmnElement="Carril_{li + 1}" isHorizontal="true">'
                  f'<dc:Bounds x="30" y="{li * LANE_H}" width="{width - 30}" height="{LANE_H}" /></bpmndi:BPMNShape>')
    di.append(f'      <bpmndi:BPMNShape id="Inicio_di" bpmnElement="Inicio"><dc:Bounds x="{sx}" y="{sy}" width="36" height="36" /></bpmndi:BPMNShape>')
    for i, (x, y) in enumerate(pos):
        centers[tasks[i]] = (x + TASK_W // 2, y + TASK_H // 2)
        di.append(f'      <bpmndi:BPMNShape id="{tasks[i]}_di" bpmnElement="{tasks[i]}"><dc:Bounds x="{x}" y="{y}" width="{TASK_W}" height="{TASK_H}" /></bpmndi:BPMNShape>')
    di.append(f'      <bpmndi:BPMNShape id="Fin_di" bpmnElement="Fin"><dc:Bounds x="{ex}" y="{ey}" width="36" height="36" /></bpmndi:BPMNShape>')
    for k, (t, sid) in enumerate(stores.items()):
        di.append(f'      <bpmndi:BPMNShape id="{sid}_di" bpmnElement="{sid}"><dc:Bounds x="{LABEL_W + 60 + k * 150}" y="{height + 30}" width="50" height="50" /></bpmndi:BPMNShape>')
    for fid, a, b in flows:
        (x1, y1), (x2, y2) = centers[a], centers[b]
        di.append(f'      <bpmndi:BPMNEdge id="{fid}_di" bpmnElement="{fid}"><di:waypoint x="{x1}" y="{y1}" /><di:waypoint x="{x2}" y="{y2}" /></bpmndi:BPMNEdge>')
    store_pos = {t: (LABEL_W + 85 + k * 150, height + 30) for k, t in enumerate(stores)}
    for i, step in enumerate(proc["pasos"]):
        for j, t in enumerate(step.get("tablas", [])):
            (x1, y1), (x2, y2) = centers[tasks[i]], store_pos[t]
            di.append(f'      <bpmndi:BPMNEdge id="Asoc_{i + 1}_{j}_di" bpmnElement="Asoc_{i + 1}_{j}"><di:waypoint x="{x1}" y="{y1 + TASK_H // 2}" /><di:waypoint x="{x2}" y="{y2}" /></bpmndi:BPMNEdge>')

    return "\n".join([
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<bpmn:definitions xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL" '
        'xmlns:bpmndi="http://www.omg.org/spec/BPMN/20100524/DI" xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" '
        'xmlns:di="http://www.omg.org/spec/DD/20100524/DI" id="Definiciones" targetNamespace="http://unsa.edu.pe/pims" '
        'exporter="AGT-DATA-INV-01" exporterVersion="1.0">',
        f'  <bpmn:collaboration id="Colaboracion"><bpmn:participant id="Participante" name="{_e(organization)} – {_e(proc["nombre"])}" processRef="{pid}" /></bpmn:collaboration>',
        *proc_xml,
        '  <bpmndi:BPMNDiagram id="Diagrama">',
        '    <bpmndi:BPMNPlane id="Plano" bpmnElement="Colaboracion">',
        *di,
        "    </bpmndi:BPMNPlane>",
        "  </bpmndi:BPMNDiagram>",
        "</bpmn:definitions>",
    ])


def to_svg(analysis: Dict[str, Any]) -> str:
    """Diagrama del proceso con la notación BPMN básica (carriles, eventos, tareas y almacenes de datos)."""
    lanes, pos, width, height = _layout(analysis)
    steps = analysis["pasos"]
    stores = []
    for s in steps:
        for t in s.get("tablas", []):
            if t not in stores:
                stores.append(t)
    total_h = height + (90 if stores else 10)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {total_h}" width="100%" role="img" '
           f'aria-label="Diagrama BPMN: {_e(analysis["nombre"])}" font-family="Segoe UI, Arial, sans-serif">',
           '<defs><marker id="fl" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
           '<path d="M0,0 L10,5 L0,10 z" fill="#44505E"/></marker></defs>']
    for li, lane in enumerate(lanes):
        y = li * LANE_H
        third = any(s.get("tercero") and s["actor"] == lane for s in steps)
        out.append(f'<rect x="0" y="{y}" width="{width}" height="{LANE_H}" fill="{"#FBF6EE" if third else "#F7F9FB"}" stroke="#C9D0D8"/>')
        out.append(f'<rect x="0" y="{y}" width="{LABEL_W}" height="{LANE_H}" fill="{"#F3E6D2" if third else "#E8EDF3"}" stroke="#C9D0D8"/>')
        words, line, lines = lane.split(), "", []
        for w in words:
            if len(line) + len(w) > 16:
                lines.append(line)
                line = w
            else:
                line = (line + " " + w).strip()
        lines.append(line)
        for k, ln in enumerate(lines[:3]):
            out.append(f'<text x="10" y="{y + LANE_H / 2 - (len(lines[:3]) - 1) * 8 + k * 16 + 4}" font-size="12.5" font-weight="600" fill="#1D2733">{_e(ln)}</text>')
    first_lane = lanes.index(steps[0]["actor"])
    last_lane = lanes.index(steps[-1]["actor"])
    sx, sy = LABEL_W + START_X - 12, first_lane * LANE_H + LANE_H // 2
    ex, ey = pos[-1][0] + TASK_W + 58, last_lane * LANE_H + LANE_H // 2
    pts = [(sx, sy)] + [(x + TASK_W // 2, y + TASK_H // 2) for x, y in pos] + [(ex, ey)]
    for i in range(len(pts) - 1):
        (x1, y1), (x2, y2) = pts[i], pts[i + 1]
        x1 += 18 if i == 0 else TASK_W // 2
        x2 -= 18 if i == len(pts) - 2 else TASK_W // 2
        if y1 == y2:
            out.append(f'<path d="M{x1},{y1} L{x2},{y2}" stroke="#44505E" stroke-width="1.6" fill="none" marker-end="url(#fl)"/>')
        else:
            mx = (x1 + x2) / 2
            out.append(f'<path d="M{x1},{y1} L{mx},{y1} L{mx},{y2} L{x2},{y2}" stroke="#44505E" stroke-width="1.6" fill="none" marker-end="url(#fl)"/>')
    out.append(f'<circle cx="{sx}" cy="{sy}" r="17" fill="#fff" stroke="#2E7A4F" stroke-width="2"/>')
    out.append(f'<circle cx="{ex}" cy="{ey}" r="17" fill="#fff" stroke="#B4501A" stroke-width="4"/>')
    for (x, y), s in zip(pos, steps):
        stroke = "#B4501A" if s["alerta"] else ("#C98A1E" if s["sensible"] else "#2B63A0")
        fill = "#FBEADF" if s["alerta"] else ("#FBF1DC" if s["sensible"] else "#FFFFFF")
        out.append(f'<rect x="{x}" y="{y}" width="{TASK_W}" height="{TASK_H}" rx="10" fill="{fill}" stroke="{stroke}" stroke-width="2"><title>'
                   f'{_e(s["nombre"])}{" · datos: " + ", ".join(s["datos"]) if s["datos"] else ""}'
                   f'{" · observaciones: " + ", ".join(s["observaciones"]) if s["observaciones"] else ""}</title></rect>')
        words, line, lines = s["nombre"].split(), "", []
        for w in words:
            if len(line) + len(w) > 17:
                lines.append(line)
                line = w
            else:
                line = (line + " " + w).strip()
        lines.append(line)
        for k, ln in enumerate(lines[:3]):
            out.append(f'<text x="{x + TASK_W / 2}" y="{y + TASK_H / 2 - (len(lines[:3]) - 1) * 7.5 + k * 15 + 4}" text-anchor="middle" font-size="12" fill="#1D2733">{_e(ln)}</text>')
        if s["alerta"] or s["sensible"]:
            out.append(f'<text x="{x + TASK_W - 8}" y="{y + 15}" text-anchor="end" font-size="12" font-weight="700" fill="{stroke}">{"!" if s["alerta"] else "◆"}</text>')
    for (x, y), s in zip(pos, steps):  # asociaciones tarea -> almacén de datos (línea punteada)
        for t in s.get("tablas", []):
            k = stores.index(t)
            out.append(f'<path d="M{x + TASK_W / 2},{y + TASK_H} L{LABEL_W + 82 + k * 170},{height + 22}" stroke="#8A93A1" '
                       f'stroke-width="1.2" stroke-dasharray="4 4" fill="none"/>')
    for k, t in enumerate(stores):
        x, y = LABEL_W + 60 + k * 170, height + 22
        out.append(f'<path d="M{x},{y + 8} a22,7 0 0,0 44,0 a22,7 0 0,0 -44,0 v32 a22,7 0 0,0 44,0 v-32" fill="#fff" stroke="#6B7582" stroke-width="1.5"/>')
        out.append(f'<text x="{x + 52}" y="{y + 30}" font-size="12" font-family="Consolas, monospace" fill="#3A4553">{_e(t)}</text>')
    out.append("</svg>")
    return "".join(out)


def build_processes(definition: List[Dict[str, Any]], assets: List[Dict[str, Any]], organization: str) -> List[Dict[str, Any]]:
    by_table = {a["source"]["table"]: a for a in assets}
    out = []
    for proc in definition:
        info = analyze(proc, by_table)
        info["svg"] = to_svg(info)
        info["bpmn"] = to_bpmn(proc, organization)
        out.append(info)
    return out
