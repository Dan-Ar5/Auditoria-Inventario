"""Sub-agentes de procesos (BPMN 2.0), riesgos y controles sobre el caso UNSA."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from agente import OllamaReasoner, build_agent, load_case
from agente.cases import CASES_DIR
from agente.qa import retrieve

NS = {"bpmn": "http://www.omg.org/spec/BPMN/20100524/MODEL", "bpmndi": "http://www.omg.org/spec/BPMN/20100524/DI"}


@pytest.fixture(scope="module")
def unsa(tmp_path_factory):
    agent, _ = build_agent(out_dir=tmp_path_factory.mktemp("unsa"), reasoner=OllamaReasoner(enabled=False))
    events = []
    result = agent.audit_case(load_case(CASES_DIR / "caso_unsa.json"), on_event=events.append)
    return result, events


def test_eight_processes_with_valid_bpmn(unsa):
    result, _ = unsa
    procs = result["procesos"]
    assert len(procs) == 8
    for p in procs:
        root = ET.fromstring(p["bpmn"].encode("utf-8"))
        process = root.find("bpmn:process", NS)
        tasks = process.findall("bpmn:task", NS)
        assert len(tasks) == len(p["pasos"])
        assert process.find("bpmn:startEvent", NS) is not None and process.find("bpmn:endEvent", NS) is not None
        assert len(process.findall("bpmn:laneSet/bpmn:lane", NS)) == len(p["carriles"])
        shapes = root.findall(".//bpmndi:BPMNShape", NS)
        assert len(shapes) >= len(tasks) + 2  # cada elemento tiene su forma en el diagrama
        ET.fromstring(p["svg"])


def test_process_links_inventory(unsa):
    result, _ = unsa
    acceso = next(p for p in result["procesos"] if p["id"] == "acceso")
    assert acceso["pasos_sensibles"] >= 1 and acceso["pasos_con_alerta"] >= 1
    assert "huella_template" in acceso["pasos"][1]["datos"]


def test_risks_and_controls(unsa):
    result, _ = unsa
    rk = result["riesgos"]
    assert rk["riesgos"] and rk["por_nivel"]["Alto"] >= 1
    top = rk["riesgos"][0]
    assert 1 <= top["probabilidad"] <= 5 and 1 <= top["impacto"] <= 5 and top["puntaje"] == top["probabilidad"] * top["impacto"]
    acceso = [r for r in rk["riesgos"] if r["proceso_id"] == "acceso" and r["amenaza_id"] == "divulgacion"][0]
    assert acceso["nivel"] == "Alto" and "DPA" in acceso["motivo"]
    planilla_div = [r for r in rk["riesgos"] if r["proceso_id"] == "planilla" and r["amenaza_id"] == "divulgacion"][0]
    assert planilla_div["probabilidad"] < acceso["probabilidad"]  # con DPA el riesgo de divulgación es menor
    assert sum(sum(row) for row in rk["mapa_calor"]) == len(rk["riesgos"])
    assert any("8.24" in c["control"] for c in rk["controles_prioritarios"])
    assert all(r["residual_puntaje"] <= r["puntaje"] for r in rk["riesgos"])


def test_events_include_new_steps(unsa):
    _, events = unsa
    steps = [e["paso"] for e in events]
    assert steps.index("procesos") < steps.index("riesgos") < steps.index("controles") < steps.index("decision")


def test_other_cases_still_work_without_processes(tmp_path):
    agent, _ = build_agent(out_dir=tmp_path, reasoner=OllamaReasoner(enabled=False))
    result = agent.audit_case(load_case(CASES_DIR / "caso_tiendaandina.json"))
    assert result["procesos"] == [] and result["riesgos"] == {}


@pytest.mark.parametrize("question,word", [("¿Cuáles son los riesgos más altos?", "riesgos"),
                                           ("¿Qué controles faltan?", "Controles"),
                                           ("¿Qué procesos manejan datos personales?", "BPMN")])
def test_pims_answers_about_risks_and_processes(unsa, question, word):
    result, _ = unsa
    assert word in retrieve(question, result)["respuesta"]
