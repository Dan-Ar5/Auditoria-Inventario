"""Caso UNSA: base SQLite real, formatos ISO 27701 y «Pregúntale al PIMS»."""
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from agente import OllamaReasoner, build_agent, load_case, normalize_case
from agente.cases import BASE_DIR, CASES_DIR, read_sqlite
from agente.qa import answer, retrieve

DB = BASE_DIR / "datos_unsa" / "unsa.db"


@pytest.fixture(scope="module")
def unsa():
    agent, _ = build_agent(out_dir=Path(__file__).parent / "_out_unsa", reasoner=OllamaReasoner(enabled=False))
    return agent.audit_case(load_case(CASES_DIR / "caso_unsa.json"))


def _status(result):
    return {a["source"]["table"]: a["audit_controls"]["A.1.2.9_ropa_status"] for a in result["assets"]}


def test_sqlite_is_read_like_information_schema():
    tables = read_sqlite(DB)
    assert len(tables) == 12
    assert {c["name"] for c in tables["estudiantes"]["columnas"]} >= {"dni", "correo_institucional", "fecha_nacimiento"}
    assert tables["estudiantes"]["filas"] == 40
    assert all(row["huella_template"] is None for row in tables["control_acceso"]["muestra"])  # binarios fuera


def test_case_loads_iso_formats():
    case = load_case(CASES_DIR / "caso_unsa.json")
    assert case["db_uri"] == "sqlite:///datos_unsa/unsa.db" and case["esquema"] == "main"
    assert len(case["catalogo"]) == 11 and len(case["proveedores"]) == 6 and len(case["ropa_base"]) == 9
    assert case["tablas"]["control_acceso"]["endpoints"]
    assert case["tablas"]["bolsa_trabajo_egresados"]["evidencia_consentimiento_path"].endswith("formulario_bolsa_trabajo.txt")


def test_sqlite_path_cannot_escape_project():
    with pytest.raises(ValueError):
        normalize_case({"sqlite": "../../../Windows/System32/config/SAM"})


def test_unsa_inventory_result(unsa):
    status = _status(unsa)
    registered = {t for t, s in status.items() if s == "REGISTRADO"}
    assert registered == {"estudiantes", "matriculas", "notas", "docentes", "planilla_docentes",
                          "biblioteca_prestamos", "usuarios_campus_virtual"}
    codes = {a["source"]["table"]: {f["codigo"] for f in a["findings"]} for a in unsa["assets"]}
    assert {"DATO_EN_CLARO", "SIN_DPA"} <= codes["pagos_tramites"]
    assert "PROPOSITO_NO_DECLARADO" in codes["topico_salud"]
    assert "SENSIBLE_SIN_CONSENTIMIENTO" in codes["control_acceso"]
    assert "SENSIBLE_SIN_CONSENTIMIENTO" in codes["postulantes_admision"]
    assert "PROVEEDOR_NO_CATALOGADO" in codes["bolsa_trabajo_egresados"]
    assert unsa["assets"][0]["source"]["rows"] == 40


def test_dates_and_periods_are_not_phones():
    from agente import PIIEngine
    engine = PIIEngine()
    assert engine.match_value("2026-09-01") is None
    assert engine.match_value("2026-10") is None
    assert engine.match_value("2026-11-05 07:34") is None
    assert engine.match_value("987654321") == "PHONE"


@pytest.mark.parametrize("question,expected", [
    ("¿Qué datos sensibles tiene la UNSA?", {"topico_salud", "control_acceso", "postulantes_admision"}),
    ("¿Hay envíos sin DPA?", {"pagos_tramites", "control_acceso", "bolsa_trabajo_egresados"}),
    ("¿Qué tablas debe revisar el DPO?", {"pagos_tramites", "topico_salud", "control_acceso", "postulantes_admision", "bolsa_trabajo_egresados"}),
    ("¿Para qué se usan los datos de los docentes?", {"docentes", "planilla_docentes"}),
])
def test_pims_answers_from_inventory(unsa, question, expected):
    out = retrieve(question, unsa)
    assert set(out["fuentes"]) == expected
    assert out["respuesta"]


class FakeLLM(OllamaReasoner):
    def __init__(self, text):
        super().__init__(enabled=True)
        self.text = text

    def is_available(self):
        return True

    def chat_json(self, system_prompt, user_prompt, schema):
        return {"respuesta": self.text}


def test_llm_answer_with_invented_numbers_is_discarded(unsa):
    out = answer("¿Hay envíos sin DPA?", unsa, FakeLLM("Hay 97 envíos sin DPA en 41 tablas."))
    assert out["modo"] == "reglas"
    out = answer("¿Hay envíos sin DPA?", unsa, FakeLLM("Sí: pagos_tramites, control_acceso y bolsa_trabajo_egresados envían datos sin DPA."))
    assert out["modo"] == "llama3" and "pagos_tramites" in out["respuesta"]
