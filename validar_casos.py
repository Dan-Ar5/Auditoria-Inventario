"""Validación reproducible: cada caso debe producir el comportamiento esperado.

No simula decisiones del DPO: solo comprueba qué inscribe el agente y qué envía a revisión.
  python validar_casos.py            # sin IA (determinista)
  python validar_casos.py --con-llm  # con Llama 3: el resultado no debe cambiar
"""
from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from agente import OllamaReasoner, build_agent, load_case
from agente.cases import CASES_DIR

# tabla -> (estado esperado, observaciones que deben aparecer)
ESPERADO = {
    "tiendaandina": {
        "clientes": ("PENDIENTE_APROBACION_DPO", {"CONSENTIMIENTO_NO_VALIDO"}),
        "suscriptores_promociones": ("PENDIENTE_APROBACION_DPO", {"SIN_DPA", "CONSENTIMIENTO_NO_VALIDO"}),
        "pedidos": ("REGISTRADO", set()),
        "logs_web": ("REGISTRADO", set()),
    },
    "banco": {
        "cuentas_ahorro": ("REGISTRADO", set()),
        "reportes_uif": ("REGISTRADO", set()),
        "enrolamiento_biometrico": ("PENDIENTE_APROBACION_DPO", {"CONSENTIMIENTO_NO_VALIDO", "CRITICO_NO_CATALOGADO"}),
    },
    "libreriasur": {
        "suscriptores_boletin": ("REGISTRADO", set()),
        "pedidos_web": ("REGISTRADO", set()),
    },
    "clinica": {
        "pacientes": ("PENDIENTE_APROBACION_DPO", {"PROPOSITO_NO_DECLARADO"}),
        "historias_clinicas": ("PENDIENTE_APROBACION_DPO", {"PROVEEDOR_NO_CATALOGADO", "CONSENTIMIENTO_SIN_EVIDENCIA"}),
        "citas": ("REGISTRADO", set()),
    },
    "clubfit": {
        "socios": ("PENDIENTE_APROBACION_DPO", {"MANIPULACION", "DATO_EN_CAMPO_LIBRE"}),
        "pagos": ("PENDIENTE_APROBACION_DPO", {"DATO_EN_CLARO", "CVV_ALMACENADO", "PROVEEDOR_NO_CATALOGADO"}),
        "usuarios_marketing": ("PENDIENTE_APROBACION_DPO", {"PROPOSITO_NO_DECLARADO", "SIN_DPA"}),
    },
    "unsa": {
        "estudiantes": ("REGISTRADO", set()),
        "planilla_docentes": ("REGISTRADO", set()),
        "pagos_tramites": ("PENDIENTE_APROBACION_DPO", {"DATO_EN_CLARO", "SIN_DPA"}),
        "topico_salud": ("PENDIENTE_APROBACION_DPO", {"PROPOSITO_NO_DECLARADO"}),
        "control_acceso": ("PENDIENTE_APROBACION_DPO", {"SENSIBLE_SIN_CONSENTIMIENTO", "SIN_DPA"}),
        "postulantes_admision": ("PENDIENTE_APROBACION_DPO", {"SENSIBLE_SIN_CONSENTIMIENTO"}),
        "bolsa_trabajo_egresados": ("PENDIENTE_APROBACION_DPO", {"PROVEEDOR_NO_CATALOGADO", "CONSENTIMIENTO_NO_VALIDO"}),
    },
    "crm": {
        "logs_acceso": ("REGISTRADO", set()),
        "transacciones": ("PENDIENTE_APROBACION_DPO", {"CVV_ALMACENADO", "SIN_DPA"}),
        "datos_facturacion": ("PENDIENTE_APROBACION_DPO", {"DATO_EN_CLARO"}),
    },
}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--con-llm", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        agent, info = build_agent(out_dir=Path(tmp), reasoner=OllamaReasoner(enabled=args.con_llm))
        if not info["consentimiento"]:
            print("[!] El Supervisor de Consentimientos no está junto a este proyecto: los casos que dependen de él fallarán.")
        ok_cases = 0
        for file in sorted(CASES_DIR.glob("caso_*.json")):
            case = load_case(file)
            expected = ESPERADO.get(case["id"])
            if expected is None:
                continue
            result = agent.audit_case(case)
            errors = []
            got = {a["source"]["table"]: a for a in result["assets"]}
            for table, (status, codes) in expected.items():
                asset = got.get(table)
                if asset is None:
                    errors.append(f"{table}: no auditada")
                    continue
                real = asset["audit_controls"]["A.1.2.9_ropa_status"]
                found = {f["codigo"] for f in asset["findings"]}
                if real != status:
                    errors.append(f"{table}: estado {real}, se esperaba {status}")
                if not codes <= found:
                    errors.append(f"{table}: faltan {sorted(codes - found)}")
            mark = "OK " if not errors else "ERR"
            ok_cases += not errors
            print(f"[{mark}] {result['organization']}: {result['summary']['registrados']} inscritas, "
                  f"{result['summary']['pendientes']} al DPO")
            for e in errors:
                print(f"      - {e}")
        total = len(ESPERADO)
        print(f"\n{ok_cases}/{total} casos con el comportamiento esperado (IA: {info['llm'] or 'no usada'}).")
        return 0 if ok_cases == total else 1


if __name__ == "__main__":
    sys.exit(main())
