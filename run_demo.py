"""Demo de punta a punta: audita todos los casos de casos/ y genera los entregables en out/.

  python run_demo.py                 # todos los casos, con Llama 3 si Ollama está abierto
  python run_demo.py --sin-llm       # sin Ollama
  python run_demo.py --caso tiendaandina
  python run_demo.py --simular-dpo   # como la versión original: aprueba el primer ticket y rechaza el último
"""
from __future__ import annotations

import argparse
from pathlib import Path

from agente import OllamaReasoner, build_agent, export_case, export_pdf, load_case, summarize
from agente.cases import CASES_DIR

BASE_DIR = Path(__file__).resolve().parent
OUT_DIR = BASE_DIR / "out"


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo del Agente de Inventario de Datos")
    parser.add_argument("--caso", help="id o archivo del caso (por defecto, todos)")
    parser.add_argument("--sin-llm", action="store_true")
    parser.add_argument("--sin-consentimiento", action="store_true")
    parser.add_argument("--simular-dpo", action="store_true", help="decide tickets automáticamente (solo para la demo)")
    parser.add_argument("--sin-pdf", action="store_true")
    args = parser.parse_args()

    OUT_DIR.mkdir(exist_ok=True)
    for stale in ("pending_reviews.json", "governance_log.json", "ropa_final.json"):
        (OUT_DIR / stale).unlink(missing_ok=True)
    agent, info = build_agent(out_dir=OUT_DIR, reasoner=OllamaReasoner(enabled=not args.sin_llm),
                              consent=not args.sin_consentimiento)
    print(f"[i] IA: {info['llm'] or 'no disponible'} | consentimientos: "
          f"{'conectado (' + info['consentimiento_ruta'] + ')' if info['consentimiento'] else 'no disponible'} | "
          f"proveedores: {info['proveedores']}")

    files = sorted(CASES_DIR.glob("caso_*.json"))
    if args.caso:
        files = [f for f in files if args.caso in (f.stem, f.name, f.stem.replace("caso_", ""))]
    for file in files:
        result = agent.audit_case(load_case(file))
        s = result["summary"]
        print(f"\n== {result['organization']} ({result['audit_id']})")
        for a in result["assets"]:
            status = a["audit_controls"]["A.1.2.9_ropa_status"]
            codes = ", ".join(f["codigo"] for f in a["findings"]) or "sin observaciones"
            print(f"  {a['source']['table']:<26} {status:<25} {codes}")
        print(f"  -> {s['registrados']} inscritas, {s['pendientes']} al DPO, {s['campos_pii']} campos personales, "
              f"{s['sin_dpa']} envíos sin DPA")
        folder = OUT_DIR / result["case_id"]
        export_case(result, folder, agent.mcp.call_log, agent.hitl_queue.decisions)
        if not args.sin_pdf:
            try:
                print(f"  informe: {export_pdf(result, folder / f'inventario_{result['case_id']}.pdf')}")
            except RuntimeError as exc:
                print(f"  informe PDF no disponible: {exc}")

    pending = agent.hitl_queue.list_pending()
    print(f"\n[cola del DPO] {len(pending)} actividades pendientes en out/pending_reviews.json")
    if args.simular_dpo and pending:
        agent.hitl_queue.approve(pending[0]["ticket"], "dpo@empresa.com", "Demo: finalidad validada.")
        if len(pending) > 1:
            agent.hitl_queue.reject(pending[-1]["ticket"], "dpo@empresa.com", "Demo: se devuelve al área dueña.")
        approved = agent.hitl_queue.consolidate()
        print(f"[gobernanza] {len(approved)} aprobadas consolidadas en out/ropa_final.json (decisiones simuladas)")
    else:
        print("Las decisiones las toma el DPO: usa el panel (python dashboard.py) o --simular-dpo.")


if __name__ == "__main__":
    main()
