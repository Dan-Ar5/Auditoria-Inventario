"""Casos de auditoría: una empresa ficticia con su base de datos, servicios y evidencias.

Cada caso es un JSON en casos/ (se carga manualmente, igual que las evidencias del agente de
consentimientos). Formato resumido:

{
  "id": "tiendaandina", "organizacion": "...", "sector": "...", "descripcion": "...",
  "db_uri": "postgresql://...", "esquema": "public",
  "ropa_base": ["public.pedidos"],            # actividades ya inscritas en el RoPA
  "catalogo": [{"match": "...", "purpose": "...", "base_legal": "..."}],   # opcional
  "proveedores": [{"name": "...", "domain": "...", "country": "...", "dpa_on_file": true}],  # opcional
  "tablas": {
    "clientes": {
      "columnas": {"id": "integer", "correo": "varchar"},
      "muestra": [{"correo": "ana@correo.pe"}],
      "servicio": {"purpose_declared": "...", "base_legal": "...", "purpose_source": "..."},
      "endpoints": ["https://api.sendgrid.com/v3/mail/send"],
      "evidencia_consentimiento": "evidencias/tiendaandina_formulario.txt"
    }
  }
}
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

BASE_DIR = Path(__file__).resolve().parent.parent
CASES_DIR = BASE_DIR / "casos"


def _inside(base: Path, relative: str) -> Path:
    """Las rutas de un caso solo pueden apuntar a archivos dentro del proyecto."""
    path = (base / relative).resolve()
    if not path.is_relative_to(BASE_DIR):
        raise ValueError(f"Ruta fuera del proyecto: {relative}")
    return path


def normalize_case(data: Dict[str, Any], base: Path = CASES_DIR) -> Dict[str, Any]:
    """Valida lo mínimo y resuelve rutas relativas (evidencias, OpenAPI, catálogo) respecto a casos/."""
    if not isinstance(data, dict) or not isinstance(data.get("tablas"), dict) or not data["tablas"]:
        raise ValueError("El caso debe tener un objeto «tablas» con al menos una tabla.")
    case = dict(data)
    case.setdefault("id", "caso")
    case.setdefault("esquema", "public")
    if case.get("catalogo_archivo"):
        path = _inside(base, case["catalogo_archivo"])
        case["catalogo"] = json.loads(path.read_text(encoding="utf-8")).get("entries", [])
    tables: Dict[str, Any] = {}
    for name, spec in case["tablas"].items():
        spec = dict(spec or {})
        cols = spec.get("columnas") or {}
        if isinstance(cols, dict):
            spec["columnas"] = [{"name": k, "type": str(v)} for k, v in cols.items()]
        else:
            spec["columnas"] = [c if isinstance(c, dict) else {"name": c[0], "type": c[1]} for c in cols]
        if spec.get("evidencia_consentimiento"):
            spec["evidencia_consentimiento_path"] = str(_inside(base, spec["evidencia_consentimiento"]))
        servicio = dict(spec.get("servicio") or {})
        if servicio.get("openapi"):
            servicio["openapi"] = str(_inside(base, servicio["openapi"]))
        spec["servicio"] = servicio or None
        tables[str(name)] = spec
    case["tablas"] = tables
    return case


def load_case(path: str | Path) -> Dict[str, Any]:
    path = Path(path)
    return normalize_case(json.loads(path.read_text(encoding="utf-8")), path.parent)


def case_catalog(case: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, List[Dict[str, str]]]]]:
    """Esquema simulado (lo que devolvería information_schema) a partir del caso."""
    return {case.get("esquema", "public"): {name: {"columns": spec["columnas"]} for name, spec in case["tablas"].items()}}


def list_cases(folder: Path = CASES_DIR) -> List[Dict[str, Any]]:
    out = []
    for file in sorted(folder.glob("caso_*.json")):
        raw = json.loads(file.read_text(encoding="utf-8"))
        out.append({"archivo": file.name, "id": raw.get("id"), "organizacion": raw.get("organizacion"),
                    "sector": raw.get("sector", ""), "descripcion": raw.get("descripcion", ""),
                    "tablas": len(raw.get("tablas", {})), "json": file.read_text(encoding="utf-8")})
    return out
