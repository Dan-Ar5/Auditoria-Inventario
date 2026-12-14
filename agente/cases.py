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
import sqlite3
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


def read_sqlite(path: Path, sample_rows: int = 5) -> Dict[str, Dict[str, Any]]:
    """Lee una base SQLite real: tablas, columnas y tipos (como information_schema), muestras y n.º de filas."""
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables: Dict[str, Dict[str, Any]] = {}
        names = [r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid")]
        for name in names:
            cols = [{"name": r[1], "type": (r[2] or "").lower()} for r in con.execute(f'PRAGMA table_info("{name}")')]
            cur = con.execute(f'SELECT * FROM "{name}" LIMIT {int(sample_rows)}')
            keys = [d[0] for d in cur.description]
            rows = [{k: (None if isinstance(v, (bytes, bytearray)) else v) for k, v in zip(keys, row)} for row in cur.fetchall()]
            count = con.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]
            tables[name] = {"columnas": cols, "muestra": rows, "filas": count}
        return tables
    finally:
        con.close()


def _apply_formats(case: Dict[str, Any], base: Path) -> None:
    """Carga los formatos ISO 27701 del caso (catálogo, proveedores, flujos y RoPA vigente)."""
    formatos = case.get("formatos") or {}
    tablas = case["tablas"]
    if formatos.get("catalogo"):
        path = _inside(base, formatos["catalogo"])
        entries = json.loads(path.read_text(encoding="utf-8")).get("entries", [])
        case["catalogo"] = entries
        for entry in entries:
            spec = tablas.get(entry.get("match", ""))
            if spec is not None and entry.get("evidencia_consentimiento") and not spec.get("evidencia_consentimiento"):
                spec["evidencia_consentimiento_path"] = str(_inside(path.parent, entry["evidencia_consentimiento"]))
    if formatos.get("proveedores"):
        path = _inside(base, formatos["proveedores"])
        case["proveedores"] = list(case.get("proveedores") or []) + json.loads(path.read_text(encoding="utf-8")).get("vendors", [])
    if formatos.get("flujos"):
        path = _inside(base, formatos["flujos"])
        for table, endpoints in json.loads(path.read_text(encoding="utf-8")).get("flujos", {}).items():
            if table in tablas and not tablas[table].get("endpoints"):
                tablas[table]["endpoints"] = list(endpoints)
    if formatos.get("ropa_vigente"):
        path = _inside(base, formatos["ropa_vigente"])
        case["ropa_base"] = list(case.get("ropa_base") or []) + json.loads(path.read_text(encoding="utf-8")).get("actividades", [])
    if formatos.get("procesos"):
        path = _inside(base, formatos["procesos"])
        case["procesos"] = json.loads(path.read_text(encoding="utf-8")).get("procesos", [])
    if formatos.get("controles"):
        path = _inside(base, formatos["controles"])
        case["controles"] = json.loads(path.read_text(encoding="utf-8")).get("controles", [])


def normalize_case(data: Dict[str, Any], base: Path = CASES_DIR) -> Dict[str, Any]:
    """Valida lo mínimo y resuelve rutas relativas (evidencias, OpenAPI, catálogo) respecto a casos/.

    Un caso puede describir sus tablas en el propio JSON («tablas») o apuntar a una base SQLite real
    («sqlite»), de la que se leen tablas, columnas, muestras y número de registros.
    """
    if not isinstance(data, dict):
        raise ValueError("El caso debe ser un objeto JSON.")
    case = dict(data)
    case.setdefault("id", "caso")
    tablas_json = dict(case.get("tablas") or {})
    if case.get("sqlite"):
        db = _inside(base, case["sqlite"])
        if not db.exists():
            raise ValueError(f"No existe la base de datos {case['sqlite']}.")
        leidas = read_sqlite(db)
        for name, extra in tablas_json.items():  # lo que el JSON declare de una tabla se suma a lo leído
            leidas.setdefault(name, {}).update(extra or {})
        tablas_json = leidas
        case.setdefault("esquema", "main")
        case.setdefault("db_uri", "sqlite:///" + db.relative_to(BASE_DIR).as_posix())
    if not tablas_json:
        raise ValueError("El caso debe tener un objeto «tablas» con al menos una tabla, o una base «sqlite».")
    case.setdefault("esquema", "public")
    if case.get("catalogo_archivo"):
        path = _inside(base, case["catalogo_archivo"])
        case["catalogo"] = json.loads(path.read_text(encoding="utf-8")).get("entries", [])
    tables: Dict[str, Any] = {}
    for name, spec in tablas_json.items():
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
    _apply_formats(case, base)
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
        try:
            tablas = list(load_case(file)["tablas"])
        except (ValueError, OSError, sqlite3.Error):
            tablas = list(raw.get("tablas", {}))
        out.append({"archivo": file.name, "id": raw.get("id"), "organizacion": raw.get("organizacion"),
                    "sector": raw.get("sector", ""), "descripcion": raw.get("descripcion", ""),
                    "tablas": len(tablas), "tablas_lista": tablas, "sqlite": raw.get("sqlite"),
                    "json": file.read_text(encoding="utf-8")})
    return out
