"""Conexión opcional con el Agente Supervisor de Consentimientos (AGT-CONSENT-01).

Cuando una actividad del inventario se apoya en el consentimiento, el inventario puede pedir al
agente de consentimientos que revise la evidencia (formulario o política) de esa actividad.

- El agente de consentimientos se usa tal cual, desde su propia carpeta y con su propio entorno de
  Python, en un proceso aparte: no se copia ni se modifica nada de su código.
- Sus archivos de salida (cola y bitácora) se escriben dentro de la carpeta out/ de este proyecto.
- Si no está disponible, el inventario funciona igual y lo indica como «no verificado».

Ubicación: variable CONSENT_AGENT_DIR o, por defecto, la carpeta hermana «Auditoria»; si no existe, la
carpeta «_consentimiento» dentro de este proyecto (la que descarga la versión web al construir).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

BASE_DIR = Path(__file__).resolve().parent.parent
MARK = "@@CONSENT_JSON@@"

_SCRIPT = r"""
import json, sys
from pathlib import Path
from agente import OllamaReasoner, build_agent
evidence, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
agent, _ = build_agent(mode="local", out_dir=out_dir, reasoner=OllamaReasoner(enabled=False), include_pdfs=False)
r = agent.audit_evidence(evidence.read_text(encoding="utf-8"), evidence.name)
summary = {
    "audit_id": r["audit_id"],
    "organizacion": r["subject"]["organization"],
    "overall_status": r["overall_status"],
    "review_status": r["review_status"],
    "excepcion": r["fail_fast"]["justification"] if r["fail_fast"]["exception_applies"] else None,
    "motivo": r["hitl_trigger"]["reason"],
    "dominios": [{"dominio": d["domain"], "dictamen": d["dictamen"], "hallazgo": d.get("hallazgo", "")}
                 for d in r["domains"] if d.get("controls")],
    "acciones": r.get("corrective_actions", [])[:3],
}
print("@@CONSENT_JSON@@" + json.dumps(summary, ensure_ascii=False))
"""


class ConsentBridge:
    def __init__(self, root: Optional[str | Path] = None, out_dir: Optional[str | Path] = None,
                 timeout: float = 180.0) -> None:
        env = os.environ.get("CONSENT_AGENT_DIR")
        default = BASE_DIR.parent / "Auditoria"
        if not default.exists() and (BASE_DIR / "_consentimiento").exists():
            default = BASE_DIR / "_consentimiento"
        self.root = Path(root or env or default).resolve()
        self.out_dir = Path(out_dir or BASE_DIR / "out" / "consentimiento").resolve()
        self.timeout = timeout
        self._cache: Dict[str, Dict[str, Any]] = {}

    def available(self) -> bool:
        return (self.root / "agente" / "factory.py").exists() and (self.root / "config" / "consent_rules.json").exists()

    def python(self) -> str:
        for candidate in (self.root / ".venv" / "Scripts" / "python.exe", self.root / ".venv" / "bin" / "python"):
            if candidate.exists():
                return str(candidate)
        return sys.executable

    def verify(self, evidence_path: str | Path) -> Dict[str, Any]:
        evidence = Path(evidence_path).resolve()
        if not evidence.exists():
            return {"disponible": False, "estado": "SIN_EVIDENCIA", "detalle": f"No existe la evidencia {evidence.name}."}
        if not self.available():
            return {"disponible": False, "estado": "NO_VERIFICADO",
                    "detalle": "El agente de consentimientos no está instalado junto a este proyecto."}
        key = f"{evidence}:{evidence.stat().st_mtime_ns}"
        if key in self._cache:
            return dict(self._cache[key], cache=True)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
        env.pop("PYTHONPATH", None)
        try:
            proc = subprocess.run([self.python(), "-B", "-c", _SCRIPT, str(evidence), str(self.out_dir)],
                                  cwd=str(self.root), env=env, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=self.timeout)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"disponible": False, "estado": "NO_VERIFICADO", "detalle": f"No se pudo ejecutar: {exc}"}
        line = next((ln for ln in proc.stdout.splitlines() if ln.startswith(MARK)), None)
        if proc.returncode != 0 or line is None:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:] or ["sin detalle"]
            return {"disponible": False, "estado": "NO_VERIFICADO", "detalle": f"El agente de consentimientos falló: {tail[0][:200]}"}
        summary = json.loads(line[len(MARK):])
        result = {"disponible": True, "estado": summary["overall_status"], "evidencia": evidence.name,
                  "fuente": "AGT-CONSENT-01", **summary}
        self._cache[key] = result
        return result
