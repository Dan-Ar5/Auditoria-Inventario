"""
Panel web local del Agente de Inventario y Datos (AGT-DATA-INV-01).

Muestra en el navegador el inventario paso a paso (por tabla), el RoPA resultante y la cola del
DPO para aprobar o rechazar. Solo usa la biblioteca estándar de Python.

Uso:
  python dashboard.py                  # con Llama 3 si Ollama está abierto
  python dashboard.py --sin-llm        # sin Ollama (las tablas sin finalidad igual van al DPO)
  python dashboard.py --sin-consentimiento   # sin consultar al Supervisor de Consentimientos
  python dashboard.py --conservar      # mantiene la cola del DPO de sesiones anteriores
"""
from __future__ import annotations

import argparse
import base64
import hmac
import os
import hashlib
import json
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

from agente import OllamaReasoner, build_agent, export_pdf, list_cases, normalize_case, render_html, summarize
from agente.cases import CASES_DIR
from agente.qa import answer as pims_answer

BASE_DIR = Path(__file__).resolve().parent
PANEL_HTML = BASE_DIR / "panel" / "index.html"
OUT_DIR = BASE_DIR / "out" / "panel"
MAX_BODY = 400_000
STEP_PAUSE = float(os.environ.get("PANEL_PAUSA", "0.12"))  # segundos entre pasos en pantalla

# Usuario y contraseña del panel cuando se publica en la web (variables PANEL_USUARIO y PANEL_CLAVE).
AUTH: Dict[str, str] = {}

STATE: Dict[str, Any] = {"agent": None, "info": {}, "results": {}, "lock": threading.Lock()}


class PanelHandler(BaseHTTPRequestHandler):
    server_version = "AGT-DATA-INV-01-Panel"

    def _json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("La solicitud es demasiado grande.")
        return json.loads(self.rfile.read(length).decode("utf-8") or "{}")

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - firma de la clase base
        pass

    def _authorized(self) -> bool:
        """Con PANEL_USUARIO y PANEL_CLAVE definidos, el panel pide usuario y contraseña (HTTP Basic)."""
        if not AUTH or urlparse(self.path).path == "/salud":
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, _, password = base64.b64decode(header[6:]).decode("utf-8").partition(":")
            except (ValueError, UnicodeDecodeError):
                user, password = "", ""
            if hmac.compare_digest(user, AUTH["user"]) and hmac.compare_digest(password, AUTH["password"]):
                return True
        body = "Acceso restringido: ingresa el usuario y la contraseña del panel.".encode("utf-8")
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="PIMS UNSA", charset="UTF-8"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return False

    # ------------------------------------------------------------------ rutas
    def do_GET(self) -> None:  # noqa: N802
        if not self._authorized():
            return
        url = urlparse(self.path)
        if url.path == "/salud":
            self._json({"ok": True})
        elif url.path in ("/", "/index.html"):
            body = PANEL_HTML.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif url.path == "/api/estado":
            agent = STATE["agent"]
            self._json({**STATE["info"], "llm": agent.reasoner.model if agent.reasoner.is_available() else None,
                        "pendientes": len(agent.hitl_queue.list_pending())})
        elif url.path == "/api/casos":
            self._json(list_cases(CASES_DIR))
        elif url.path == "/api/bpmn":
            query = parse_qs(url.query)
            result = STATE["results"].get(query.get("id", [""])[0])
            proc = next((p for p in (result or {}).get("procesos", []) if p["id"] == query.get("p", [""])[0]), None)
            if not proc:
                self._json({"error": "Proceso no encontrado en esta sesión."}, 404)
                return
            body = proc["bpmn"].encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{proc["id"]}.bpmn"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif url.path == "/api/formatos":
            self._json(self._formats(parse_qs(url.query).get("caso", ["unsa"])[0]))
        elif url.path == "/api/pendientes":
            self._json(self._pending())
        elif url.path == "/api/decisiones":
            self._json(self._decisions())
        elif url.path == "/api/informe":
            query = parse_qs(url.query)
            result = STATE["results"].get(query.get("id", [""])[0])
            if not result:
                self._json({"error": "Informe no encontrado en esta sesión."}, 404)
                return
            self._report(result, download=query.get("descargar", ["0"])[0] == "1")
        else:
            self._json({"error": "Ruta no encontrada."}, 404)

    def do_POST(self) -> None:  # noqa: N802
        if not self._authorized():
            return
        try:
            data = self._body()
        except (ValueError, json.JSONDecodeError) as exc:
            self._json({"error": str(exc)}, 400)
            return
        if self.path == "/api/auditar":
            self._audit(data)
        elif self.path == "/api/decidir":
            self._decide(data)
        elif self.path == "/api/preguntar":
            self._ask(data)
        else:
            self._json({"error": "Ruta no encontrada."}, 404)

    # ------------------------------------------------------------------ auditoría en vivo
    def _audit(self, data: Dict[str, Any]) -> None:
        try:
            case = normalize_case(json.loads(str(data.get("json") or "")), CASES_DIR)
        except (ValueError, json.JSONDecodeError, TypeError) as exc:
            self._json({"error": f"Los datos del caso no son válidos: {exc}"}, 400)
            return
        if not STATE["lock"].acquire(blocking=False):
            self._json({"error": "Ya hay una auditoría en curso; espera a que termine."}, 409)
            return
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()

            def send(payload: Dict[str, Any]) -> None:
                self.wfile.write((json.dumps(payload, ensure_ascii=False, default=str) + "\n").encode("utf-8"))
                self.wfile.flush()

            def event(e: Dict[str, Any]) -> None:
                send({"tipo": "evento", **e})
                time.sleep(STEP_PAUSE)  # pausa breve para que el avance se pueda seguir en pantalla

            try:
                result = STATE["agent"].audit_case(case, on_event=event)
                STATE["results"][result["audit_id"]] = result
                STATE["last"] = result
                send({"tipo": "resultado", "registro": result})
            except ConnectionError:  # el navegador cerró la conexión
                return
            except Exception as exc:  # noqa: BLE001 - se informa al panel en lugar de cortar la conexión
                send({"tipo": "error", "mensaje": f"{type(exc).__name__}: {exc}"})
        finally:
            STATE["lock"].release()
            self.close_connection = True

    # ------------------------------------------------------------------ informe PDF
    def _report(self, result: Dict[str, Any], download: bool) -> None:
        result["summary"] = summarize(result)
        state = "".join(a["audit_controls"]["A.1.2.9_ropa_status"][:2] for a in result["assets"])
        key = hashlib.sha1(state.encode()).hexdigest()[:8]
        name = f"inventario_{result['audit_id']}.pdf"
        target = OUT_DIR / "informes" / f"{result['audit_id']}_{key}.pdf"
        try:
            if not target.exists():
                export_pdf(result, target)
            body, ctype = target.read_bytes(), "application/pdf"
            disposition = f'{"attachment" if download else "inline"}; filename="{name}"'
        except (RuntimeError, OSError, subprocess.SubprocessError):
            # Sin navegador en el servidor (p. ej., Render): se entrega el informe en HTML para guardarlo como PDF desde el navegador.
            body, ctype = render_html(result, print_button=True, auto_print=download).encode("utf-8"), "text/html; charset=utf-8"
            disposition = "inline"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Disposition", disposition)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ------------------------------------------------------------------ PIMS: preguntas y formatos
    def _ask(self, data: Dict[str, Any]) -> None:
        result = STATE["results"].get(str(data.get("audit_id") or "")) or STATE.get("last")
        if not result:
            self._json({"error": "Primero audita una organización."}, 400)
            return
        result["summary"] = summarize(result)
        self._json(pims_answer(str(data.get("pregunta") or ""), result, STATE["agent"].reasoner))

    @staticmethod
    def _formats(case_id: str) -> Dict[str, Any]:
        """Formatos ISO 27701 del caso (los que alimentan al agente) para verlos desde el panel."""
        out = []
        for file in sorted(CASES_DIR.glob("caso_*.json")):
            raw = json.loads(file.read_text(encoding="utf-8"))
            if raw.get("id") != case_id:
                continue
            for key, rel in (raw.get("formatos") or {}).items():
                path = (CASES_DIR / rel).resolve()
                if path.is_relative_to(BASE_DIR) and path.exists():
                    doc = json.loads(path.read_text(encoding="utf-8"))
                    items = doc.get("entries") or doc.get("vendors") or doc.get("actividades") or doc.get("flujos") or []
                    out.append({"clave": key, "formato": doc.get("formato", key), "control": doc.get("control", ""),
                                "registros": len(items), "contenido": doc})
        return {"caso": case_id, "formatos": out}

    # ------------------------------------------------------------------ cola del DPO
    @staticmethod
    def _pending():
        items = []
        for item in STATE["agent"].hitl_queue.list_pending():
            r = item["record"]
            order = ["Baja", "Media", "Alta", "Crítica"]
            sens = [i["sensitivity"] for i in r["pii_detected"]]
            items.append({
                "ticket": item["ticket"],
                "audit_id": r.get("audit_id"),
                "organizacion": r.get("organization") or "",
                "activo": r["asset_name"],
                "creado": item["created_at"],
                "sensibilidad": max(sens, key=order.index) if sens else None,
                "finalidad": r["audit_controls"]["A.1.2.2_purpose"],
                "base_legal": r["audit_controls"]["A.1.2.2_base_legal"],
                "campos": [i["field"] for i in r["pii_detected"]],
                "observaciones": [{"codigo": f["codigo"], "severidad": f["severidad"], "detalle": f["detalle"]}
                                  for f in r["findings"]],
            })
        return items

    @staticmethod
    def _decisions():
        """Historial de decisiones del DPO, de la más reciente a la más antigua."""
        items = []
        for item in STATE["agent"].hitl_queue.pending:
            d = item.get("decision")
            if not d:
                continue
            r = item["record"]
            items.append({"ticket": item["ticket"], "activo": r["asset_name"], "organizacion": r.get("organization") or "",
                          "estado": d["status"], "dpo": d["approver"], "nota": d.get("note") or "", "fecha": d["decided_at"]})
        return sorted(items, key=lambda x: x["fecha"], reverse=True)

    def _decide(self, data: Dict[str, Any]) -> None:
        hitl = STATE["agent"].hitl_queue
        ticket = str(data.get("ticket") or "")
        approver = str(data.get("dpo") or "dpo@panel").strip()[:120]
        note = str(data.get("nota") or "").strip()[:500]
        action = data.get("accion")
        if action not in ("aprobar", "rechazar"):
            self._json({"error": "Acción no válida."}, 400)
            return
        ok = (hitl.approve if action == "aprobar" else hitl.reject)(ticket, approver, note)
        if not ok:
            self._json({"error": "El ticket no existe o ya fue decidido."}, 409)
            return
        approved = hitl.consolidate()
        self._json({"ok": True, "aprobados": len(approved), "pendientes": self._pending(), "decisiones": self._decisions()})


def main() -> None:
    parser = argparse.ArgumentParser(description="Panel web del Agente de Inventario y Datos")
    parser.add_argument("--sin-llm", action="store_true", help="no usar Ollama")
    parser.add_argument("--sin-consentimiento", action="store_true", help="no consultar al Supervisor de Consentimientos")
    parser.add_argument("--puerto", type=int, default=int(os.environ.get("PORT", 8766)))
    parser.add_argument("--host", default=os.environ.get("PANEL_HOST", "127.0.0.1"),
                        help="0.0.0.0 para publicarlo en un servidor")
    parser.add_argument("--conservar", action="store_true", help="mantener la cola de sesiones anteriores")
    parser.add_argument("--no-abrir", action="store_true", help="no abrir el navegador automáticamente")
    args = parser.parse_args()

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if not args.conservar:
        for stale in ("pending_reviews.json", "governance_log.json", "ropa_final.json"):
            (OUT_DIR / stale).unlink(missing_ok=True)

    agent, info = build_agent(out_dir=OUT_DIR, reasoner=OllamaReasoner(enabled=not args.sin_llm),
                              consent=not args.sin_consentimiento)
    STATE["agent"] = agent
    STATE["info"] = {"agente": "AGT-DATA-INV-01", "consentimiento": info["consentimiento"],
                     "proveedores": info["proveedores"]}

    if os.environ.get("PANEL_USUARIO") and os.environ.get("PANEL_CLAVE"):
        AUTH.update(user=os.environ["PANEL_USUARIO"], password=os.environ["PANEL_CLAVE"])
    server = ThreadingHTTPServer((args.host, args.puerto), PanelHandler)
    url = f"http://127.0.0.1:{args.puerto}"
    print(f"Panel listo en {url}  (IA: {info['llm'] or 'no disponible'}; "
          f"consentimientos: {'conectado' if info['consentimiento'] else 'no disponible'})")
    print(f"Escuchando en {args.host}:{args.puerto}" + (" · con usuario y contraseña" if AUTH else ""))
    print("Ctrl+C para detenerlo.")
    if not args.no_abrir:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPanel detenido.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
