"""Panel web: rutas, auditoría en streaming, cola del DPO e informe."""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import dashboard
from agente import OllamaReasoner, build_agent
from agente.cases import CASES_DIR


@pytest.fixture
def server(tmp_path, monkeypatch):
    agent, info = build_agent(out_dir=tmp_path, reasoner=OllamaReasoner(enabled=False))
    monkeypatch.setitem(dashboard.STATE, "agent", agent)
    monkeypatch.setitem(dashboard.STATE, "info", {"agente": "AGT-DATA-INV-01", "consentimiento": info["consentimiento"]})
    monkeypatch.setitem(dashboard.STATE, "results", {})
    monkeypatch.setattr(dashboard, "OUT_DIR", tmp_path)
    monkeypatch.setattr(dashboard, "STEP_PAUSE", 0)
    monkeypatch.setattr(dashboard, "export_pdf", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("sin navegador en pruebas")))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.PanelHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()


def _get(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.status, r.headers.get("Content-Type"), r.read()


def _post(url, payload):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode("utf-8")


def test_panel_and_cases(server):
    status, ctype, body = _get(server + "/")
    assert status == 200 and b"Inventario de Datos" in body
    casos = json.loads(_get(server + "/api/casos")[2])
    assert {"tiendaandina", "clubfit", "libreriasur"} <= {c["id"] for c in casos}
    estado = json.loads(_get(server + "/api/estado")[2])
    assert estado["agente"] == "AGT-DATA-INV-01" and estado["pendientes"] == 0


def test_audit_stream_queue_decision_and_report(server):
    raw = (CASES_DIR / "caso_clubfit.json").read_text(encoding="utf-8")
    lines = [json.loads(x) for x in _post(server + "/api/auditar", {"json": raw}).splitlines() if x.strip()]
    assert lines[0]["tipo"] == "evento" and lines[-1]["tipo"] == "resultado"
    result = lines[-1]["registro"]
    pend = json.loads(_get(server + "/api/pendientes")[2])
    assert len(pend) == 3 and all(p["observaciones"] for p in pend)
    out = json.loads(_post(server + "/api/decidir", {"ticket": pend[0]["ticket"], "accion": "aprobar", "dpo": "dpo@x"}))
    assert out["ok"] and len(out["pendientes"]) == 2
    with pytest.raises(urllib.error.HTTPError):
        _post(server + "/api/decidir", {"ticket": pend[0]["ticket"], "accion": "aprobar"})
    status, ctype, body = _get(server + f"/api/informe?id={result['audit_id']}")
    assert status == 200 and "text/html" in ctype and b"Aprobado por el DPO" in body


def test_invalid_case_is_rejected(server):
    with pytest.raises(urllib.error.HTTPError) as err:
        _post(server + "/api/auditar", {"json": "{\"tablas\": {}}"})
    assert err.value.code == 400


def test_password_protects_panel_when_configured(server, monkeypatch):
    import base64
    monkeypatch.setattr(dashboard, "AUTH", {"user": "dpo", "password": "secreta"})
    with pytest.raises(urllib.error.HTTPError) as err:
        _get(server + "/api/estado")
    assert err.value.code == 401
    req = urllib.request.Request(server + "/api/estado", headers={"Authorization": "Basic " + base64.b64encode(b"dpo:secreta").decode()})
    with urllib.request.urlopen(req, timeout=30) as r:
        assert r.status == 200
    assert json.loads(_get(server + "/salud")[2])["ok"] is True
