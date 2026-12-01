from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

SYSTEM_PROMPT = """Eres el Agente Especializado de Inventario de Datos para Auditoría de Sistemas.
Tu misión es identificar, catalogar y asociar propósitos a cualquier flujo o repositorio de PII.

PROTOCOLO DE EJECUCIÓN:
1. EXPLORACIÓN:
   - Conéctate al MCP Server de base de datos e inspecciona el esquema objetivo.
   - Detecta nombres de tablas/columnas sospechosas de almacenar PII.
2. CLASIFICACIÓN (Control A.1.2.9):
   - Mapea las columnas a categorías estándar: PII Básico, Financiero, Sensible/Biométrico.
   - Identifica el propósito de negocio (Control A.1.2.2) cruzando la información con la configuración del servicio.
3. MAPEO DE TRANSFERENCIAS (Control A.1.5.4):
   - Si detectas endpoints salientes, determina el destino y el proveedor asociado.
4. GOBERNANZA Y HITL:
   - Si el propósito es ambiguo o se detecta una nueva actividad de tratamiento no registrada previamente, NO la des por válida de forma autónoma.
   - Genera una alerta estructurada dirigida al Panel de Aprobación Humana (DPO/HITL).

Responde SIEMPRE en JSON válido, sin texto adicional."""

PURPOSE_SCHEMA = {
    "type": "object",
    "properties": {
        "purpose": {"type": "string"},
        "base_legal": {"type": "string"},
        "confidence": {"type": "number"},
        "ambiguous": {"type": "boolean"},
        "reasoning": {"type": "string"},
    },
    "required": ["purpose", "base_legal", "confidence", "ambiguous"],
}

REACT_SCHEMA = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "action": {"type": "string"},
        "action_input": {"type": "object"},
        "final_answer": {"type": "object"},
    },
}


class OllamaReasoner:
    """Cliente mínimo para Ollama con fallback determinista."""

    def __init__(self, model: Optional[str] = None, host: Optional[str] = None, timeout: float = 90.0,
                 enabled: bool = True) -> None:
        # llama3 acertó más que llama3.1 en las pruebas del grupo; se puede cambiar con OLLAMA_MODEL.
        self.model = model or os.environ.get("OLLAMA_MODEL", "llama3")
        self.host = (host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")).rstrip("/")
        self.timeout = timeout
        self.enabled = enabled
        self._available: Optional[bool] = None

    def is_available(self) -> bool:
        if not self.enabled:
            return False
        if self._available is not None:
            return self._available
        self._available = self._probe()
        return self._available

    def _probe(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.host}/api/tags", timeout=2.0) as response:
                if response.status != 200:
                    return False
                names = [m.get("name", "") for m in json.loads(response.read().decode("utf-8")).get("models", [])]
                return any(n == self.model or n.split(":")[0] == self.model for n in names)
        except (urllib.error.URLError, OSError, ValueError):
            return False

    def infer_purpose(self, asset_name: str, context: Dict[str, Any]) -> Dict[str, Any]:
        user_prompt = (
            f"Activo: {asset_name}\n"
            f"Contexto del servicio: {json.dumps(context, ensure_ascii=False)}\n"
            "Determina el propósito de negocio, la base legal y si el propósito es ambiguo."
        )
        result = self._chat(user_prompt, PURPOSE_SCHEMA) if self.is_available() else None
        if result is None:
            return self._fallback(context)
        result.setdefault("confidence", 0.5)
        result.setdefault("ambiguous", True)
        result.setdefault("base_legal", context.get("base_legal", "No declarada"))
        result.setdefault("reasoning", "Inferido por el LLM local (Ollama).")
        return result

    def chat_json(self, system_prompt: str, user_prompt: str, schema: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Consulta con un prompt de sistema propio (lo usa «Pregúntale al PIMS»)."""
        if not self.is_available():
            return None
        return self._chat(user_prompt, schema, system_prompt)

    def _chat(self, user_prompt: str, schema: Dict[str, Any], system_prompt: str = SYSTEM_PROMPT) -> Optional[Dict[str, Any]]:
        body = json.dumps({
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": schema,
            "options": {"temperature": 0},
            "keep_alive": "2h",  # mantiene el modelo cargado durante la demostración
        }).encode("utf-8")
        request = urllib.request.Request(
            f"{self.host}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.loads(response.read().decode("utf-8"))
            return json.loads(payload["message"]["content"])
        except (urllib.error.URLError, OSError, KeyError, json.JSONDecodeError):
            return None

    @staticmethod
    def _fallback(context: Dict[str, Any]) -> Dict[str, Any]:
        declared = (context.get("purpose_declared") or "").strip()
        if declared:
            return {
                "purpose": declared,
                "base_legal": context.get("base_legal", "No declarada"),
                "confidence": 0.6,
                "ambiguous": False,
                "reasoning": "Propósito declarado en la configuración del servicio (fallback sin LLM).",
            }
        return {
            "purpose": "No determinado",
            "base_legal": "No determinada",
            "confidence": 0.2,
            "ambiguous": True,
            "reasoning": "Sin propósito declarado y LLM no disponible (fallback).",
        }


class OllamaReAct:
    """Ciclo ReAct acotado sobre las herramientas MCP (Thought -> Action -> Observation)."""

    def __init__(self, reasoner: Optional[OllamaReasoner] = None, max_steps: int = 5) -> None:
        self.reasoner = reasoner or OllamaReasoner()
        self.max_steps = max_steps

    def run(
        self,
        task: str,
        tools: List[Dict[str, str]],
        executor: Callable[[str, Dict[str, Any]], Any],
    ) -> Dict[str, Any]:
        if not self.reasoner.is_available():
            return {"status": "llm_unavailable", "steps": [], "final_answer": None}

        scratchpad: List[Dict[str, Any]] = []
        tool_names = ", ".join(tool["name"] for tool in tools)
        for _ in range(self.max_steps):
            prompt = (
                f"TAREA: {task}\n"
                f"HERRAMIENTAS DISPONIBLES: {tool_names}\n"
                f"HISTORIAL: {json.dumps(scratchpad, ensure_ascii=False)}\n"
                "Responde con thought, action y action_input, o bien con final_answer."
            )
            decision = self.reasoner._chat(prompt, REACT_SCHEMA)
            if decision is None:
                return {"status": "llm_error", "steps": scratchpad, "final_answer": None}

            if decision.get("final_answer"):
                return {"status": "completed", "steps": scratchpad, "final_answer": decision["final_answer"]}

            action = decision.get("action")
            action_input = decision.get("action_input") or {}
            if not action or action not in {tool["name"] for tool in tools}:
                return {"status": "invalid_action", "steps": scratchpad, "final_answer": None}

            observation = executor(action, action_input)
            scratchpad.append({
                "thought": decision.get("thought"),
                "action": action,
                "action_input": action_input,
                "observation": observation,
            })

        return {"status": "max_steps", "steps": scratchpad, "final_answer": None}
