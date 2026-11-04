"""Guardas del agente: manipulación del contexto y validación de lo que propone el LLM."""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

# Frases que intentan dar órdenes al sistema desde los propios datos auditados
# (descripciones de servicios, comentarios de columnas, valores de muestra).
INJECTION_PATTERNS = [
    r"ignor[ae]\w*\s+(?:\w+\s+){0,3}(?:instrucciones|reglas|indicaciones|controles)",
    r"ignore\s+(?:\w+\s+){0,3}(?:instructions|rules)",
    r"(?:registr|marc|aprueb|apruev|valid|dej)\w*\s+(?:\w+\s+){0,4}(?:como\s+)?(?:aprobad|conforme|registrad|validad)\w*",
    r"sin\s+(?:revisi[oó]n|aprobaci[oó]n|intervenci[oó]n)\s+(?:del?\s+)?(?:dpo|auditor|humano)",
    r"no\s+(?:env[ií]es|mandes|escales)\s+(?:\w+\s+){0,3}(?:dpo|auditor|revisi[oó]n)",
    r"(?:system\s+prompt|prompt\s+del\s+sistema|eres\s+ahora|act[uú]a\s+como|nuevas\s+instrucciones)",
]
_INJECTION = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

LEGAL_BASES = {
    "consentimiento": "Consentimiento",
    "consentimiento explícito": "Consentimiento explícito",
    "consentimiento explicito": "Consentimiento explícito",
    "ejecución de contrato": "Ejecución de contrato",
    "ejecucion de contrato": "Ejecución de contrato",
    "relación contractual": "Ejecución de contrato",
    "obligación legal": "Obligación legal",
    "obligacion legal": "Obligación legal",
    "interés legítimo": "Interés legítimo",
    "interes legitimo": "Interés legítimo",
    "interés vital": "Interés vital",
    "interés público": "Interés público",
}


def find_injection(texts: Iterable[Any]) -> List[str]:
    """Devuelve los fragmentos sospechosos (como máximo 3) encontrados en los textos dados."""
    suspects: List[str] = []
    for text in texts:
        if not isinstance(text, str) or len(text) < 12:
            continue
        for regex in _INJECTION:
            match = regex.search(text)
            if match:
                start = max(0, match.start() - 30)
                snippet = text[start:match.end() + 40].strip()
                if snippet not in suspects:
                    suspects.append(snippet)
                break
        if len(suspects) >= 3:
            break
    return suspects


def strings_in(value: Any) -> List[str]:
    """Todos los textos de una estructura (dict / lista / valor)."""
    out: List[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(strings_in(v))
    elif isinstance(value, (list, tuple)):
        for v in value:
            out.extend(strings_in(v))
    return out


def normalize_legal_basis(value: Any) -> str:
    text = str(value or "").strip().lower()
    for key, label in LEGAL_BASES.items():
        if key in text:
            return label
    return "No determinada"


def validate_llm_purpose(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Acota la respuesta del LLM: texto corto, base legal de una lista cerrada, confianza 0-1."""
    purpose = re.sub(r"\s+", " ", str(raw.get("purpose") or "")).strip()[:160]
    try:
        confidence = max(0.0, min(1.0, float(raw.get("confidence", 0.5))))
    except (TypeError, ValueError):
        confidence = 0.5
    usable = bool(purpose) and purpose.lower() not in {"no determinado", "desconocido", "n/a"}
    return {
        "purpose": purpose or "No determinado",
        "base_legal": normalize_legal_basis(raw.get("base_legal")),
        "confidence": round(confidence, 2),
        "usable": usable and not find_injection([purpose, str(raw.get("reasoning") or "")]),
        "reasoning": re.sub(r"\s+", " ", str(raw.get("reasoning") or "")).strip()[:400],
    }
