from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

# Taxonomía por defecto (la misma que config/pii_rules.json). Las palabras clave se comparan con
# palabras completas del nombre de la columna; el sufijo * indica prefijo. Así «user_agent» ya no
# se confunde con «edad» (age) ni «company» con un número de tarjeta (pan).
DEFAULT_FIELD_RULES: List[Dict[str, Any]] = [
    {"keywords": ["dni", "cedula", "ci", "documento", "doc_identidad", "documento_identidad", "nro_documento", "pasaporte", "ruc", "nif", "curp", "ssn", "rut", "cpf", "carne_extranjeria"], "category": "Identificación Gubernamental", "sensitivity": "Alta", "pii_class": "PII Básico"},
    {"keywords": ["email", "e_mail", "correo*", "mail"], "category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"keywords": ["telefono*", "celular", "phone", "movil", "whatsapp"], "category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"keywords": ["nombre*", "apellido*", "razon_social", "full_name", "first_name", "last_name"], "category": "Identificación Personal", "sensitivity": "Alta", "pii_class": "PII Básico"},
    {"keywords": ["ip", "direccion_ip", "mac", "device_id", "id_dispositivo", "cookie*", "user_agent"], "category": "Identificador en Línea", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"keywords": ["direccion*", "domicilio", "address", "ubicacion", "distrito", "geolocalizacion", "latitud", "longitud"], "category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"keywords": ["fecha_nac*", "nacimiento", "birth*", "edad", "age", "birthday"], "category": "Identificación Personal", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"keywords": ["tarjeta*", "card", "card_number", "pan", "cvv", "cvc", "iban", "cuenta*", "num_cuenta", "clabe", "swift", "cci"], "category": "Financiera", "sensitivity": "Crítica", "pii_class": "Financiero"},
    {"keywords": ["saldo*", "monto", "importe", "ingreso*", "sueldo", "salario", "balance", "deuda*", "credito", "credito_financiero"], "category": "Financiera", "sensitivity": "Alta", "pii_class": "Financiero"},
    {"keywords": ["huella*", "fingerprint", "biometr*", "rostro*", "face", "facial", "iris", "retina", "adn", "dna", "voz"], "category": "Biométrica", "sensitivity": "Crítica", "pii_class": "Sensible/Biométrico"},
    {"keywords": ["salud", "medic*", "diagnost*", "enfermedad*", "eps", "sangre", "sanguineo", "grupo_sanguineo", "discapacidad", "alergia*", "historia_clinica", "receta*"], "category": "Salud", "sensitivity": "Crítica", "pii_class": "Sensible/Biométrico"},
    {"keywords": ["genero", "religion", "orientacion*", "etnia", "politic*", "sindica*"], "category": "Categoría Especial", "sensitivity": "Alta", "pii_class": "Sensible/Biométrico"},
    {"keywords": ["password", "passwd", "contrasena", "hash", "token", "secret*", "api_key", "clave"], "category": "Credencial de Acceso", "sensitivity": "Crítica", "pii_class": "Sensible/Biométrico"},
    {"keywords": ["usuario*", "username", "user_id", "account_id", "login", "cui", "codigo_universitario", "codigo_estudiante"], "category": "Identificador Técnico", "sensitivity": "Baja", "pii_class": "PII Básico"},
]

DEFAULT_VALUE_RULES: Dict[str, str] = {
    "EMAIL": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    "CREDIT_CARD": r"^\d{13,19}$",
    "DNI_PE": r"^\d{8}$",
    "IP": r"^\d{1,3}(\.\d{1,3}){3}$",
    "IBAN": r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$",
    "PHONE": r"^\+?\d[\d\s-]{6,14}$",
}

DATE_VALUE = re.compile(r"^\d{4}-\d{2}(-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?)?$")  # fechas y periodos

# Cómo se clasifica un dato hallado por su valor (cuando el nombre de la columna no lo delataba).
VALUE_CATEGORY: Dict[str, Dict[str, str]] = {
    "EMAIL": {"category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    "CREDIT_CARD": {"category": "Financiera", "sensitivity": "Crítica", "pii_class": "Financiero"},
    "DNI_PE": {"category": "Identificación Gubernamental", "sensitivity": "Alta", "pii_class": "PII Básico"},
    "IP": {"category": "Identificador en Línea", "sensitivity": "Media", "pii_class": "PII Básico"},
    "IBAN": {"category": "Financiera", "sensitivity": "Crítica", "pii_class": "Financiero"},
    "PHONE": {"category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
}


def _strip_accents(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")


def luhn_ok(number: str) -> bool:
    """Valida el dígito de control de una tarjeta (evita confundir cualquier número largo con una tarjeta)."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _keyword_regex(keywords: Iterable[str]) -> re.Pattern[str]:
    alts = []
    for kw in keywords:
        kw = _strip_accents(kw.lower())
        alts.append(re.escape(kw[:-1]) + r"[a-z0-9]*" if kw.endswith("*") else re.escape(kw))
    return re.compile(r"(?:^|_)(?:" + "|".join(alts) + r")(?=_|$)")


class PIIEngine:
    """Motor de clasificación PII basado en taxonomía externa + regex de validación."""

    def __init__(
        self,
        field_rules: Optional[List[Dict[str, Any]]] = None,
        value_rules: Optional[Dict[str, str]] = None,
    ) -> None:
        self.field_rules = field_rules or DEFAULT_FIELD_RULES
        self.value_rules = value_rules or DEFAULT_VALUE_RULES
        self._compiled: List[Dict[str, Any]] = []
        for rule in self.field_rules:
            if rule.get("keywords"):
                regex = _keyword_regex(rule["keywords"])
            else:  # formato anterior: expresión regular libre
                regex = re.compile(rule["pattern"], re.IGNORECASE)
            self._compiled.append({**rule, "regex": regex})

    @classmethod
    def from_file(cls, path: str | Path) -> "PIIEngine":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(field_rules=data.get("field_rules"), value_rules=data.get("value_rules"))

    @staticmethod
    def normalize(column_name: str) -> str:
        """«numTarjeta» -> «num_tarjeta»; «Correo-Corp» -> «correo_corp»."""
        snake = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", column_name)
        snake = _strip_accents(snake.lower())
        return re.sub(r"[^a-z0-9]+", "_", snake).strip("_")

    def classify_name(self, column_name: str) -> Optional[Dict[str, Any]]:
        name = self.normalize(column_name)
        for rule in self._compiled:
            if rule["regex"].search(name):
                return {"category": rule["category"], "sensitivity": rule["sensitivity"], "pii_class": rule["pii_class"]}
        return None

    def classify_columns(self, columns: Iterable[Dict[str, str]]) -> List[Dict[str, Any]]:
        detected: List[Dict[str, Any]] = []
        for column in columns:
            match = self.classify_name(column["name"])
            if match:
                detected.append({"field": column["name"], **match, "detection": "heuristica_columna"})
        return detected

    def match_value(self, value: Any) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        if not text or DATE_VALUE.match(text):
            return None  # una fecha («2026-09-01») no es un teléfono
        for label, pattern in self.value_rules.items():
            if label == "EMAIL":
                if re.search(pattern, text):  # un correo puede estar dentro de un texto libre
                    return label
                continue
            compact = re.sub(r"[\s-]", "", text) if label == "CREDIT_CARD" else text
            if re.match(pattern, compact):
                if label == "CREDIT_CARD" and not luhn_ok(compact):
                    continue
                return label
        return None

    def scan_values(self, sample_data: Iterable[Dict[str, Any]]) -> List[Dict[str, str]]:
        hits: List[Dict[str, str]] = []
        for row in sample_data:
            for column, value in row.items():
                label = self.match_value(value)
                if label:
                    hits.append({"column": column, "match_type": label})
        return hits

    def categories(self) -> List[str]:
        return sorted({rule["category"] for rule in self.field_rules})
