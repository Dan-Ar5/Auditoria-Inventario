from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

DEFAULT_FIELD_RULES: List[Dict[str, str]] = [
    {"pattern": r"(^|_)(dni|cedula|ci|documento|doc_identidad|documento_identidad|pasaporte|ruc|nif|curp|ssn|rut|cpf)(_|$)", "category": "Identificación Gubernamental", "sensitivity": "Alta", "pii_class": "PII Básico"},
    {"pattern": r"(email|correo|mail)", "category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"pattern": r"(telefono|celular|phone|movil|whatsapp)", "category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"pattern": r"(nombre|nombres|apellido|apellidos|razon_social|full_name)", "category": "Identificación Personal", "sensitivity": "Alta", "pii_class": "PII Básico"},
    {"pattern": r"(direccion|domicilio|address|ubicacion|distrito)", "category": "Contacto", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"pattern": r"(fecha_nac|nacimiento|birth|edad|age)", "category": "Identificación Personal", "sensitivity": "Media", "pii_class": "PII Básico"},
    {"pattern": r"(tarjeta|card|pan|cvv|cvc|iban|cuenta|clabe|swift|cci)", "category": "Financiera", "sensitivity": "Crítica", "pii_class": "Financiero"},
    {"pattern": r"(saldo|monto|importe|ingreso|sueldo|salario|balance|deuda|credito)", "category": "Financiera", "sensitivity": "Alta", "pii_class": "Financiero"},
    {"pattern": r"(huella|fingerprint|biometr|rostro|face|iris|retina|adn|dna|voz)", "category": "Biométrica", "sensitivity": "Crítica", "pii_class": "Sensible/Biométrico"},
    {"pattern": r"(salud|medic|diagnost|enfermedad|eps|sangre|discapacidad)", "category": "Salud", "sensitivity": "Crítica", "pii_class": "Sensible/Biométrico"},
    {"pattern": r"(genero|religion|orientacion|etnia|politic|sindical)", "category": "Categoría Especial", "sensitivity": "Alta", "pii_class": "Sensible/Biométrico"},
    {"pattern": r"(password|passwd|hash|token|secret|api_key|clave)", "category": "Credencial de Acceso", "sensitivity": "Crítica", "pii_class": "Sensible/Biométrico"},
    {"pattern": r"(usuario|username|user_id|account_id)", "category": "Identificador Técnico", "sensitivity": "Baja", "pii_class": "PII Básico"},
]

DEFAULT_VALUE_RULES: Dict[str, str] = {
    "EMAIL": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    "DNI_PE": r"^\d{8}$",
    "CREDIT_CARD": r"^(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})$",
    "PHONE": r"^\+?\d[\d\s-]{6,14}$",
    "IBAN": r"^[A-Z]{2}\d{2}[A-Z0-9]{10,30}$",
    "IP": r"^\d{1,3}(\.\d{1,3}){3}$",
}


class PIIEngine:
    """Motor de clasificación PII basado en taxonomía externa + regex de validación."""

    def __init__(
        self,
        field_rules: Optional[List[Dict[str, str]]] = None,
        value_rules: Optional[Dict[str, str]] = None,
    ) -> None:
        self.field_rules = field_rules or DEFAULT_FIELD_RULES
        self.value_rules = value_rules or DEFAULT_VALUE_RULES
        self._compiled: List[Dict[str, Any]] = [
            {**rule, "regex": re.compile(rule["pattern"], re.IGNORECASE)}
            for rule in self.field_rules
        ]

    @classmethod
    def from_file(cls, path: str | Path) -> "PIIEngine":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(field_rules=data.get("field_rules"), value_rules=data.get("value_rules"))

    @staticmethod
    def normalize(column_name: str) -> str:
        snake = re.sub(r"(?<!^)(?=[A-Z])", "_", column_name).lower()
        return snake

    def classify_columns(self, columns: Iterable[Dict[str, str]]) -> List[Dict[str, Any]]:
        detected: List[Dict[str, Any]] = []
        for column in columns:
            name = self.normalize(column["name"])
            for rule in self._compiled:
                if rule["regex"].search(name):
                    detected.append({
                        "field": column["name"],
                        "category": rule["category"],
                        "sensitivity": rule["sensitivity"],
                        "pii_class": rule["pii_class"],
                        "detection": "heuristica_columna",
                    })
                    break
        return detected

    def scan_values(self, sample_data: Iterable[Dict[str, Any]]) -> List[Dict[str, str]]:
        hits: List[Dict[str, str]] = []
        for row in sample_data:
            for column, value in row.items():
                if value is None:
                    continue
                text = str(value).strip()
                for label, regex in self.value_rules.items():
                    if re.match(regex, text):
                        hits.append({"column": column, "match_type": label})
                        break
        return hits

    def categories(self) -> List[str]:
        return sorted({rule["category"] for rule in self.field_rules})
