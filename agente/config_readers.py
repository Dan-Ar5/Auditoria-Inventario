from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


def _read_structured(path: str | Path) -> Dict[str, Any]:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8")
    if file_path.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml
        except ImportError as exc:
            raise RuntimeError("PyYAML es requerido para leer archivos YAML. Instala requirements.txt") from exc
        return yaml.safe_load(text) or {}
    return json.loads(text)


class VendorRegistry:
    """Catálogo de proveedores/contratos para el Control A.1.5.4."""

    def __init__(self, vendors: Optional[List[Dict[str, Any]]] = None) -> None:
        self.vendors = vendors or []

    @classmethod
    def from_file(cls, path: str | Path) -> "VendorRegistry":
        data = _read_structured(path)
        return cls(data.get("vendors", []))

    def resolve(self, destination: str) -> Optional[Dict[str, Any]]:
        dest = destination.lower()
        for vendor in self.vendors:
            name = str(vendor.get("name", "")).lower()
            domain = str(vendor.get("domain", "")).lower()
            if (name and name in dest) or (domain and domain in dest):
                return vendor
        return None

    def all(self) -> List[Dict[str, Any]]:
        return list(self.vendors)


class PurposeCatalog:
    """Catálogo de propósitos declarados por activo (Control A.1.2.2)."""

    def __init__(self, entries: Optional[List[Dict[str, Any]]] = None) -> None:
        self.entries = entries or []

    @classmethod
    def from_file(cls, path: str | Path) -> "PurposeCatalog":
        data = _read_structured(path)
        return cls(data.get("entries", []))

    def lookup(self, asset_name: str) -> Optional[Dict[str, str]]:
        haystack = asset_name.lower()
        for entry in self.entries:
            if str(entry.get("match", "")).lower() in haystack:
                return {
                    "purpose_declared": entry.get("purpose", ""),
                    "base_legal": entry.get("base_legal", "No declarada"),
                    "purpose_source": "purpose_catalog",
                }
        return None


class OpenAPIReader:
    """Extrae propósito, base legal y endpoints salientes de un descriptor OpenAPI/Swagger."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.spec = _read_structured(self.path)

    def read(self) -> Dict[str, Any]:
        info = self.spec.get("info", {})
        endpoints = [str(server.get("url", "")) for server in self.spec.get("servers", [])]
        endpoints += [str(item) for item in self.spec.get("x-outbound-endpoints", [])]
        endpoints += [str(item) for item in info.get("x-outbound-endpoints", [])]
        purpose = (
            info.get("x-purpose")
            or self.spec.get("x-purpose")
            or info.get("description")
            or info.get("title")
        )
        base_legal = info.get("x-base-legal") or self.spec.get("x-base-legal")
        return {
            "service": info.get("title", self.path.stem),
            "purpose_declared": purpose,
            "base_legal": base_legal,
            "endpoints": [e for e in endpoints if e],
            "openapi": str(self.path),
            "purpose_source": "openapi",
        }


class EnvReader:
    """Lee propósito y endpoints desde variables de entorno del servicio."""

    def __init__(self, environ: Optional[Dict[str, str]] = None) -> None:
        self.environ = environ if environ is not None else dict(os.environ)

    def read(self) -> Dict[str, Any]:
        endpoints = self.environ.get("OUTBOUND_ENDPOINTS", "")
        return {
            "service": self.environ.get("SERVICE_NAME", "unknown-service"),
            "purpose_declared": self.environ.get("SERVICE_PURPOSE"),
            "base_legal": self.environ.get("BASE_LEGAL"),
            "endpoints": [item.strip() for item in endpoints.split(",") if item.strip()],
            "purpose_source": "env",
        }
