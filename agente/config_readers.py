from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


def _host(destination: str) -> str:
    text = destination.strip()
    if not text:
        return ""
    parsed = urlparse(text if "://" in text else "//" + text)
    host = (parsed.hostname or "").lower().strip(".")
    return host if "." in host else ""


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
        """Identifica al proveedor por el dominio real del endpoint.

        Se compara el host completo (o un subdominio suyo), no una subcadena: así
        «api.stripe.com.cobros-seguros.io» ya no se confunde con Stripe ni hereda su DPA.
        """
        host = _host(destination)
        for vendor in self.vendors:
            domain = str(vendor.get("domain", "")).lower().strip(".")
            if host and domain and (host == domain or host.endswith("." + domain)):
                return vendor
        if not host:  # destino sin URL (por ejemplo, el nombre del proveedor): coincidencia exacta
            dest = destination.strip().lower()
            for vendor in self.vendors:
                if dest and dest == str(vendor.get("name", "")).lower():
                    return vendor
        return None

    def add(self, vendors: List[Dict[str, Any]]) -> "VendorRegistry":
        """Registro ampliado con los proveedores propios de un caso (sin modificar el original)."""
        return VendorRegistry(list(self.vendors) + list(vendors or []))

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
        """Busca el propósito declarado de una tabla por nombre exacto.

        Antes bastaba con que el nombre contuviera la clave: «usuarios_marketing» heredaba el
        propósito de «usuarios» («Gestión de cuentas») sin que nadie lo hubiera declarado.
        Ahora la clave debe coincidir con el nombre completo (o con «esquema.tabla»); un
        asterisco final permite declarar una familia de tablas a propósito (p. ej. «logs_*»).
        """
        name = asset_name.lower().strip()
        table = name.split(".")[-1]
        for entry in self.entries:
            key = str(entry.get("match", "")).lower().strip()
            if not key:
                continue
            hit = (fnmatch.fnmatchcase(table, key) or fnmatch.fnmatchcase(name, key)) if "*" in key else key in (table, name)
            if hit:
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
        # Los «servers» son la dirección del propio servicio, no un envío a terceros: antes se
        # contaban como transferencia y aparecían como «proveedor no catalogado».
        endpoints = [str(item) for item in self.spec.get("x-outbound-endpoints", [])]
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
