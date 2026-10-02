"""Punto de compatibilidad: el agente fue migrado al paquete `agente`."""

from agente import (  # noqa: F401
    AGENT_ID,
    CONTROLS,
    DataInventoryAgent,
    EnvReader,
    GovernanceLog,
    HITLQueue,
    MockMCPBackend,
    OllamaReasoner,
    OpenAPIReader,
    PIIEngine,
    PostgresMCPBackend,
    PurposeCatalog,
    SENSITIVITY_RANK,
    VendorRegistry,
    build_backend,
)

try:
    from run_demo import main as run_demo
except ImportError:  # pragma: no cover
    run_demo = None

__all__ = [
    "DataInventoryAgent",
    "MockMCPBackend",
    "PostgresMCPBackend",
    "build_backend",
    "PIIEngine",
    "VendorRegistry",
    "PurposeCatalog",
    "OpenAPIReader",
    "EnvReader",
    "GovernanceLog",
    "HITLQueue",
    "OllamaReasoner",
    "AGENT_ID",
    "CONTROLS",
    "SENSITIVITY_RANK",
]

if __name__ == "__main__" and run_demo:
    run_demo()
