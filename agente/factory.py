from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .agent import DataInventoryAgent
from .backends import build_backend
from .classification import PIIEngine
from .config_readers import PurposeCatalog, VendorRegistry
from .consent_bridge import ConsentBridge
from .hitl import GovernanceLog, HITLQueue
from .reasoner import OllamaReasoner

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
OUT_DIR = BASE_DIR / "out"


def build_agent(
    out_dir: Path = OUT_DIR,
    reasoner: Optional[OllamaReasoner] = None,
    consent: bool = True,
    consent_dir: Optional[str | Path] = None,
    mode: str = "mock",
    **backend_kwargs: Any,
) -> Tuple[DataInventoryAgent, Dict[str, Any]]:
    """Arma el agente completo con la configuración de config/ y las salidas en out_dir."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    engine = PIIEngine.from_file(CONFIG_DIR / "pii_rules.json")
    vendors = VendorRegistry.from_file(CONFIG_DIR / "vendors.yaml")
    governance = GovernanceLog(out_dir / "governance_log.json")
    hitl = HITLQueue(out_dir / "pending_reviews.json", governance, out_dir / "ropa_final.json")
    backend = build_backend(mode, vendor_registry=vendors, governance_log=governance, pii_engine=engine, **backend_kwargs)
    bridge = ConsentBridge(root=consent_dir, out_dir=out_dir / "consentimiento") if consent else None
    agent = DataInventoryAgent(
        mcp_backend=backend,
        hitl_queue=hitl,
        reasoner=reasoner or OllamaReasoner(),
        classifier=engine,
        purpose_catalog=PurposeCatalog.from_file(CONFIG_DIR / "purpose_catalog.json"),
        consent_bridge=bridge,
    )
    return agent, {
        "proveedores": len(vendors.all()),
        "consentimiento": bool(bridge and bridge.available()),
        "consentimiento_ruta": str(bridge.root) if bridge else None,
        "llm": agent.reasoner.model if agent.reasoner.is_available() else None,
    }
