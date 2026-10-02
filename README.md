# AGT-DATA-INV-01 — Agente de Inventario de Datos (Auditoría de Sistemas)

Agente de auditoría de privacidad que descubre PII, la clasifica, mapea transferencias a
terceros y genera el Registro de Actividades de Tratamiento (RoPA) con punto de control
humano (HITL/DPO).

Controles cubiertos: **A.1.2.2** (propósito), **A.1.2.9** (RoPA), **A.1.5.4** (transferencias).

## Estructura

```
Agente/
├── agente/
│   ├── agent.py           # DataInventoryAgent (orquestación y RoPA)
│   ├── backends.py        # MockMCPBackend + PostgresMCPBackend (information_schema)
│   ├── classification.py  # Motor PII (taxonomía + regex)
│   ├── config_readers.py  # VendorRegistry, PurposeCatalog, OpenAPIReader, EnvReader
│   ├── exporters.py       # CSV / Excel / JSON + matriz de evidencias
│   ├── hitl.py            # Cola persistente DPO + log de gobernanza
│   ├── reasoner.py        # OllamaReasoner + ciclo OllamaReAct
│   └── models.py
├── config/
│   ├── pii_rules.json
│   ├── purpose_catalog.json
│   ├── vendors.yaml
│   └── billing-service.yaml
├── tests/test_agent.py
├── mcp_server.py          # MCP Server real (stdio) con las 4 tools
├── run_demo.py            # Demo end-to-end
└── requirements.txt
```

## Instalación

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

El núcleo (`agente/`) solo usa la librería estándar; las dependencias se necesitan para
MCP real, PostgreSQL, YAML, Excel y pruebas.

## Ejecución de la demo

```bash
python run_demo.py
```

Genera en `out/`:

- `ropa_draft.json` / `ropa_draft.csv` / `ropa_draft.xlsx` — inventario RoPA.
- `matriz_evidencias.json` — log de `information_schema` + clasificaciones + transferencias + decisiones DPO.
- `pending_reviews.json` — cola HITL para el DPO.
- `ropa_final.json` y `governance_log.json` — consolidado tras aprobación.

## MCP Server

```bash
python mcp_server.py
```

Expone por stdio las 4 herramientas: `mcp_tool_inspect_schema`, `mcp_tool_scan_pii_patterns`,
`mcp_tool_read_vendor_registry`, `mcp_tool_emit_ropa_entry`.

Modo real PostgreSQL:

```bash
set MCP_BACKEND_MODE=postgres
set AUDIT_DB_URI=postgresql://usuario:clave@host:5432/crm
python mcp_server.py
```

## LLM local (opcional)

Con Ollama en marcha, el agente infiere propósito/base legal y puede ejecutar el ciclo ReAct.
Sin Ollama, usa un fallback determinista basado en `config/purpose_catalog.json`.

```bash
ollama serve
ollama pull llama3.1
```

## Pruebas

```bash
pytest -q
```
