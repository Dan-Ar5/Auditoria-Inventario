---
name: data-inventory-audit
description: Use when auditing data privacy or building a RoPA/data inventory for AGT-DATA-INV-01. Detects PII in PostgreSQL/MySQL information_schema and OpenAPI/env configs, maps business purpose (control A.1.2.2), records the RoPA (A.1.2.9), flags third-party transfers (A.1.5.4) and routes uncatalogued activities to DPO HITL approval. Trigger on "inventario de datos", "RoPA", "RAT", "PII", "clasificación de datos personales", "information_schema", "transferencias internacionales", "DPO", "dni", "tarjeta", "biométrico".
---

# Data Inventory Audit (AGT-DATA-INV-01)

Skill reutilizable que convierte la tarea de inventario de datos y PII en un
proceso repetible, auditable y con control humano.

## Objetivo

Descubrir PII en activos de datos, clasificarla, asociarle un propósito de
negocio, detectar transferencias a terceros y generar el Registro de
Actividades de Tratamiento (RoPA) sin certificar nada de forma autónoma.

## Cuándo activar

- Peticiones de inventario de datos, RoPA/RAT o catálogo de PII.
- Auditoría de privacidad sobre `information_schema` o microservicios.
- Evaluación de transferencias internacionales / terceros.
- Palabras clave: DNI, tarjeta, email, biométrico, saldo, DPO, HITL.

## Estructura del skill

```
Agente/
├── .opencode/
│   ├── skills/data-inventory-audit/SKILL.md   # este proceso (reutilizable)
│   └── agent/data-inventory-auditor.md        # asistente: identidad + instrucciones
├── agente/            # motor: agente, clasificación, backends, HITL, exporters
├── config/            # pii_rules.json, purpose_catalog.json, vendors.yaml, billing-service.yaml
├── mcp_server.py      # MCP Server con las 4 tools
├── run_demo.py        # ejecución end-to-end
├── tests/             # validación
└── out/               # entregables generados
```

## Controles normativos

| Control | Qué exige | Dónde se resuelve |
| --- | --- | --- |
| A.1.2.2 | Propósito y base legal por elemento | `purpose_catalog.json`, `OpenAPIReader`, `EnvReader`, `OllamaReasoner` |
| A.1.2.9 | RoPA con ciclo de vida del dato | `DataInventoryAgent.audit_asset`, `exporters.py` |
| A.1.5.4 | Transferencias a terceros/país | `vendors.yaml`, `_map_transfers` |

## Pasos de ejecución

1. **Preparar entorno** (una vez): `pip install -r requirements.txt`. El núcleo
   funciona sin dependencias; MCP/PostgreSQL/Excel las requieren.
2. **Inspeccionar el esquema** vía `mcp_tool_inspect_schema` (mock o PostgreSQL
   real con `MCP_BACKEND_MODE=postgres`).
3. **Clasificar PII**: heurística por nombre de columna (`pii_rules.json`) +
   validación regex sobre muestras (`mcp_tool_scan_pii_patterns`).
4. **Cruzar propósito** (A.1.2.2): catálogo, OpenAPI/Swagger o variables de
   entorno; el LLM local infiere si no hay declaración.
5. **Mapear transferencias** (A.1.5.4): `mcp_tool_read_vendor_registry`.
6. **Aplicar HITL**: si el activo no está catalogado, el propósito es ambiguo o
   hay transferencia sin DPA → `PENDIENTE_APROBACION_DPO`, nunca autovalidar.
7. **Emitir y versionar**: RoPA a JSON/CSV/XLSX + matriz de evidencias.
8. **Cerrar con el DPO**: `approve()` / `reject()` y `consolidate()` a
   `ropa_final.json`.

## Comandos

```bash
python run_demo.py          # auditoría completa de ejemplo
pytest -q                   # validación de la lógica
python mcp_server.py        # MCP Server (requiere pip install mcp)
```

## Entregables

- `out/ropa_draft.{json,csv,xlsx}` — inventario RoPA normalizado.
- `out/matriz_evidencias.json` — consultas a `information_schema`, PII,
  transferencias y decisiones DPO.
- `out/pending_reviews.json` — cola HITL.
- `out/ropa_final.json` — consolidado aprobado.

## Reglas de oro

- Nunca persistir ni validar una actividad nueva sin aprobación humana.
- Un propósito ambiguo siempre dispara HITL.
- Toda transferencia sin DPA es un hallazgo, aunque el proveedor esté listado.
- Toda salida es JSON estandarizado, consumible por el Agente de Riesgos.
