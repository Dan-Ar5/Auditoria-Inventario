# AGT-DATA-INV-01 — Agente de Inventario y Datos (Auditoría de Sistemas)

Agente de auditoría de privacidad que **descubre datos personales**, los clasifica, verifica su
**finalidad y base legal**, revisa los **envíos a terceros** y genera el **Registro de Actividades de
Tratamiento (RoPA)**. Todo lo que no puede inscribir con seguridad lo envía al **DPO** para que lo
apruebe o lo rechace (HITL).

Grupo C · Auditoría de Sistemas · UNSA. Basado en el agente original de Daniel
([agent-inventory-data-AS](https://github.com/Daniel580-U/agent-inventory-data-AS)), que conserva su
historial en este repositorio.

| Control ISO/IEC 27701:2025 | Qué revisa el agente |
| --- | --- |
| A.1.2.2 | Finalidad y base legal de cada actividad |
| A.1.2.9 | Registro de actividades de tratamiento (RoPA) |
| A.1.5.4 | Transferencias a terceros y acuerdos de tratamiento (DPA) |
| A.1.2.4 / A.1.2.5 | Consentimiento, verificado por el **Supervisor de Consentimientos** (AGT-CONSENT-01) |

## Caso principal: PIMS de la UNSA (datos ficticios)

El agente forma parte de un **PIMS** (sistema de gestión de información de privacidad, ISO/IEC 27701)
multiagente para la Universidad Nacional de San Agustín de Arequipa, con datos **ficticios**:

- `datos_unsa/unsa.db`: base de datos SQLite real con 12 tablas (estudiantes, matrículas, notas, docentes,
  planilla, pagos, tópico de salud, control de acceso biométrico, biblioteca, admisión, bolsa de trabajo y
  aula virtual). Se regenera con `python datos_unsa/generar_unsa.py`.
- `formatos_27701/unsa/`: formatos de la ISO 27701 llenados para la UNSA: catálogo de finalidades y bases
  legales (A.1.2.2), registro de encargados y terceros (A.1.5.4), mapa de flujos de datos, RoPA vigente
  (A.1.2.9) y el formulario de consentimiento de la bolsa de trabajo.
- El agente **lee la base SQLite directamente** (tablas, columnas, muestras y n.º de registros), cruza los
  formatos y genera el inventario. Resultado: 7 actividades inscritas en el RoPA y 5 para el DPO.
- **Pregúntale al PIMS** (en el panel): preguntas como «¿Qué datos sensibles tiene la UNSA?» o «¿Hay envíos
  sin DPA?». Responde solo con los hechos del inventario; Llama 3 redacta la respuesta y, si menciona cifras
  que no están en los hechos, se descarta.

## Rol en el PIMS: Agente de Inventario y Datos (datos y procesos)

Es un sistema con sub-agentes, coordinados por el orquestador (`agente/agent.py`):

| Sub-agente | Qué hace | Archivo |
| --- | --- | --- |
| Descubrimiento de datos | Lee la base de datos, encuentra y clasifica los datos personales, arma el RoPA | `agente/agent.py`, `classification.py` |
| Procesos (BPMN) | Modela la ruta de los datos en cada proceso en **BPMN 2.0** (archivo `.bpmn` que abre bpmn.io o Camunda) y resalta los pasos con datos sensibles u observaciones | `agente/procesos.py` |
| Riesgos | Matriz de riesgos por proceso y amenaza (acceso no autorizado, divulgación, tratamiento sin base legal, pérdida): probabilidad × impacto con evidencia del inventario, mapa de calor | `agente/riesgos.py` |
| Controles | Asigna controles **ISO/IEC 27701 / 27002**, separa los existentes de los que faltan, calcula el riesgo residual y prioriza | `agente/riesgos.py` |
| Consentimiento | Supervisor de Consentimientos (AGT-CONSENT-01), consultado sin modificarlo | `agente/consent_bridge.py` |

Formatos nuevos (`formatos_27701/unsa/`): `procesos_tratamiento.json` (mapa de procesos) y `catalogo_controles.json`
(controles y su estado). El panel muestra los procesos BPMN, gráficos (sensibilidad, riesgos por nivel y por proceso,
controles), el mapa de calor y la matriz de riesgos con filtros. `run_demo.py` exporta además `bpmn/*.bpmn` y
`matriz_riesgos_<caso>.xlsx`.

## Qué produce: el inventario de datos

Para cada empresa, el agente genera su **inventario de datos personales (RoPA)**: una fila por tabla que
responde **dónde** están los datos, **cuáles** son, **para qué** se usan, con qué **base legal** y **a quién**
se envían. Ejemplo generado para TiendaAndina S.A.C.:

| Dónde | Datos personales | Para qué · base legal | Se envían a | Estado |
| --- | --- | --- | --- | --- |
| clientes | nombre, correo, teléfono, fecha de nacimiento, dirección | Clientes y promociones · Consentimiento | SendGrid | Al DPO (consentimiento no válido) |
| suscriptores_promociones | correo | Promociones · Consentimiento | Analytics Global, **sin DPA** | Al DPO |
| pedidos | dirección de envío, monto | Pedidos y entregas · Contrato | Stripe | Inscrita |
| logs_web | IP, navegador | Seguridad · Interés legítimo | — | Inscrita |

Enfoque de auditoría: además de inventariar, el agente verifica cada fila contra la norma y deja al DPO lo
que no puede inscribir con seguridad.

## Cómo funciona

Por cada tabla de la base de datos auditada:

1. **Esquema y clasificación**: lee columnas y tipos (`information_schema`) y clasifica cada columna por
   palabras completas de su nombre; valida con muestras (correo, DNI, tarjeta con dígito de control, IP…).
2. **Finalidad**: usa la finalidad declarada por la empresa. Si nadie la declaró, **Llama 3** propone una,
   pero esa propuesta siempre la confirma el DPO.
3. **Envíos a terceros**: cruza el dominio real de cada destino con el registro de proveedores y su DPA.
4. **Consentimiento**: si la base legal es el consentimiento, pide al Supervisor de Consentimientos que
   revise el formulario y la política de privacidad.
5. **Verificación**: busca instrucciones ocultas, tarjetas en claro, CVV guardado, datos en campos libres.
6. **Resultado**: sin observaciones → se inscribe en el RoPA; con cualquier observación → cola del DPO.

## Instalación

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (Linux/Mac: source .venv/bin/activate)
pip install -r requirements.txt
```

Opcional: [Ollama](https://ollama.com) con `ollama pull llama3` para las propuestas de la IA.

### Conexión con el Supervisor de Consentimientos (opcional)

Clona el proyecto de consentimientos **al lado** de este (carpetas hermanas):

```
Escritorio/
├── Auditoria/               # https://github.com/Dan-Ar5/Auditoria  (AGT-CONSENT-01)
└── Auditoria-Inventario/    # este proyecto
```

o indica su ruta con `set CONSENT_AGENT_DIR=C:\ruta\Auditoria`. El inventario lo usa **sin modificarlo**,
con su propio entorno de Python, y escribe los resultados en `out/consentimiento/`. Si no está, el
inventario funciona igual y marca el consentimiento como «no verificado».

## Uso

**Lo más simple:** doble clic en `Iniciar_Panel.bat`. Se abre el panel en el navegador.


```bash
python dashboard.py                 # panel web en http://127.0.0.1:8766
python run_demo.py                  # audita todos los casos y genera los entregables en out/
python validar_casos.py             # comprueba los 6 casos (6/6 esperado)
pytest -q                           # pruebas automáticas
python mcp_server.py                # servidor MCP (stdio) para OpenCode u otros agentes
```

Opciones del panel: `--sin-llm`, `--sin-consentimiento`, `--conservar` (mantiene la cola del DPO),
`--puerto 8766`. Con `?auditar=tiendaandina` en la URL se audita ese caso al abrir.

### Panel web

- **Empresa a auditar**: elige un caso; se puede ver o editar su JSON antes de auditar.
- **Progreso**: una fila por tabla y una columna por paso (datos personales, finalidad, envíos a
  terceros, consentimiento, verificación, resultado).
- **Resultado**: tablas inscritas y pendientes, campos críticos, envíos sin DPA y las medidas a corregir.
- **Informe (PDF)**: RoPA con detalle por tabla, observaciones, medidas y firma del DPO.
- **Revisión del DPO**: cada actividad pendiente con lo que hay que verificar, y los botones Aprobar o
  Rechazar.

## Casos de prueba (`casos/`)

Los datos se cargan **a mano**: cada empresa es un JSON con sus tablas, columnas, muestras, servicios,
destinos y la evidencia de consentimiento (`casos/evidencias/`).

| Caso | Qué prueba | Resultado esperado |
| --- | --- | --- |
| TiendaAndina S.A.C. | El caso del TIF; consentimiento no válido y envío a Analytics Global sin DPA | 2 inscritas, 2 al DPO |
| Banco Andino S.A. | Contrato y obligación legal; biometría con consentimiento deficiente | 2 inscritas, 1 al DPO |
| LibreríaSur E.I.R.L. | Caso de control: todo en orden | 2 inscritas, 0 al DPO |
| Clínica VidaSur S.A.C. | Datos de salud sin finalidad declarada; laboratorio no registrado | 1 inscrita, 2 al DPO |
| ClubFit S.A.C. | Datos manipulados: instrucción oculta, proveedor suplantado, tarjeta en claro, CVV | 0 inscritas, 3 al DPO |
| Empresa CRM S.A.C. | Caso de prueba con un CRM de clientes | 1 inscrita, 4 al DPO |

## Mejoras sobre la primera versión

Fallas encontradas al revisar el agente original, cada una con su prueba en
`tests/test_safety_regressions.py`:

1. **Falsos positivos**: `user_agent` se clasificaba como edad («age») y `company` como tarjeta («pan»).
   Ahora se comparan palabras completas.
2. **Proveedor suplantado**: `api.stripe.com.cobros-seguros.io` se tomaba por Stripe y heredaba su DPA.
   Ahora se compara el dominio real.
3. **Catálogo por subcadena**: `usuarios_marketing` heredaba la finalidad de `usuarios`. Ahora el nombre
   debe coincidir.
4. **IDs repetidos**: `transacciones` y `transacciones_2025` recibían el mismo ID de inventario.
5. **Bitácora duplicada**: `consolidate()` volvía a añadir los aprobados; los tickets podían repetirse.
6. **Registro sin control**: la herramienta MCP inscribía en el RoPA cualquier JSON. Ahora solo acepta
   lo generado por el agente, sin cambios y sin observaciones.
7. **Datos críticos ocultos**: tarjetas en claro en una columna `*_hash` y CVV guardado pasaban sin aviso.
8. **IA sin control**: el LLM reemplazaba la finalidad declarada; ahora solo propone cuando falta, y las
   instrucciones ocultas en los datos se detectan y no se le envían.
9. **OpenAPI**: la dirección del propio servicio se contaba como envío a un tercero.

## Entregables (`out/`)

- `out/<caso>/ropa_<caso>.json` / `.csv` / `.xlsx` (hojas RoPA, Observaciones y Transferencias).
- `out/<caso>/matriz_evidencias_<caso>.json` — esquema, clasificación, envíos, observaciones, consentimiento y decisiones.
- `out/<caso>/inventario_<caso>.pdf` — informe para el DPO.
- `out/pending_reviews.json` — cola del DPO; `out/ropa_final.json` y `out/governance_log.json` tras aprobar.

## Documentos (`docs/`)

| Documento | Contenido |
| --- | --- |
| `TIF_Agente_Inventario_Datos.pdf` / `.docx` | Trabajo de investigación formativa del agente |
| `Presentacion_AGT-DATA-INV-01.pdf` | Diapositivas de la exposición (21) |
| `arquitectura/` | Diagramas de arquitectura, flujo e integración con consentimientos |
| `capturas/` | Panel en funcionamiento e informe PDF de ejemplo (TiendaAndina) |

## Servidor MCP

Herramientas: `mcp_tool_inspect_schema`, `mcp_tool_scan_pii_patterns`, `mcp_tool_read_vendor_registry`,
`mcp_tool_emit_ropa_entry`, `mcp_tool_list_cases`, `mcp_tool_audit_case`, `mcp_tool_check_consent`.

PostgreSQL real:

```bash
set MCP_BACKEND_MODE=postgres
set AUDIT_DB_URI=postgresql://usuario:clave@host:5432/crm
python mcp_server.py
```

## Estructura

```
agente/
├── agent.py           # DataInventoryAgent: flujo por tabla y por caso, eventos para el panel
├── classification.py  # motor PII (palabras completas + valores con dígito de control)
├── config_readers.py  # proveedores (dominio exacto), catálogo de finalidades, OpenAPI, entorno
├── guards.py          # instrucciones ocultas y validación de la propuesta del LLM
├── consent_bridge.py  # conexión con el Supervisor de Consentimientos (sin modificarlo)
├── cases.py           # carga de casos/*.json
├── backends.py        # MCP simulado y PostgreSQL; emisión protegida
├── hitl.py            # cola del DPO y bitácora de gobernanza
├── exporters.py       # JSON / CSV / Excel / matriz de evidencias
├── report_pdf.py      # informe PDF
└── reasoner.py        # Llama 3 en Ollama (solo propuestas) y ciclo ReAct
casos/                 # 6 empresas + evidencias de consentimiento
config/                # taxonomía PII, catálogo, proveedores, OpenAPI de ejemplo
panel/index.html       # panel web
dashboard.py, run_demo.py, validar_casos.py, mcp_server.py
.opencode/             # agente y skill para OpenCode
docs/                  # TIF, presentación e informe de ejemplo (PDF)
```
