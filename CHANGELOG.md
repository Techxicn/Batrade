# Changelog

Todos los cambios notables de **Batrade Home-SOC** se documentan en este archivo.
El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y las versiones siguen [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

## [0.2.0] - 2026-11-30

### Corregido
- **El motor de flujos ya no puntúa flujos de menos de 3 paquetes** (`batrade/flow/engine.py`, D-14): el entrenamiento los descarta, así que el modelo nunca había visto uno y cada consulta DNS o intercambio ARP salía como `flow_anomaly`. Medido con `fixtures/pcaps/baseline.pcap`: 60 de sus 120 flujos superaban 0.95 al puntuarlos como el sensor; ahora, ninguno.
- **Timeout de IA configurable y accionable**: `llm.timeout_s` pasa a 45 s por defecto (rango 1..120) para listar modelos y generar texto; un timeout explica el límite configurado en vez de mostrar el error crudo de `urllib`.

### Cambiado
- `train_baseline.py` deja de presentar el score máximo de la línea base como garantía (es 0.90 por construcción) y dice si la línea base cumple D-15 y, si no, por qué.
- **Tema «Fósforo» en el panel web** (`batrade/dashboard/static/style.css`): estética de terminal con tipografía monoespaciada, esquinas rectas, navegación en vídeo inverso y etiquetas de severidad entre corchetes. Todos los colores pasan a variables de `:root` (contraste AA comprobado) y las ligaduras tipográficas se desactivan para que IPs, MACs y textos de red se lean tal cual.
- **Barra de severidad del día en `/`**: sustituye a las tarjetas «Alertas hoy» y «Falsos positivos hoy»; cada tramo (crítico, advertencia, informativo) crece en proporción a su recuento y `live.js` la refresca en cada sondeo, con singular/plural y etiqueta accesible.
- Cabecera de página en `/` con la red, la interfaz y el estado de la línea base, y la hora del último sondeo correcto.
- Las tablas anchas de `/`, `/devices` y `/events` se desplazan dentro de su recuadro en pantallas estrechas.
- **`/config/llm` muestra la configuración activa** y detecta la clave en sesión o `.env`; si la clave es de `.env`, los campos quedan bloqueados y solo se permite probar la conexión. El botón **Desconectar / Cambiar API** borra la configuración del panel y la clave temporal, nunca el archivo `.env`.

### Añadido
- **Holdout temporal en `scripts/train_baseline.py`** (`--holdout`, `--threshold`, D-15): entrena con el principio de la captura, puntúa el final como el sensor e informa del porcentaje de flujos sobre el umbral y de los avisos por día que supondría. La medida se guarda en el bloque `holdout` del JSON del modelo (`guardar_artefacto(..., holdout=)`), y `batrade/flow/training.py` expone `flows_from_pcap`, `separar_holdout`, `medir_holdout` y `motivos_linea_base_invalida`.
- **`install.sh --ml`**: instala el extra `[ml]` (numpy) en el venv de `--system` y de `--venv`, y sin `--venv` lo exige entre los módulos. El instalador avisa siempre que falte numpy: sin él, el motor de flujos arranca con `DummyScorer` y no emite nada, y antes eso sólo quedaba en el log del sensor.
- Fuente **JetBrains Mono** (SIL OFL 1.1) servida desde `batrade/dashboard/static/fonts/` con su licencia y declarada en `package-data`: el panel sigue funcionando sin internet.
- `tests/test_dashboard_theme.py`: barra de severidad, recursos locales del CSS, fuente empaquetada y servida sin sesión.
- **Feedback `tp`/`fp` y métricas por alerta (D-16)**: `/events` muestra precisión por tipo, `batrade stats [--days] [--json]` resume TP/FP y el reentrenamiento incorpora los `fp` sin contaminar el holdout ni multiplicar por `repeat_count`.
- **Clasificación explicable de dispositivos (D-17)**: taxonomía cerrada (`router`, `camara`, `impresora`, `tv`, `movil`, `pc`, `servidor`, `iot`, `desconocido`), migración SQLite v3, filtro y edición manual en `/devices`, y contexto de tipo en las alertas.
- **Políticas de puertos por rol (D-18)**: `evaluate_port_policy()` escala `port_risky` a `crit` y emite `port_policy` cuando un puerto no encaja con el rol (Telnet/SMB en cámaras o IoT, ADB en móviles, SSH en cámaras…).
- **Configuración visual de IA y recomendaciones (D-19/D-20)**: `/config/llm` con proveedores OpenAI-compatible (DeepSeek, GLM, Together…), prueba de conexión y listado de modelos; `POST /devices/<id>/recomendar` genera un informe táctico con contexto de identidad, puertos y alertas, encapsulado en `<device_data>`.
- **Renderizado Markdown seguro** en el panel de recomendaciones: negritas, listas, tablas y párrafos mediante nodos DOM, sin `innerHTML` ni librerías externas; el panel tiene scroll interno de 400 px.
- **Nuevas suites**: `tests/test_flow_training.py`, `tests/test_feedback.py`, `tests/test_device_type.py`, `tests/test_port_policy.py`, `tests/test_llm.py` y `tests/test_llm_ui.py`.

## [0.1.0] - 2026-11-25

Primera versión pública bajo **licencia MIT**.

### Añadido
- **Sensor pasivo multihilo** (`batrade/sensor.py`) con cinco modos (`auto`, `live`, `degraded`, `replay`, `simulate`), supervisión de hilos críticos con reintentos exponenciales y observabilidad de captura (`capture_idle`).
- **Descubrimiento e inventario** (`batrade/net/`, `batrade/inventory.py`): barrido con `arp-scan` o degradación automática a `probe_cidr` (`selectors`) + `ip neigh` + `NETLINK_ROUTE`, agrupación de MACs aleatorias por hostname, modo aprendizaje y aprobación de línea base.
- **Perfilado con nmap** (`batrade/net/nmap_scan.py`): perfiles `quick`, `standard` y `vuln`, pasada UDP acotada con `CAP_NET_RAW` (`1900/udp` UPnP/SSDP, `5353/udp` mDNS), `scan.exclude`, política estricta de cierre de puertos y diferenciación entre fallos de objetivo y de herramienta.
- **Motor de reglas de detección** (`batrade/detect/`): ARP spoofing (con verificación ARP activa en pool acotado), ARP sweep, ARP flood con conflicto real, escaneo SYN (puertos y hosts) y servidor DHCP rogue con prioridad de configuración.
- **Motor de anomalías por flujos (opt-in)** (`batrade/flow/`, `scripts/train_baseline.py`): colector bidireccional en ventanas temporales, Isolation Forest y segmentador K-Means en NumPy puro (extra `[ml]`, sin `pickle`), con filtro BPF dedicado (`FLOW_FILTER`) cuando está activo.
- **Notificaciones con cola persistente** (`batrade/notify.py`): canales `local` (con rotación por tamaño y permisos `600`), Telegram y Discord usando `urllib.request` (sin dependencia externa `requests`), backoff exponencial y redacción de secretos (`batrade/redact.py`).
- **Panel web en vivo** (`batrade/dashboard/`): interfaz SSR en Flask sobre SQLite WAL con sondeo de sólo lectura (`GET /api/live` por cursor), pop-ups, sonido sintetizado Web Audio, notificaciones del navegador, autenticación por `DASHBOARD_TOKEN`, protección CSRF (incluido `/login`), validación contra open redirect y aviso de truncado en `/devices`.
- **Persistencia y mantenimiento** (`batrade/db.py`, `batrade/store.py`, `batrade/cli.py`): esquema SQLite versionado (`v2`) con migraciones transaccionales y copias de seguridad previas (`600`), retención horaria con limpieza de XML huérfanos y comando `reset-db` sólo por CLI con root.
- **Instalación, despliegue y CI**: `install.sh` multi-distro (`apt`, `dnf`, `pacman`, `zypper`, `apk`) con modo `--system`, soporte multi-VLAN y `--uninstall`/`--purge`, unidades `systemd` endurecidas (`deploy/`), suite offline de pruebas en Ubuntu (Python 3.11, 3.12, 3.13) y linting con `ruff`.
- **Documentación y gobernanza**: `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `REPORTE_FALLOS.md` y `README.md`.
