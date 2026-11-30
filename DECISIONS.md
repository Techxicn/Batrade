# Decisiones de arquitectura

Registro de las decisiones tomadas para Batrade. Cada una se anota con su justificación en
una línea. No se reescriben: si una decisión cambia, se añade una nueva entrada que la
sustituye y se deja la anterior con la fecha del cambio.

---

## D-01 · El motor de reglas se mantiene; el análisis por flujo es un módulo nuevo

**Decisión.** El motor de reglas actual (`batrade/detect/`) se conserva tal cual. La
detección de anomalías por flujo se añade como módulo nuevo en `batrade/flow/` y se integra
como una regla más del `Engine`.

**Por qué.** Las reglas por paquete ya están probadas, explicadas y entran en los eventos
tal cual; el flujo aporta contexto sin obligar a rehacer la detección ni a cambiar el
formato de lo que ve el operador.

---

## D-02 · Interfaz de captura separada de la de gestión

**Decisión.** Se añade `network.capture_interface`, opcional y por defecto igual a
`network.interface`, para poder capturar en un puerto espejo sin mover el tráfico de
gestión del sensor.

**Por qué.** Un sensor en un puerto espejo no debe depender de la interfaz por la que se
administra, y las instalaciones actuales siguen funcionando sin tocar la configuración.

---

## D-03 · Acceso remoto al panel por túnel SSH

**Decisión.** El método oficial para llegar al dashboard desde otra máquina es el túnel SSH
(`ssh -L 8000:127.0.0.1:8000 ...`). Un reverse proxy con TLS queda como opción documentada;
el Flask nunca se expone directamente.

**Por qué.** El túnel da transporte cifrado y autenticación sin mantener un servidor web, y
conserva `localhost` como origen, que es lo que necesitan las notificaciones del navegador.

---

## D-04 · Multi-VLAN con instancias separadas

**Decisión.** El soporte multi-VLAN se resuelve con varias instancias del sensor, cada una
con su propio `--prefix` (raíz de datos, base y logs), no con varias interfaces en un solo
sensor.

**Por qué.** Cada VLAN queda aislada en su base e historial, un fallo o un reinicio no afecta
a las demás y no hay que repartir observaciones entre redes dentro del mismo proceso.

---

## D-05 · La licencia se decide antes de cualquier release público

**Decisión.** La licencia se elige antes del primer release público; hasta entonces el
repositorio no se considera open source y no se anuncia como tal.

**Por qué.** Publicar sin licencia deja el código sin permisos de uso ni de contribución, y
cambiar de licencia después de que terceros hayan contribuido es mucho más caro.

---

## D-06 · El aviso de captura == gestión solo se muestra si la clave es explícita

**Decisión.** `doctor` avisa de que `capture_interface` y `interface` son iguales
solo cuando `capture_interface` se ha fijado explícitamente en el YAML
(`Config.capture_explicit`). Con el default `null` no se avisa.

**Por qué.** En una instalación normal ambas resuelven al mismo valor por
construcción; avisar siempre enseñaría al operador a ignorar los avisos.

---

## D-07 · Iteración 2 del motor de flujos: Isolation Forest principal, K-Means como segmentador

**Decisión.** En la iteración 2 del motor de flujos (`batrade/flow/`) se implementa
Isolation Forest como scorer principal, con `numpy` como dependencia opcional `[ml]`.
K-Means se usa como segmentador del tráfico normal (elige `k` una vez sobre la línea
base y se versiona con el modelo), no como scorer independiente. El autoencoder queda
pospuesto a una fase posterior, con decisión explícita sobre la dependencia.

**Por qué.** K-Means como scorer exige elegir `k`, que envejece mal y produce falsos
positivos o ceguera según el valor; como segmentador, `k` se fija una vez y no se toca
en producción. Isolation Forest no necesita `k`, es explicable (profundidad de
aislamiento) y responde al PDF.

---

## D-08 · Formato del modelo serializado

**Decisión.** El modelo entrenado se guarda como `var/flow_model.npz` (`numpy.savez`)
más `var/flow_model.json` con metadatos (versión del formato, `k` si aplica, umbral,
fecha de entrenamiento, hash del pcap de entrenamiento, versión de Batrade). No se
usa `pickle` ni `joblib`.

**Por qué.** `numpy.savez` es reproducible, auditable y no añade dependencias; el JSON
de metadatos permite saber con qué datos y con qué versión se entrenó el modelo sin
abrir el binario. `pickle` es un riesgo de seguridad si alguien manipula el archivo.

---

## D-09 · El motor de flujos complementa a las reglas, no las duplica

**Decisión.** El motor de flujos (`batrade/flow/`) no implementa detección de escaneos
de puertos ni de barridos de hosts: eso lo siguen haciendo `SynScanRule` y
`ArpSweepRule` sobre las observaciones. El motor de flujos se centra en lo que las
reglas no ven: balizamiento C2 con jitter, exfiltración con bytes anómalos, conexiones
a puertos inusuales y flujos individuales que se desvían de la línea base. Las features
agregadas por origen (puertos distintos por IP origen en una ventana) quedan fuera de
esta fase.

**Por qué.** Un escaneo de 120 puertos produce 120 flujos de 1 paquete cada uno, y
ninguno es anómalo por sí solo; duplicar la detección en el motor de flujos añadiría
falsos positivos y deuda. La señal de barrido vive en el agregado por origen, que es
otro módulo, no el scorer por flujo.

---

## D-10 · La detección de balizamiento C2 por periodo largo requiere features
agregadas por origen y una línea base real

*Condición de datos sustituida por D-15 el 2026-11-29.*

**Decisión.** El scorer por flujo (Isolation Forest sobre features por flujo)
detecta anomalías globalmente raras (exfiltración, flujos con forma imposible),
pero no una baliza C2 de periodo largo con jitter regular: con 10 features por
flujo y split aleatorio, una anomalía en una sola dimensión se diluye. Medido:
la baliza sintética de 12 paquetes cada 60 s queda en el percentil ~97 de la
línea base, score 0.9826, por debajo del flujo más aislado del entrenamiento.

La Fase 3.5 (features agregadas por origen: puertos/destinos distintos,
regularidad entre conexiones) queda documentada como trabajo futuro y NO se
abre hasta que exista una línea base real con >= 300 flujos y score máximo
<= 0.90. Sin esa condición, las features agregadas repetirían el problema de
`segmentado` (percentil con resolución de ~4 % por flujo, score aplanado) y
producirían un motor que pasa tests y no detecta C2 en producción.

**Por qué.** Documentar la condición de datos evita que alguien abra la Fase
3.5 con 60 flujos sintéticos y concluya que "el motor no funciona" cuando en
realidad le faltan datos, no código.

---

## D-11 · Cierre de la Fase 3: IF global en producción, K-Means etiquetador,
segmentado experimental

**Decisión.** El motor de flujos queda cerrado con IsolationForestScorer global
como scorer de producción (modos `none` o `kmeans`, que puntúan igual).
KMeansSegmenter se usa como etiquetador opcional (añade detalle["segmento"] a
los hallazgos) pero no altera el score. SegmentadoScorer queda como
experimental: empeora la separación con la línea base sintética de 60 flujos
(C2 0.9826 -> 0.9538, normal 0.42 -> 0.83) porque un segmento de 14-26 flujos
tiene resolución de ~4 % por flujo. No se activa en producción hasta reentrenar
con cientos o miles de flujos por segmento.

**Por qué.** Documentarlo evita que alguien active `segmentado` esperando que
mejore la detección y concluya que el motor no funciona.

---

## D-12 · La licencia sigue sin concederse: repositorio propietario hasta que el
titular decida

**Decisión.** El repositorio no incluye `LICENSE`, no declara licencia en
`pyproject.toml` y no se distribuye públicamente: queda «todos los derechos
reservados» (propietario). No es un olvido ni una decisión de un tercero: es el
estado formal hasta que el titular elija licencia. Criterios ya fijados para
cuando la elija:

- Las dependencias permiten licencia permisiva o copyleft propia: PyYAML (MIT),
  Flask (BSD-3-Clause), requests (Apache-2.0), defusedxml (PSFL), numpy
  (BSD-3-Clause) y **scapy (GPL-2.0-only)**. Como dependencia externa no obliga a
  licenciar Batrade bajo GPL, pero impide relicenciar código copiado de scapy y
  obliga a no vendorizarlo dentro del árbol.
- Mientras no haya licencia **no se aceptan contribuciones de código de
  terceros**: un parche aceptado sin licencia crea cotitularidad y bloquea la
  elección posterior. Lo que llegue se trata como sugerencia (CONTRIBUTING.md).
- Para cerrar D-12 antes de cualquier release público: añadir `LICENSE`,
  declarar la licencia en `pyproject.toml` (PEP 639), actualizar README y
  revisar que ninguna fixture venga de terceros con licencia incompatible (los
  pcaps son sintéticos, generados por `scripts/make_fixtures.py`).
- Sin `LICENSE` no hay release público, ni binarios, ni imágenes.

**Por qué.** D-05 dejaba la licencia como condición previa a un release; esta
fase cierra ese punto fijando el estado actual (propietario) y los requisitos de
salida, para que nadie asuma que el proyecto es open source por estar accesible o
porque una dependencia suya sea MIT.

---

## D-13 · Licencia MIT adoptada y aceptación de contribuciones

**Decisión.** El proyecto se publica bajo MIT (ver LICENSE). Se aceptan
contribuciones bajo los mismos términos. `scapy` sigue siendo GPL-2.0-only como
dependencia externa, no afecta a la licencia del proyecto. Esta decisión
sustituye a D-12, que quedó obsoleta tras el PR #6.

**Por qué.** Un repositorio sin licencia no se puede usar ni contribuir
legalmente; la release v0.1.0 ya se publicó bajo MIT.

---

## D-14 · El motor de flujos sólo puntúa flujos con el mínimo de entrenamiento

**Decisión.** `FlowEngine` no puntúa los flujos con menos de
`MIN_PAQUETES_ENTRENAMIENTO` (3) paquetes, el mismo mínimo con el que
`features_from_pcap` filtra el entrenamiento. Entrenamiento y puntuación usan la
misma constante.

**Por qué.** El modelo nunca ha visto un flujo de uno o dos paquetes y no puede
juzgarlo. Medido: entrenando con `fixtures/pcaps/baseline.pcap` y puntuando ese
mismo pcap como lo hace el sensor, 60 de sus 120 flujos (todas las consultas DNS
y los intercambios ARP) superaban 0.95. Activar el motor con un modelo entrenado
en tráfico real habría generado un aviso por cada consulta DNS. Los flujos cortos
que sí importan, escaneos y barridos, los detectan `SynScanRule` y `ArpSweepRule`
(D-09).

---

## D-15 · La línea base se valida con un holdout temporal

**Decisión.** La condición de datos de D-10 («score máximo <= 0.90») se
sustituye por una medida sobre tráfico que el modelo no vio. `train_baseline.py
--holdout F` entrena con el principio de la captura, puntúa el final como lo
haría el sensor y guarda el resultado en el JSON del modelo. Una línea base es
válida, y la Fase 3.5 puede abrirse, con al menos 300 flujos de entrenamiento y
como mucho un 1 % del holdout por encima del umbral. El 1 % es provisional: se
revisa con la primera captura real. El modelo guardado es el que se midió,
entrenado sin el holdout.

**Por qué.** El score calibrado es el percentil del flujo dentro de su propia
línea base escalado a 0.9, así que el máximo del entrenamiento es 0.90 siempre:
la condición de D-10 no podía fallar. El corte es temporal y no aleatorio
porque un reparto al azar deja en el entrenamiento vecinos casi idénticos de los
flujos de evaluación (la misma sesión partida por la ventana) y la medida sale
optimista.

---

## D-16 · Las marcas `fp`/`tp` del panel alimentan el reentrenamiento y las métricas por regla

**Decisión.** Los eventos `flow_anomaly` marcados como falso positivo (`fp`) en
`/events` se pueden incorporar al reentrenamiento pasando `--db <sqlite>` a
`scripts/train_baseline.py`. Se reconstruye un vector `FlowFeatures` por fila
desde `detalle_json["features"]` (sin multiplicar por `repeat_count`), se
descartan las filas corruptas o por debajo de `MIN_PAQUETES_ENTRENAMIENTO`
(D-14), y se añaden sólo al entrenamiento, nunca al holdout temporal del pcap.
Los eventos `flow_anomaly` marcados como reales (`tp`) no entran en la línea
base: el script los puntúa con el modelo resultante y avisa si alguno cae por
debajo del umbral. El resultado queda registrado en el bloque `feedback` del
JSON del modelo. Además, `store.disposition_stats` calcula la tasa de falsos
positivos por tipo de alerta sobre los eventos evaluados (`fp / (tp + fp)`),
visible en `/events` y en `batrade stats`.

**Por qué.** Sin este bucle, marcar alertas en `/events` sólo alimentaba un
contador diario y no mejoraba el detector. No se multiplica por `repeat_count`
porque el deduplicador sólo conserva las features del primer hallazgo y repetir
un mismo vector sesgaría el submuestreo de 256 del Isolation Forest y de
K-Means. Comprobar los `tp` conocidos detecta el riesgo propio de la calibración
por máximo del scorer: incorporar un `fp` muy extremo eleva el techo de la línea
base y podría hacer bajar por debajo del umbral a una anomalía real. La tasa de
falsos positivos divide por `tp + fp` y no por el total de eventos para no
maquillar el ruido cuando casi todas las alertas siguen sin evaluar.

---

## D-17 · Clasificación de tipo de dispositivo por reglas explicables con override manual

**Decisión.** Cada equipo en `devices` recibe un `tipo_dispositivo` cerrado
(`router`, `camara`, `impresora`, `tv`, `movil`, `pc`, `servidor`, `iot` o
`desconocido`), un `tipo_origen` (`auto` o `manual`) y un `tipo_motivo`
legible, añadidos mediante la migración aditiva v3. `batrade/device_type.py`
combina señales que Batrade ya recoge sin puerto espejo —gateway, puertos y
servicios abiertos de `nmap`, hostname, fabricante OUI y MAC aleatoria— mediante
reglas ponderadas deterministas. Los fabricantes multi-categoría (Apple,
Samsung, HP, LG, Sony, Xiaomi…) no clasifican por sí solos. La clasificación se
recalcula al avistar el equipo y tras cada escaneo de puertos, pero nunca pisa
una categoría fijada manualmente en `/devices/<id>`.

**Por qué.** Un clasificador por reglas explicables funciona desde el primer día
sin corpus etiquetado ni dependencias nuevas, enriquece el inventario y los
avisos `device_new` / `port_risky` / `port_new` con contexto accionable, y
permite que el operador entienda y corrija cada etiqueta. Conservar las
correcciones con `tipo_origen = 'manual'` evita perder el criterio humano y
acumula etiquetas limpias por si más adelante tiene sentido entrenar un modelo.

---

## D-18 · Políticas de puertos por tipo de dispositivo

**Decisión.** `batrade/device_type.py` incorpora `evaluate_port_policy(tipo,
protocolo, puerto)` para detectar servicios incoherentes con roles domésticos
específicos (`camara`, `iot`, `impresora`, `tv`, `movil` y `router`), dejando
sin restricciones extra a `pc`, `servidor` y `desconocido`. Cuando un puerto ya
está en `scan.risky_ports` y vulnera la política del rol (p. ej. Telnet o SMB
en una cámara o IoT), `Sensor._scan_findings` eleva la severidad de `port_risky`
a `crit` y añade el motivo específico. Cuando el puerto no está en
`scan.risky_ports` pero vulnera la política (p. ej. ADB `5555/tcp` en un móvil
o SSH `22/tcp` en una cámara), emite `port_policy` aunque el equipo siga en
estado `desconocido`.

**Por qué.** Un mismo puerto no significa lo mismo en todos los equipos: SSH en
un servidor es normal, pero Telnet/SMB en una cámara IP o ADB por red en un
móvil son señales de compromiso o exposición grave. Reutilizar el `tipo` de
D-17 evita añadir otra tabla de configuración obligatoria y prioriza alertas
reales sin aumentar falsos positivos en ordenadores o servidores.

---

## D-19 · Explicador bajo demanda de alertas con cualquier LLM vía API key

**Decisión.** `batrade/llm.py` explica alertas concretas bajo demanda (desde
`/events/<id>/explicar` y `batrade explain <id>`) usando únicamente
`urllib.request` de la biblioteca estándar, sin dependencias nuevas. Soporta
los formatos de API `openai`/`openai-compatible` (OpenAI, OpenRouter, Groq,
DeepSeek, GLM, Mistral, xAI, Together y cualquier endpoint compatible), `anthropic`
(Claude), `gemini` (Google) y `ollama`, permitiendo elegir libremente modelo y
endpoint y pegar la API key al vuelo o guardarla en `.env` con permisos `600`
(`llm.api_key_env`, por defecto `LLM_API_KEY`). Nunca se hacen llamadas
automáticas en segundo plano, nunca se guarda la clave en `config.yaml`,
SQLite ni cookies de sesión, se exige HTTPS para hosts públicos cuando se envía
API key, y todo dato procedente de la red se sanea y encapsula en
`<evento_json>...</evento_json>` con redacción de secretos previa.

**Por qué.** El operador puede elegir el modelo y proveedor que prefiera sin
atar Batrade a un SDK propietario ni a hardware capaz de correr un LLM local.
Hacerlo estrictamente bajo demanda, mostrando antes el JSON saneado y aislando
la API key en `.env` (o en memoria por petición), mantiene el control total de
privacidad y las garantías de seguridad del panel.

**Extensión.** D-20 añade la pantalla visual `/config/llm`, la clave temporal en
memoria de sesión y las recomendaciones por dispositivo; el explicador de
eventos sigue usando la misma infraestructura y la misma contención XML.

---

## D-20 · Configuración visual de IA y recomendaciones por dispositivo

**Decisión.** La configuración del explicador se gestiona desde una pantalla
SSR en `/config/llm`, con un proveedor activo a la vez: `openai`,
`openai-compatible` (DeepSeek, GLM, OpenRouter, Groq, Mistral, xAI, Together,
LM Studio…), `anthropic`, `gemini` u `ollama`. `POST /config/llm/test` consulta
el listado nativo del proveedor y devuelve los modelos; `POST /config/llm/save`
persiste únicamente `provider`, `endpoint` y `model` en `network_baseline`
(claves `settings.llm.*`). La API key nunca se guarda en SQLite: vive en la
memoria del proceso, asociada a la sesión y al proveedor, con TTL de 8 h, o se
lee de `LLM_API_KEY` en `.env`. Si la clave activa viene de `.env`, la pantalla
queda en modo lectura y solo permite probar la conexión; para cambiarla hay que
editar el archivo. `POST /config/llm/reset` borra la configuración del panel y
la clave temporal, sin tocar `.env`.

La misma configuración alimenta `POST /devices/<id>/recomendar`, que construye
un contexto con identidad, puertos abiertos y alertas recientes, lo encapsula en
`<device_data>...</device_data>` y pide un informe breve y táctico: riesgo,
hallazgos y lista numerada de acciones. La respuesta se renderiza como Markdown
con un parser propio que crea nodos DOM y nunca usa `innerHTML`. Las llamadas
usan `llm.timeout_s` (45 s por defecto, 1..120) para tolerar la latencia de
generación en la nube.

**Por qué.** El operador puede configurar la IA sin editar YAML ni reiniciar el
panel, y ve de inmediato qué configuración está activa. Mantener la clave fuera
de SQLite y bloquear la edición cuando procede de `.env` evita duplicar
secretos y estados incoherentes. Un prompt acotado y táctico reduce el ruido,
mientras que el renderizado seguro y el scroll interno mantienen el panel
utilizable incluso con tablas o respuestas largas.
