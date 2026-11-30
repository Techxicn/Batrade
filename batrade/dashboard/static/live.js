/* Panel en vivo de Batrade: sondea /api/live sin recargar la página.
 *
 * Reglas que este archivo respeta siempre:
 *  - sólo hace GET a la ruta JSON de lectura del panel: nada de escrituras;
 *  - ningún dato de la red pasa por innerHTML: todo texto entra por
 *    textContent y los atributos por setAttribute;
 *  - sin dependencias, CDN ni frameworks: funciona con el panel sin internet.
 */
(function () {
  "use strict";

  var cuerpo = document.body;
  if (!cuerpo || !cuerpo.dataset || !cuerpo.dataset.liveUrl) return;

  // dashboard.live_poll_s llega como atributo data-; se acota por si el HTML
  // fuera viejo o manipulado.
  var POLL_MS = limitar(parseInt(cuerpo.dataset.livePoll, 10) || 3, 1, 60) * 1000;
  var OCULTA_MS = 15000;      // pestaña oculta: se baja el ritmo
  var MAX_ESPERA_MS = 30000;  // techo del retroceso exponencial
  var TIEMPO_MAX_MS = 10000;  // tope de una petición de sondeo
  var TOPE_EVENTOS = 50;      // store.LIVE_MAX_EVENTS

  // Avisos dentro de la página
  var MAX_AVISOS = 4;         // máximo de pop-ups visibles a la vez
  var AVISO_WARN_MS = 10000;  // un warn desaparece solo; un crit espera al cierre
  var RAFAGA_MAX = 3;         // más de 3 en un ciclo => un único aviso agrupado
  var ETIQUETA_SEV = { crit: "Crítico", warn: "Advertencia", info: "Informativo" };

  // Sonido sintetizado (Web Audio, sin archivos) y preferencias
  var CLAVE_PREFS = "batrade.live.prefs";
  var SONIDO_MIN_MS = 1000;   // nunca dos sonidos separados por menos de 1 s
  var SONIDO_WARN_MS = 5000;  // un warn como mucho cada 5 s; un crit no espera

  var estado = {
    cursor: null,             // id del último evento warn/crit entregado
    vistos: Object.create(null),
    temporizador: null,
    espera: POLL_MS,
    detenido: false,
    activado: false,          // interruptor "Avisos": silencio hasta el clic
    prefs: { sonido: true, notificaciones: true, soloCriticas: false },
    audio: null,
    ultimoSonido: 0,
    noVistas: 0,              // alertas sin ver, para el título "(N) Batrade"
    tituloOriginal: document.title,
    pidiendoPermiso: false
  };

  function limitar(valor, minimo, maximo) {
    return Math.min(maximo, Math.max(minimo, valor));
  }

  function sinConexion(visible, texto) {
    var aviso = document.getElementById("live-offline");
    if (!aviso) return;
    if (texto) aviso.textContent = texto;
    aviso.hidden = !visible;
  }

  function intervalo() {
    return document.hidden ? Math.max(OCULTA_MS, POLL_MS) : POLL_MS;
  }

  function programar(ms) {
    window.clearTimeout(estado.temporizador);
    if (estado.detenido) return;
    estado.temporizador = window.setTimeout(sondear, ms);
  }

  function url() {
    var base = cuerpo.dataset.liveUrl;
    if (estado.cursor === null) return base;
    return base + (base.indexOf("?") === -1 ? "?" : "&") +
      "after=" + encodeURIComponent(String(estado.cursor));
  }

  function sondear() {
    var control = window.AbortController ? new window.AbortController() : null;
    var opciones = {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { "Accept": "application/json" }
    };
    if (control) opciones.signal = control.signal;

    // Una petición colgada no puede dejar el panel sin sondeo: al vencer el
    // tope se aborta y el fallo sigue el mismo camino que un error de red
    // (retroceso exponencial y banner «Sin conexión con el panel»).
    var reloj = window.setTimeout(function () {
      if (control) control.abort();
    }, TIEMPO_MAX_MS);

    fetch(url(), opciones).then(function (respuesta) {
      window.clearTimeout(reloj);
      // Con token configurado, una sesión vencida devuelve 401 (o redirige al
      // login): se detiene el sondeo en vez de martillear el servidor.
      if (respuesta.status === 401 || respuesta.redirected) {
        estado.detenido = true;
        throw new Error("sesión");
      }
      if (!respuesta.ok) throw new Error("HTTP " + respuesta.status);
      return respuesta.json();
    }).then(function (datos) {
      window.clearTimeout(reloj);
      estado.espera = intervalo();
      sinConexion(false);
      alRecibir(datos);
      programar(estado.espera);
    }).catch(function (error) {
      window.clearTimeout(reloj);
      if (estado.detenido) {
        sinConexion(true, "Sin conexión con el panel: la sesión no es válida. " +
          "Recarga la página e inicia sesión.");
        return;
      }
      estado.espera = Math.min(MAX_ESPERA_MS,
        Math.max(estado.espera, POLL_MS) * 2);
      sinConexion(true, "Sin conexión con el panel");
      programar(estado.espera);
    });
  }

  function alRecibir(datos) {
    if (!datos || typeof datos !== "object") return;
    var maxId = Number(datos.max_id) || 0;
    var eventos = Array.isArray(datos.eventos) ? datos.eventos : [];
    var primera = estado.cursor === null;

    // Al abrir o recargar, el cursor arranca en max_id: lo que ya estaba en la
    // base no genera avisos.
    if (primera) estado.cursor = maxId;

    // Contadores y latido se refrescan en cualquier página, también al abrir.
    actualizarContadores(datos.resumen);
    actualizarLatido(datos.sensor);
    texto("[data-live='actualizado']", "actualizado " + horaLocal());

    var nuevos = [];
    for (var i = 0; i < eventos.length; i++) {
      var ev = eventos[i];
      if (!ev || typeof ev.id !== "number") continue;
      if (estado.vistos[ev.id]) continue;
      estado.vistos[ev.id] = true;
      nuevos.push(ev);
    }
    for (var j = 0; j < nuevos.length; j++) {
      if (nuevos[j].id > estado.cursor) estado.cursor = nuevos[j].id;
    }
    // Si la respuesta vino llena puede haber más eventos esperando: el cursor
    // se queda en el último entregado para no saltarse ninguno.
    if (eventos.length < TOPE_EVENTOS) {
      estado.cursor = Math.max(estado.cursor, maxId);
    }
    if (primera) return;
    if (!nuevos.length) return;

    insertarEnTabla(nuevos);
    presentar(nuevos);
  }

  function presentar(eventos) {
    var destino = cuerpo.dataset.eventsUrl || "/events";
    var visibles = [];
    var peor = "warn";
    for (var i = 0; i < eventos.length; i++) {
      if (estado.prefs.soloCriticas && eventos[i].severidad !== "crit") continue;
      visibles.push(eventos[i]);
      if (eventos[i].severidad === "crit") peor = "crit";
    }
    if (!visibles.length) return;

    // Un solo sonido por ciclo, con la severidad más alta del lote.
    sonar(peor);

    var agrupado = visibles.length > RAFAGA_MAX;
    // Una ráfaga no puede tapar el panel: un solo aviso con el recuento.
    if (agrupado) {
      aviso(peor, visibles.length + " alertas nuevas",
        "Se agruparon para no tapar el panel.", destino);
    } else {
      for (var j = 0; j < visibles.length; j++) {
        var ev = visibles[j];
        aviso(ev.severidad, ev.tipo || "Alerta", ev.resumen || null, destino);
      }
    }

    // Fuera de la pestaña: se cuenta para el título y se intenta notificar.
    if (!document.hidden) return;
    contarNoVistas(visibles.length);
    if (agrupado) {
      notificar(peor, visibles.length + " alertas nuevas",
        "Se agruparon para no tapar el panel.", destino, "rafaga");
      return;
    }
    for (var k = 0; k < visibles.length; k++) {
      notificar(visibles[k].severidad, visibles[k].tipo || "Alerta",
        visibles[k].resumen || null, destino, visibles[k].id);
    }
  }

  function aviso(severidad, titulo, texto, enlace) {
    var caja = document.getElementById("live-alerts");
    if (!caja) return;
    var critico = severidad === "crit";
    // El más viejo se descarta al llegar al tope; los nuevos entran arriba.
    while (caja.children.length >= MAX_AVISOS) {
      caja.removeChild(caja.lastElementChild);
    }

    var el = document.createElement("div");
    el.className = "live-alert " + (critico ? "crit" : "warn");

    var cabecera = document.createElement("div");
    cabecera.className = "live-alert-head";
    var chip = document.createElement("span");
    chip.className = "chip " + (critico ? "crit" : "warn");
    chip.textContent = ETIQUETA_SEV[severidad] || ETIQUETA_SEV.warn;
    var cerrar = document.createElement("button");
    cerrar.type = "button";
    cerrar.className = "live-alert-close";
    cerrar.setAttribute("aria-label", "Cerrar aviso");
    cerrar.textContent = "[x]";
    cerrar.addEventListener("click", function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    });
    cabecera.appendChild(chip);
    cabecera.appendChild(cerrar);

    var tituloEl = document.createElement("p");
    tituloEl.className = "live-alert-title";
    tituloEl.textContent = String(titulo || "Alerta");

    el.appendChild(cabecera);
    el.appendChild(tituloEl);
    if (texto) {
      var parrafo = document.createElement("p");
      parrafo.className = "live-alert-text";
      parrafo.textContent = String(texto);
      el.appendChild(parrafo);
    }
    if (enlace) {
      var ir = document.createElement("a");
      ir.setAttribute("href", enlace);
      ir.textContent = "Ver alertas →";
      el.appendChild(ir);
    }

    caja.insertBefore(el, caja.firstElementChild);
    // Los crit se quedan hasta que el usuario los cierre.
    if (!critico) {
      window.setTimeout(function () {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, AVISO_WARN_MS);
    }
  }

  // ------------------------------------------------ actualización sin recargar
  var MAX_FILAS = 300;  // mismo tope que la ruta /events

  function texto(selector, valor) {
    if (valor === null || valor === undefined) return;
    var el = document.querySelector(selector);
    if (!el) return;
    var nuevo = String(valor);
    if (el.textContent !== nuevo) el.textContent = nuevo;  // nunca innerHTML
  }

  function color(selector, valor, clase) {
    var el = document.querySelector(selector);
    if (!el) return;
    el.classList.toggle(clase, Number(valor) > 0);
  }

  // Singular y plural de la leyenda de la barra de severidad.
  var PLURALES = {
    crit: ["crítica", "críticas"],
    warn: ["advertencia", "advertencias"],
    info: ["informativa", "informativas"],
    fp: ["falso positivo", "falsos positivos"]
  };

  function plural(cantidad, clave) {
    var formas = PLURALES[clave];
    return cantidad === 1 ? formas[0] : formas[1];
  }

  // Barra de severidad de hoy: cada tramo crece en proporción a su recuento
  // (flex-grow) y se oculta si vale 0; sin eventos queda la pista vacía.
  function actualizarBarra(alertas) {
    var claves = ["crit", "warn", "info"];
    var partes = [];
    var suma = 0;
    for (var i = 0; i < claves.length; i++) {
      var clave = claves[i];
      var cantidad = Number(alertas[clave]) || 0;
      suma += cantidad;
      var tramo = document.querySelector("[data-live-seg='" + clave + "']");
      if (tramo) {
        tramo.style.flexGrow = String(cantidad);
        tramo.hidden = cantidad === 0;
      }
      texto("[data-live='alertas-" + clave + "']", cantidad);
      texto("[data-live='alertas-" + clave + "-label']", plural(cantidad, clave));
      partes.push(cantidad + " " + plural(cantidad, clave));
    }
    var vacio = document.querySelector("[data-live-seg='vacio']");
    if (vacio) vacio.hidden = suma > 0;
    var pista = document.querySelector("[data-live='alertas-barra']");
    if (pista) pista.setAttribute("aria-label", partes.join(", "));
    texto("[data-live='alertas-total']", Number(alertas.total) || suma);
  }

  function actualizarContadores(resumen) {
    if (!resumen || typeof resumen !== "object") return;
    var alertas = resumen.alertas_hoy || {};
    var falsos = Number(resumen.fp_hoy) || 0;
    texto("[data-live='en-linea']", Number(resumen.en_linea) || 0);
    texto("[data-live='total']", "de " + (Number(resumen.dispositivos) || 0) + " conocidos");
    texto("[data-live='desconocidos']", Number(resumen.desconocidos) || 0);
    texto("[data-live='no-autorizados']", Number(resumen.no_autorizados) || 0);
    actualizarBarra(alertas);
    texto("[data-live='fp']", falsos);
    texto("[data-live='fp-sub']", plural(falsos, "fp"));
    color("[data-live='desconocidos']", resumen.desconocidos, "warn-text");
    color("[data-live='no-autorizados']", resumen.no_autorizados, "crit-text");
  }

  function horaLocal() {
    var ahora = new Date();
    try {
      return ahora.toLocaleTimeString("es-ES", { hour12: false });
    } catch (error) {
      return ahora.toTimeString().slice(0, 8);
    }
  }

  function actualizarLatido(sensor) {
    var pill = document.getElementById("live-heartbeat");
    if (!pill || !sensor || typeof sensor.vivo !== "boolean") return;
    var modo = pill.dataset.liveMode || "";
    pill.textContent = (sensor.vivo ? "sensor vivo" : "sensor sin latido") +
      (modo ? " · " + modo : "");
    pill.classList.toggle("ok", sensor.vivo);
    pill.classList.toggle("bad", !sensor.vivo);
    pill.title = (typeof sensor.edad_s === "number")
      ? "Latido hace " + sensor.edad_s + " s"
      : "Sin latido registrado";
  }

  function insertarEnTabla(eventos) {
    var tbody = document.getElementById("events-tbody");
    if (!tbody) return;
    var filtroSev = tbody.dataset.sev || "";
    var filtroTipo = tbody.dataset.tipo || "";
    var filtroDisp = tbody.dataset.disp || "";
    var agregados = 0;
    // Llegan en orden ascendente. Insertar cada uno arriba deja el más nuevo
    // en la primera fila.
    for (var i = 0; i < eventos.length; i++) {
      var ev = eventos[i];
      if (!ev) continue;
      if (filtroSev && ev.severidad !== filtroSev) continue;
      if (filtroTipo && ev.tipo !== filtroTipo) continue;
      // Un evento recién llegado siempre nace como sin_evaluar.
      if (filtroDisp && filtroDisp !== "sin_evaluar") continue;
      if (tbody.querySelector("tr[data-evento-id='" + String(ev.id) + "']")) continue;
      tbody.insertBefore(filaEvento(ev, tbody.dataset.csrf || ""), tbody.firstElementChild);
      agregados++;
    }
    if (!agregados) return;
    while (tbody.children.length > MAX_FILAS) {
      tbody.removeChild(tbody.lastElementChild);
    }
    var tabla = document.getElementById("events-table");
    if (tabla) tabla.hidden = false;
    var vacio = document.getElementById("events-empty");
    if (vacio) vacio.hidden = true;
    texto("#events-count", tbody.children.length + " mostradas (máx. 300)");
    enlazar_origenes();
  }

  // --------------------------------------------- enlaces al equipo del origen
  // La celda de origen trae data-device-id cuando el panel sabe a qué equipo
  // pertenece la IP/MAC del evento (metadato de la plantilla o de /api/live);
  // si no lo trae se queda como texto: nunca se inventa un enlace. El <a>
  // hereda .table a del tema (subrayado punteado, acento al pasar el ratón) y
  // se construye con DOM, sin innerHTML.
  function enlazar_origenes() {
    var base = (cuerpo.dataset.devicesUrl || "/devices").replace(/\/$/, "");
    var celdas = document.querySelectorAll("td[data-origen]:not([data-enlazado])");
    for (var i = 0; i < celdas.length; i++) {
      var td = celdas[i];
      td.setAttribute("data-enlazado", "1");
      var id = parseInt(td.getAttribute("data-device-id"), 10);
      if (!id || id < 1) continue;
      var enlace = document.createElement("a");
      enlace.className = "origen-link";
      enlace.setAttribute("href", base + "/" + id + "?from=events");
      enlace.setAttribute("title", "Ver el dispositivo de " +
        (td.getAttribute("data-ip") || "este origen"));
      while (td.firstChild) enlace.appendChild(td.firstChild);
      td.appendChild(enlace);
    }
  }

  function celda(clase) {
    var td = document.createElement("td");
    if (clase) td.className = clase;
    return td;
  }

  function anadirLinea(caja, etiqueta, valor) {
    if (!valor) return;
    var p = document.createElement("p");
    p.className = "muted small";
    p.textContent = etiqueta + ": " + String(valor);
    caja.appendChild(p);
  }

  function fecha(ms) {
    var d = new Date(Number(ms) || 0);
    try {
      return d.toLocaleString("es-ES", { hour12: false });
    } catch (error) {
      return d.toISOString();
    }
  }

  function filaEvento(ev, csrf) {
    var tr = document.createElement("tr");
    tr.setAttribute("data-evento-id", String(ev.id));

    var tdSev = celda();
    var chip = document.createElement("span");
    chip.className = "chip " + (ev.severidad === "crit" ? "crit" : "warn");
    chip.textContent = ETIQUETA_SEV[ev.severidad] || String(ev.severidad || "");
    tdSev.appendChild(chip);
    tr.appendChild(tdSev);

    var tdEvento = celda();
    var detalle = document.createElement("details");
    var resumenEl = document.createElement("summary");
    resumenEl.textContent = String(ev.tipo || "Alerta");
    detalle.appendChild(resumenEl);
    var caja = document.createElement("div");
    caja.className = "detail";
    anadirLinea(caja, "Qué pasó", ev.resumen);
    anadirLinea(caja, "Por qué importa", ev.por_que);
    anadirLinea(caja, "Qué hacer", ev.accion);
    var meta = document.createElement("small");
    meta.className = "muted";
    meta.textContent = "en vivo · primera vez: " + fecha(ev.ts);
    caja.appendChild(meta);
    detalle.appendChild(caja);
    tdEvento.appendChild(detalle);
    tr.appendChild(tdEvento);

    var tdOrigen = celda("mono small");
    tdOrigen.setAttribute("data-origen", "");
    if (ev.ip_origen) tdOrigen.setAttribute("data-ip", String(ev.ip_origen));
    if (ev.device_id) tdOrigen.setAttribute("data-device-id", String(ev.device_id));
    tdOrigen.appendChild(document.createTextNode(ev.ip_origen || "—"));
    tdOrigen.appendChild(document.createElement("br"));
    tdOrigen.appendChild(document.createTextNode(ev.mac_origen || ""));
    tr.appendChild(tdOrigen);

    var tdDestino = celda("mono small");
    tdDestino.textContent = ev.ip_destino || "—";
    tr.appendChild(tdDestino);

    var tdCuando = celda();
    tdCuando.setAttribute("title", fecha(ev.ts));
    tdCuando.textContent = "ahora";
    tr.appendChild(tdCuando);

    var tdRep = celda("mono");
    tdRep.textContent = "1";
    tr.appendChild(tdRep);

    tr.appendChild(celdaKpi(ev, csrf));
    return tr;
  }

  function celdaKpi(ev, csrf) {
    var td = celda();
    var form = document.createElement("form");
    form.className = "inline";
    form.setAttribute("method", "post");
    var base = cuerpo.dataset.eventsUrl || "/events";
    form.setAttribute("action", base.replace(/\/$/, "") + "/" +
      encodeURIComponent(String(ev.id)) + "/disposicion");

    var token = document.createElement("input");
    token.type = "hidden";
    token.name = "csrf";
    token.value = csrf;
    form.appendChild(token);

    var select = document.createElement("select");
    select.name = "disposicion";
    var opciones = [
      { valor: "sin_evaluar", texto: "sin evaluar" },
      { valor: "tp", texto: "real" },
      { valor: "fp", texto: "falso positivo" }
    ];
    for (var i = 0; i < opciones.length; i++) {
      var opt = document.createElement("option");
      opt.value = opciones[i].valor;
      opt.textContent = opciones[i].texto;
      select.appendChild(opt);
    }
    select.value = "sin_evaluar";
    select.addEventListener("change", function () {
      form.submit();
    });
    form.appendChild(select);
    td.appendChild(form);
    return td;
  }

  // --------------------------------------------------------------- sonido
  // Web Audio sintetizado: sin archivos ni red. El AudioContext sólo se crea
  // tras un gesto del usuario (política de autoplay de los navegadores).
  function contextoAudio() {
    if (!estado.activado || !estado.prefs.sonido) return null;
    var Constructor = window.AudioContext || window.webkitAudioContext;
    if (!Constructor) return null;
    if (!estado.audio) {
      try {
        estado.audio = new Constructor();
      } catch (error) {
        estado.audio = null;
        return null;
      }
    }
    if (estado.audio.state === "suspended") {
      var reanudar = estado.audio.resume();
      if (reanudar && typeof reanudar.catch === "function") {
        reanudar.catch(function () {});
      }
    }
    return estado.audio;
  }

  function tono(ctx, frecuencia, inicio, duracion, volumen) {
    var osc = ctx.createOscillator();
    var ganancia = ctx.createGain();
    osc.type = "sine";
    osc.frequency.setValueAtTime(frecuencia, inicio);
    ganancia.gain.setValueAtTime(0.0001, inicio);
    ganancia.gain.exponentialRampToValueAtTime(volumen, inicio + 0.02);
    ganancia.gain.exponentialRampToValueAtTime(0.0001, inicio + duracion);
    osc.connect(ganancia);
    ganancia.connect(ctx.destination);
    osc.start(inicio);
    osc.stop(inicio + duracion + 0.02);
  }

  // Un warn respeta la ventana de 5 s; un crit solo el mínimo anti-solape de 1 s.
  function esperaSonido(severidad) {
    return severidad === "crit" ? SONIDO_MIN_MS : SONIDO_WARN_MS;
  }

  function sonar(severidad) {
    if (!estado.activado || !estado.prefs.sonido) return;
    var ahora = Date.now();
    if (ahora - estado.ultimoSonido < esperaSonido(severidad)) return;
    var ctx = contextoAudio();
    if (!ctx) return;
    estado.ultimoSonido = ahora;
    var t = ctx.currentTime + 0.02;
    if (severidad === "crit") {
      // Doble tono más grave: inconfundible frente a una advertencia.
      tono(ctx, 440, t, 0.18, 0.09);
      tono(ctx, 311, t + 0.26, 0.26, 0.09);
    } else {
      tono(ctx, 880, t, 0.16, 0.07);
    }
  }

  // ----------------------------------------------------------- preferencias
  function cargarPrefs() {
    try {
      var crudo = window.localStorage.getItem(CLAVE_PREFS);
      if (!crudo) return;
      var datos = JSON.parse(crudo);
      if (!datos || typeof datos !== "object") return;
      if (typeof datos.activado === "boolean") estado.activado = datos.activado;
      if (typeof datos.sonido === "boolean") estado.prefs.sonido = datos.sonido;
      if (typeof datos.notificaciones === "boolean") {
        estado.prefs.notificaciones = datos.notificaciones;
      }
      if (typeof datos.soloCriticas === "boolean") {
        estado.prefs.soloCriticas = datos.soloCriticas;
      }
    } catch (error) {
      // Modo privado, almacenamiento lleno o JSON corrupto: valores por defecto.
    }
  }

  function guardarPrefs() {
    try {
      window.localStorage.setItem(CLAVE_PREFS, JSON.stringify({
        activado: estado.activado,
        sonido: estado.prefs.sonido,
        notificaciones: estado.prefs.notificaciones,
        soloCriticas: estado.prefs.soloCriticas
      }));
    } catch (error) {
      // Sin almacenamiento la sesión funciona igual; sólo no se recuerda.
    }
  }

  function pintarInterruptor() {
    var boton = document.getElementById("live-toggle");
    if (!boton) return;
    boton.setAttribute("aria-pressed", estado.activado ? "true" : "false");
    boton.textContent = estado.activado ? "Avisos: on" : "Avisos: off";
    boton.classList.toggle("on", estado.activado);
  }

  function pedirPermisoNotificaciones() {
    if (!estado.prefs.notificaciones) return;
    if (typeof window.Notification === "undefined") return;
    if (window.Notification.permission !== "default") return;
    if (estado.pidiendoPermiso) return;  // ya hay una petición en curso
    estado.pidiendoPermiso = true;
    try {
      var peticion = window.Notification.requestPermission();
      if (peticion && typeof peticion.then === "function") {
        peticion.then(function () {
          estado.pidiendoPermiso = false;
          pintarNota();
        }, function () {
          estado.pidiendoPermiso = false;
          pintarNota();
        });
      } else {
        estado.pidiendoPermiso = false;
      }
    } catch (error) {
      // Navegadores con callback: el permiso queda como estaba.
      estado.pidiendoPermiso = false;
    }
  }

  function activar(activarAvisos) {
    estado.activado = activarAvisos;
    guardarPrefs();
    pintarInterruptor();
    if (activarAvisos) {
      // Este clic es el gesto que permite crear el AudioContext.
      contextoAudio();
      pedirPermisoNotificaciones();
    }
    pintarNota();
  }

  function conectarControles() {
    var boton = document.getElementById("live-toggle");
    if (boton) {
      boton.addEventListener("click", function () {
        activar(!estado.activado);
      });
    }
    var sonido = document.getElementById("live-pref-sound");
    if (sonido) {
      sonido.checked = estado.prefs.sonido;
      sonido.addEventListener("change", function () {
        estado.prefs.sonido = sonido.checked;
        guardarPrefs();
        if (sonido.checked) contextoAudio();
      });
    }
    var notificaciones = document.getElementById("live-pref-notify");
    if (notificaciones) {
      notificaciones.checked = estado.prefs.notificaciones;
      notificaciones.addEventListener("change", function () {
        estado.prefs.notificaciones = notificaciones.checked;
        guardarPrefs();
        if (notificaciones.checked && estado.activado) pedirPermisoNotificaciones();
        pintarNota();
      });
    }
    var criticas = document.getElementById("live-pref-crit");
    if (criticas) {
      criticas.checked = estado.prefs.soloCriticas;
      criticas.addEventListener("change", function () {
        estado.prefs.soloCriticas = criticas.checked;
        guardarPrefs();
      });
    }
  }

  // --------------------------------------- notificaciones del navegador y título
  // Sólo se usan con contexto seguro y permiso concedido. Si no, el aviso se
  // queda en el pop-up de la página y la barra explica por qué.
  function motivoSinNotificaciones() {
    if (typeof window.Notification === "undefined") {
      return "Este navegador no admite notificaciones; el aviso queda en la página.";
    }
    if (window.isSecureContext !== true) {
      return "Notificaciones no disponibles por HTTP con una IP: usa localhost " +
        "o HTTPS. El aviso queda en la página.";
    }
    if (window.Notification.permission === "denied") {
      return "Notificaciones bloqueadas en el navegador; el aviso queda en la página.";
    }
    if (window.Notification.permission === "default") {
      return "Notificaciones sin permiso todavía; el aviso queda en la página.";
    }
    return "";
  }

  function pintarNota() {
    var nota = document.getElementById("live-note");
    if (!nota) return;
    var motivo = (estado.activado && estado.prefs.notificaciones)
      ? motivoSinNotificaciones() : "";
    if (!motivo) {
      nota.textContent = "";
      nota.hidden = true;
      return;
    }
    nota.textContent = motivo;
    nota.hidden = false;
  }

  function notificar(severidad, titulo, texto, enlace, id) {
    if (!estado.activado || !estado.prefs.notificaciones) return;
    if (motivoSinNotificaciones()) {
      pintarNota();
      return;
    }
    var etiqueta = ETIQUETA_SEV[severidad] || "Alerta";
    try {
      var avisoNavegador = new window.Notification("Batrade · " + etiqueta, {
        body: texto ? String(titulo) + " — " + String(texto) : String(titulo),
        tag: "batrade-alerta-" + String(id),
        silent: true  // el tono lo pone Web Audio; no se duplica
      });
      avisoNavegador.onclick = function () {
        window.focus();
        if (enlace) window.location.assign(enlace);
        avisoNavegador.close();
      };
    } catch (error) {
      // Si el navegador rechaza la notificación, el pop-up ya está en pantalla.
    }
  }

  function contarNoVistas(cantidad) {
    estado.noVistas += cantidad;
    pintarTitulo();
  }

  function pintarTitulo() {
    document.title = estado.noVistas > 0
      ? "(" + estado.noVistas + ") Batrade"
      : estado.tituloOriginal;
  }

  function limpiarNoVistas() {
    if (!estado.noVistas) return;
    estado.noVistas = 0;
    pintarTitulo();
  }

  // Si la preferencia "activado" sobrevivió a la recarga, el primer gesto en la
  // página es lo que desbloquea el audio y, si falta, pide el permiso de
  // notificaciones (los navegadores sólo lo conceden tras una interacción).
  function desbloquearConGesto() {
    if (!estado.activado) return;
    if (!estado.audio && estado.prefs.sonido) contextoAudio();
    if (estado.prefs.notificaciones) pedirPermisoNotificaciones();
  }
  document.addEventListener("click", desbloquearConGesto);
  document.addEventListener("keydown", desbloquearConGesto);

  document.addEventListener("visibilitychange", function () {
    window.clearTimeout(estado.temporizador);
    if (document.hidden) {
      estado.espera = intervalo();
      if (!estado.detenido) programar(estado.espera);
      return;
    }
    // Al volver a la pestaña, el contador del título se limpia y se sondea ya.
    limpiarNoVistas();
    if (estado.detenido) return;
    estado.espera = intervalo();
    sondear();
  });

  window.addEventListener("focus", limpiarNoVistas);

  cargarPrefs();
  conectarControles();
  pintarInterruptor();
  pintarNota();
  enlazar_origenes();
  // El script va con defer, así que el DOM ya está listo; el listener cubre
  // cualquier carga en la que live.js acabe ejecutándose antes (p. ej. inline).
  document.addEventListener("DOMContentLoaded", enlazar_origenes);
  sondear();
}());
