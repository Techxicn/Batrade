"""Panel web de solo lectura mayoritaria sobre SQLite (RF-17).

Escrituras permitidas, deliberadamente acotadas (decisión C1 del análisis):
  - devices.alias / devices.estado_confianza
  - scan_requests (botón de escaneo manual)
  - events.disposicion (marcar falso positivo, para el KPI)
El sensor es el único que escribe eventos, puertos y cola de notificación.

Rutas JSON: ``GET /api/live`` (lectura) y los POST bajo demanda
``/config/llm/test`` y ``/devices/<id>/recomendar`` (protegidos por CSRF y por
la sesión del panel). El resto de rutas sigue devolviendo HTML.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import sqlite3
import threading
from datetime import datetime
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)

from batrade import db, store
from batrade.config import LLM_PROVIDERS
from batrade.device_type import DEVICE_TYPE_LABEL, DEVICE_TYPES
from batrade.inventory import (approve_baseline, reclassify_device,
                               review_candidates)
from batrade.inventory import status as baseline_status
from batrade.net import caps as caps_mod
from batrade.net.iputil import ip_excluded, ip_in_cidr, now_ms, valid_ipv4
from batrade.net.nmap_scan import udp_risky_ports
from batrade.redact import redactar, secretos_conocidos

if TYPE_CHECKING:  # sólo para anotaciones: `from __future__ import annotations`
    from batrade.config import Config

TRUST_LABEL = {"confiable": "Confiable", "desconocido": "Desconocido",
               "no_autorizado": "No autorizado"}
DISP_LABEL = {"sin_evaluar": "Sin evaluar", "tp": "Real (TP)",
              "fp": "Falso positivo (FP)"}
log = logging.getLogger("batrade.dashboard")
SEV_LABEL = {"info": "Informativo", "warn": "Advertencia", "crit": "Crítico"}
SEV_ICON = {"info": "·", "warn": "!", "crit": "!!"}


def _human_age(ms: int | None) -> str:
    if ms is None:
        return "nunca"
    delta = max(0, now_ms() - int(ms))
    sec = delta // 1000
    if sec < 60:
        return f"hace {sec} s"
    if sec < 3600:
        return f"hace {sec // 60} min"
    if sec < 86400:
        return f"hace {sec // 3600} h"
    return f"hace {sec // 86400} d"


def verification_label(raw) -> dict | None:
    """Etiqueta del estado de verificación ARP de un evento.

    ``detalle_json.verificacion`` puede ser un texto (formato histórico, cuando
    la sonda confirmó o descartó) o un bloque ``{"estado", "motivo"}`` con
    ``no_verificable`` / ``sin_respuesta``. Devuelve ``None`` si el evento no
    tiene verificación asociada, para no inventar un estado.
    """
    try:
        detalle = json.loads(raw or "{}")
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(detalle, dict):
        return None
    info = detalle.get("verificacion")
    if isinstance(info, dict):
        estado = str(info.get("estado") or "")
        motivo = str(info.get("motivo") or "")
        if estado == "no_verificable":
            return {"clase": "", "texto": "no verificable", "motivo": motivo}
        if estado == "sin_respuesta":
            return {"clase": "warn", "texto": "sin respuesta", "motivo": motivo}
        if estado:
            return {"clase": "ok", "texto": estado, "motivo": motivo}
    # El texto plano es el formato histórico de "confirmó/descartó": la
    # etiqueta "verificado" la sigue dando la columna `verified`.
    return None


# --------------------------------------------------------------------------- #
# Panel en vivo: serialización de la única ruta JSON (GET /api/live)
# --------------------------------------------------------------------------- #
LIVE_TEXT_MAX = 300
DEVICES_LIMIT = 500
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _start_of_today_ms() -> int:
    """Medianoche local en ms epoch: el mismo corte de "hoy" que usa el panel."""
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    return int(today.timestamp() * 1000)


def _event_detail(raw) -> dict:
    try:
        data = json.loads(raw or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}
    return data if isinstance(data, dict) else {}


def _clean_text(value: Any, limit: int = LIVE_TEXT_MAX) -> str | None:
    """Texto de red saneado para JSON: sin controles, en una línea y recortado.

    No escapa HTML a propósito: la respuesta va como ``application/json`` y el
    cliente pinta con ``textContent``. El serializador añade además el escape
    ``\\u003c`` / ``\\u003e`` / ``\\u0026`` como segunda barrera.
    """
    if value is None:
        return None
    text = _CONTROL_CHARS.sub("", str(value).replace("\r", " ").replace("\n", " "))
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text or None


def _live_event(row: sqlite3.Row) -> dict[str, Any]:
    """Evento warn/crit con el texto ya saneado para el sondeo del panel.

    ``detalle_json`` manda sobre las columnas: un evento que trae su par
    origen/destino completo no pierde información, y si no lo trae se usan las
    columnas del propio evento.
    """
    det = _event_detail(row["detalle_json"])
    return {
        "id": int(row["id"]),
        "severidad": str(row["severidad"]),
        "tipo": _clean_text(row["tipo"]) or "",
        "ts": int(row["last_ts"]),
        "resumen": _clean_text(det.get("resumen")),
        "por_que": _clean_text(det.get("por_que")),
        "accion": _clean_text(det.get("accion")),
        "ip_origen": _clean_text(det.get("ip_origen") or row["ip_origen"]),
        "mac_origen": _clean_text(det.get("mac_origen") or row["mac_origen"]),
        "ip_destino": _clean_text(det.get("ip_destino") or row["ip_destino"]),
        "mac_destino": _clean_text(det.get("mac_destino")),
    }


# --------------------------------------------------------------------------- #
# Enlaces del origen al equipo: la tabla de alertas muestra ip/mac y el panel
# necesita saber a qué /devices/<id> llevan. Es una lectura del inventario,
# no un cambio de esquema: la tabla de eventos no guarda device_id.
# --------------------------------------------------------------------------- #
def _origen_device_id(conn: sqlite3.Connection, ip: str | None, mac: str | None,
                      cache: dict[tuple[str, str], int | None]) -> int | None:
    """``devices.id`` del origen de un evento, o ``None`` si no está fichado.

    La MAC manda porque es la identidad del equipo (``devices.mac`` es única),
    igual que en ``store.events_for_device``. Sin MAC se cae a la IP actual,
    que es lo que la tabla muestra; si esa IP ya no es de ningún equipo, el
    origen se queda como texto en vez de enlazar a un dispositivo equivocado.
    """
    clave = (mac or "", ip or "")
    if clave in cache:
        return cache[clave]
    device_id = None
    if mac:
        for candidata in (mac, mac.lower()):
            row = store.get_device_by_mac(conn, candidata)
            if row is not None:
                device_id = int(row["id"])
                break
    if device_id is None and ip:
        row = store.get_device_by_ip(conn, ip)
        if row is not None:
            device_id = int(row["id"])
    cache[clave] = device_id
    return device_id


def _origenes(conn: sqlite3.Connection, rows) -> dict[int, int]:
    """``{event_id: device_id}`` de los eventos cuyo origen sí está fichado."""
    cache: dict[tuple[str, str], int | None] = {}
    mapa: dict[int, int] = {}
    for row in rows:
        device_id = _origen_device_id(conn, row["ip_origen"], row["mac_origen"], cache)
        if device_id is not None:
            mapa[int(row["id"])] = device_id
    return mapa


def _safe_redirect(target: str | None, fallback: str, *,
                   allow_same_origin: bool = False) -> str:
    """Valida que una redirección permanezca dentro del propio panel.

    Rechaza esquemas externos, URLs de protocolo relativo (``//host``), barras
    invertidas (``/\\host``) y caracteres de control. Con
    ``allow_same_origin=True`` (p. ej. ``Referer``) admite una URL absoluta del
    mismo ``request.host`` y devuelve sólo su ruta y query relativos.
    """
    if not target:
        return fallback
    raw = str(target).strip()
    if (not raw or "\\" in raw or raw.startswith("//")
            or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw)):
        return fallback
    parts = urlsplit(raw)
    if parts.scheme or parts.netloc:
        if not (allow_same_origin and parts.scheme in ("http", "https")
                and parts.netloc == request.host):
            return fallback
        path = parts.path or "/"
        if not path.startswith("/") or path.startswith("//"):
            return fallback
        return f"{path}?{parts.query}" if parts.query else path
    if not parts.path.startswith("/") or parts.path.startswith("//"):
        return fallback
    return f"{parts.path}?{parts.query}" if parts.query else parts.path


def _json_response(payload: dict[str, Any], status: int = 200) -> Response:
    """JSON sin caché y con ``<``/``>``/``&`` escapados (defensa en profundidad)."""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    body = (body.replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026"))
    resp = Response(body, status=status, mimetype="application/json")
    resp.headers["Cache-Control"] = "no-store"
    return resp


def create_app(cfg: Config) -> Flask:
    cfg.ensure_dirs()
    db.initialize(cfg.paths.db)
    caps = caps_mod.probe()
    mode, mode_notes = caps_mod.resolve_mode(cfg.sensor.mode, caps)
    _udp_ports, udp_note = udp_risky_ports(cfg, caps)

    app = Flask(__name__)
    secret = (hashlib.sha256(cfg.dashboard.auth_token.encode()).hexdigest()
              if cfg.dashboard.auth_token else secrets.token_hex(16))
    app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_HTTPONLY=True,
        JSON_SORT_KEYS=False,
    )
    app.config["KG_CFG"] = cfg
    app.config["KG_CAPS"] = caps
    app.config["KG_MODE"] = mode

    # ------------------------------------------------ API key de IA en sesión
    # La clave NO se guarda en cookies, SQLite ni logs: queda en la memoria del
    # proceso, asociada a un identificador aleatorio de esta sesión del panel.
    # Un reinicio del panel la pierde; para persistir hay que usar .env.
    _llm_keys: dict[str, dict[str, tuple[str, int]]] = {}
    _llm_keys_lock = threading.Lock()
    _LLM_KEY_TTL_MS = 8 * 60 * 60 * 1000

    def _llm_session_id(*, create: bool = False) -> str | None:
        sid = session.get("llm_key_id")
        if not sid and create:
            sid = secrets.token_urlsafe(18)
            session["llm_key_id"] = sid
        return str(sid) if sid else None

    def _remember_llm_key(value: str, provider: str) -> bool:
        key = str(value or "").strip()
        if not key or any(ord(c) < 0x20 or ord(c) == 0x7F for c in key):
            return False
        sid = _llm_session_id(create=True)
        if sid is None:  # pragma: no cover - create=True siempre devuelve uno
            return False
        with _llm_keys_lock:
            _llm_keys.setdefault(sid, {})[str(provider).strip().lower()] = (key, now_ms())
        return True

    def _session_llm_key(provider: str) -> str | None:
        sid = _llm_session_id()
        if sid is None:
            return None
        with _llm_keys_lock:
            por_proveedor = _llm_keys.get(sid)
            if not por_proveedor:
                return None
            item = por_proveedor.get(str(provider).strip().lower())
            if item is None:
                return None
            key, ts = item
            if now_ms() - ts > _LLM_KEY_TTL_MS:
                por_proveedor.pop(str(provider).strip().lower(), None)
                return None
            return key

    def _clear_session_llm_key() -> None:
        sid = _llm_session_id()
        if sid is None:
            return
        with _llm_keys_lock:
            _llm_keys.pop(sid, None)

    def _llm_key_source(provider: str) -> str:
        if _session_llm_key(provider):
            return "sesión (memoria)"
        if cfg.llm.api_key:
            return f".env ({cfg.llm.api_key_env})"
        return "ninguna"

    def _llm_efectivo(conn: sqlite3.Connection):
        from batrade.llm import effective_llm_config
        base = effective_llm_config(conn, cfg, api_key=None)
        key = _session_llm_key(base.provider)
        if key:
            return effective_llm_config(conn, cfg, api_key=key)
        return base

    # ------------------------------------------------------------- conexión
    def get_db() -> sqlite3.Connection:
        if "conn" not in g:
            g.conn = db.connect(cfg.paths.db)
        return g.conn

    app.get_db = get_db  # type: ignore[attr-defined]

    @app.teardown_appcontext
    def _close(_exc):  # noqa: ANN001
        conn = g.pop("conn", None)
        if conn is not None:
            conn.close()

    def _health(conn: sqlite3.Connection) -> dict:
        hb = store.get_heartbeat(conn, "sensor")
        age = now_ms() - int(hb["ts"]) if hb else None
        stale_after = cfg.sensor.heartbeat_interval * 3000
        detail: dict = {}
        if hb is not None and hb["detalle"]:
            try:
                detail = json.loads(hb["detalle"])
            except json.JSONDecodeError:
                detail = {}
        return {
            "age": age,
            "stale": age is None or age > stale_after,
            "detail": detail,
            "mode": detail.get("mode") or mode,
            "state": detail.get("state") or ("unknown" if hb is None else "running"),
            "caps": detail.get("caps") or caps.summary(),
        }

    # --------------------------------------------------------------- sesión
    @app.before_request
    def _guard():  # noqa: ANN202
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(18)
        endpoint = request.endpoint or ""
        if endpoint == "static":
            return None
        if endpoint != "login" and cfg.dashboard.auth_token and not session.get("auth"):
            if endpoint == "api_live":
                # Un GET de datos no puede acabar en el HTML del login: 401 JSON.
                return _json_response({"error": "sesión requerida"}, 401)
            return redirect(url_for("login", next=request.path))
        if request.method == "POST":
            sent = request.form.get("csrf") or request.headers.get("X-CSRF", "")
            if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
                abort(400, "Token CSRF inválido o ausente")
        return None

    # ------------------------------------------------------------ contexto
    @app.context_processor
    def _inject():  # noqa: ANN202
        conn = get_db()
        health = _health(conn)
        return {
            "cfg": cfg,
            "csrf": session.get("csrf", ""),
            "health": health,
            "mode": health["mode"],
            "learning": baseline_status(conn)["learning"],
            "trust_label": TRUST_LABEL,
            "sev_label": SEV_LABEL,
            "device_type_label": DEVICE_TYPE_LABEL,
        }

    @app.template_filter("ts")
    def _fmt_ts(ms):  # noqa: ANN001
        if ms is None or ms == "":
            return "—"
        return datetime.fromtimestamp(int(ms) / 1000).strftime("%d/%m/%Y %H:%M:%S")

    @app.template_filter("hora")
    def _fmt_hora(ms):  # noqa: ANN001
        if ms is None or ms == "":
            return "—"
        return datetime.fromtimestamp(int(ms) / 1000).strftime("%H:%M:%S")

    @app.template_filter("ago")
    def _fmt_ago(ms):  # noqa: ANN001
        return _human_age(None if ms is None or ms == "" else int(ms))

    @app.template_filter("mac")
    def _fmt_mac(mac):  # noqa: ANN001
        return mac or "—"

    @app.template_filter("json_pretty")
    def _json_pretty(raw):  # noqa: ANN001
        try:
            return json.dumps(json.loads(raw or "{}"), indent=2, ensure_ascii=False)
        except (json.JSONDecodeError, TypeError):
            return str(raw or "")

    @app.template_filter("verif")
    def _fmt_verif(raw):  # noqa: ANN001
        return verification_label(raw)

    # ------------------------------------------------------------- autenticación
    @app.route("/login", methods=["GET", "POST"])
    def login():  # noqa: ANN202
        if not cfg.dashboard.auth_token:
            return redirect(url_for("index"))
        if request.method == "POST":
            token = request.form.get("token", "")
            if hmac.compare_digest(token, cfg.dashboard.auth_token):
                session["auth"] = True
                return redirect(_safe_redirect(request.args.get("next"), url_for("index")))
            flash("Token incorrecto", "error")
        return render_template("login.html")

    # ------------------------------------------------------------------ panel
    @app.route("/")
    def index():  # noqa: ANN202
        conn = get_db()
        counts = store.count_devices(conn)
        since = _start_of_today_ms()
        sev = store.event_counts(conn, since)
        recent = store.list_events(conn, limit=8)
        base = baseline_status(conn)
        total_today = sum(sev.values())
        fp_today = store.false_positives_since(conn, since)
        return render_template(
            "index.html", counts=counts, sev=sev, recent=recent, base=base,
            origenes=_origenes(conn, recent),
            total_today=total_today, fp_today=int(fp_today),
            health=_health(conn), caps=caps.summary(), mode_notes=mode_notes,
            generado=now_ms(),
        )

    # ------------------------------------------------------------ dispositivos
    @app.route("/devices")
    def devices():  # noqa: ANN202
        conn = get_db()
        estado = request.args.get("estado") or None
        raw_tipo = request.args.get("tipo") or None
        tipo = raw_tipo if raw_tipo in DEVICE_TYPES else None
        search = request.args.get("q") or None
        only_online = request.args.get("online") == "1"
        limite = max(1, int(DEVICES_LIMIT))
        rows = store.list_devices(conn, estado=estado, tipo=tipo, search=search,
                                  only_online=only_online, limit=limite + 1)
        truncated = len(rows) > limite
        if truncated:
            rows = rows[:limite]
        counts = store.count_devices(conn)
        return render_template("devices.html", devices=rows, counts=counts,
                               truncated=truncated, limit=limite,
                               filtro={"estado": estado or "", "tipo": tipo or "",
                                       "q": search or "", "online": only_online})

    @app.route("/devices/<int:device_id>")
    def device_detail(device_id: int):  # noqa: ANN202
        conn = get_db()
        device = store.get_device(conn, device_id)
        if device is None:
            abort(404)
        assert device is not None  # abort no retorna; ayuda al type checker
        gateway_ip = baseline_status(conn)["gateway_ip"] or cfg.network.gateway_ip
        from batrade.llm import llm_config_ready
        llm = _llm_efectivo(conn)
        return render_template(
            "device.html", device=device, ports=store.list_ports(conn, device_id),
            history=store.list_history(conn, device_id),
            events=store.events_for_device(conn, device_id),
            is_gateway=(device["ip_actual"] == gateway_ip),
            scans=store.list_scans_for_device(conn, device_id, limit=10),
            profiles=("quick", "standard", "vuln"),
            llm_ready=llm_config_ready(llm),
        )

    @app.route("/devices/<int:device_id>", methods=["POST"])
    def device_update(device_id: int):  # noqa: ANN202
        conn = get_db()
        device = store.get_device(conn, device_id)
        if device is None:
            abort(404)
        estado = request.form.get("estado") or None
        alias = request.form.get("alias")
        tipo = request.form.get("tipo") or None
        try:
            changed = store.set_device_state(
                conn, device_id, estado=estado if estado in TRUST_LABEL else None,
                alias=alias if alias is not None else None)
            if tipo == "auto":
                era_manual = device["tipo_origen"] == "manual"
                prev_tipo = device["tipo_dispositivo"]
                clasif = reclassify_device(
                    conn, device_id,
                    gateway_ip=cfg.network.gateway_ip, force=True,
                )
                if era_manual or (clasif is not None and clasif.tipo != prev_tipo):
                    changed = True
            elif tipo in DEVICE_TYPES:
                changed = store.set_device_type(
                    conn, device_id, tipo, origen="manual",
                    motivo="fijado por el operador",
                ) or changed
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("device_detail", device_id=device_id))
        flash("Cambios guardados" if changed else "Sin cambios", "ok")
        return redirect(url_for("device_detail", device_id=device_id))

    # ----------------------------------------------------------------- alertas
    @app.route("/events")
    def events():  # noqa: ANN202
        conn = get_db()
        severidad = request.args.get("severidad") or None
        tipo = request.args.get("tipo") or None
        raw_disp = request.args.get("disposicion") or None
        disposicion = raw_disp if raw_disp in store.DISPOSITIONS else None
        rows = store.list_events(conn, severidad=severidad, tipo=tipo,
                                 disposicion=disposicion, limit=300)
        tipos = store.list_event_types(conn)
        stats = store.disposition_stats(conn)
        return render_template(
            "events.html", events=rows, tipos=tipos, stats=stats,
            disp_label=DISP_LABEL, origenes=_origenes(conn, rows),
            filtro={"severidad": severidad or "", "tipo": tipo or "",
                    "disposicion": disposicion or ""},
        )

    @app.route("/events/<int:event_id>/disposicion", methods=["POST"])
    def event_disposition(event_id: int):  # noqa: ANN202
        conn = get_db()
        value = request.form.get("disposicion", "sin_evaluar")
        try:
            store.set_disposition(conn, event_id, value)
        except ValueError:
            # Entrada inválida: 400 y nada escrito (antes se aceptaba en silencio).
            abort(400, description="Disposición inválida")
        flash("Disposición registrada (alimenta el KPI de falsos positivos)", "ok")
        return redirect(_safe_redirect(request.referrer, url_for("events"),
                                       allow_same_origin=True))

    @app.route("/events/<int:event_id>/explicar", methods=["GET", "POST"])
    def event_explain(event_id: int):  # noqa: ANN202
        """Explica una alerta bajo demanda con cualquier LLM vía API key (D-19/D-20).

        Nunca escribe en SQLite ni en ``.env`` ni guarda la API key en cookies de
        sesión: si el operador marca ``remember_key``, la clave queda sólo en la
        caché en memoria de la sesión (TTL 8 h), igual que en ``/config/llm``.
        """
        from batrade.config import LLM_PROVIDERS
        from batrade.llm import (LLM_PRESETS, LlmError, build_event_context,
                                 explain_event, resolve_endpoint)

        conn = get_db()
        event = store.get_event(conn, event_id)
        if event is None:
            abort(404)
        contexto = build_event_context(conn, event_id)

        llm_efectivo = _llm_efectivo(conn)
        form_state = {
            "provider": llm_efectivo.provider,
            "model": llm_efectivo.model,
            "endpoint": llm_efectivo.endpoint
                        or resolve_endpoint(llm_efectivo.provider, ""),
        }
        resultado = None
        if request.method == "POST":
            provider = (request.form.get("provider") or llm_efectivo.provider).strip().lower()
            model = (request.form.get("model") or "").strip()
            endpoint = (request.form.get("endpoint") or "").strip()
            api_key_in = (request.form.get("api_key") or "").strip()
            remember_key = request.form.get("remember_key") == "1"
            form_state = {
                "provider": provider if provider in LLM_PROVIDERS else llm_efectivo.provider,
                "model": model or llm_efectivo.model,
                "endpoint": endpoint,
            }
            if remember_key and api_key_in:
                if _remember_llm_key(api_key_in, form_state["provider"]):
                    flash(
                        "API key recordada en la memoria de esta sesión (8 h, nunca en disco)",
                        "ok",
                    )
                else:
                    flash("La API key contiene caracteres no válidos", "error")
            clave_efectiva = (
                api_key_in
                or _session_llm_key(form_state["provider"])
                or llm_efectivo.api_key
            )
            try:
                resultado = explain_event(
                    conn, event_id, cfg,
                    provider=form_state["provider"],
                    model=form_state["model"],
                    endpoint=endpoint,
                    api_key=clave_efectiva,
                )
            except LlmError as exc:
                flash(str(exc), "error")

        key_source = _llm_key_source(form_state["provider"])
        return render_template(
            "explain.html",
            event=event,
            contexto=contexto,
            resultado=resultado,
            form_state=form_state,
            presets=LLM_PRESETS,
            providers=LLM_PROVIDERS,
            key_source=key_source,
            has_saved_key=key_source != "ninguna",
        )

    # ---------------------------------------------------- configuración de IA
    @app.route("/config/llm")
    def llm_config():  # noqa: ANN202
        """Configuración visual del proveedor de IA (D-19).

        La API key nunca se renderiza ni se guarda en SQLite; solo se muestra su
        origen (sesión en memoria o ``.env``).
        """
        from batrade.llm import (DEFAULT_ENDPOINTS, DEFAULT_MODELS, LLM_PRESETS,
                                 PROVIDER_LABELS, SETTING_LLM_PROVIDER,
                                 llm_config_ready)
        conn = get_db()
        llm = _llm_efectivo(conn)
        key_source = _llm_key_source(llm.provider)
        return render_template(
            "config_llm.html",
            llm=llm,
            providers=[(p, PROVIDER_LABELS.get(p, p)) for p in LLM_PROVIDERS],
            defaults=DEFAULT_MODELS,
            endpoints=DEFAULT_ENDPOINTS,
            presets=LLM_PRESETS,
            key_source=key_source,
            has_key=key_source != "ninguna",
            env_managed=key_source.startswith(".env"),
            llm_ready=llm_config_ready(llm),
            saved=db.get_meta(conn, SETTING_LLM_PROVIDER) is not None,
        )

    @app.route("/config/llm/test", methods=["POST"])
    def llm_config_test():  # noqa: ANN202
        """Prueba el endpoint y devuelve los modelos disponibles (JSON)."""
        from batrade.config import validar_endpoint_llm
        from batrade.llm import (DEFAULT_MODELS, LlmError, list_available_models,
                                 resolve_endpoint)

        provider = (request.form.get("provider") or cfg.llm.provider).strip().lower()
        if provider not in LLM_PROVIDERS:
            return _json_response({"ok": False, "error": "Proveedor no soportado"}, 400)
        base_in = (request.form.get("base_url") or "").strip()
        if provider == "openai-compatible" and not base_in:
            return _json_response(
                {"ok": False, "error": "Indica la Base URL del proveedor"}, 400
            )
        base = resolve_endpoint(provider, base_in)
        if not base:
            return _json_response(
                {"ok": False, "error": "Indica la Base URL del proveedor"}, 400
            )
        err_url = validar_endpoint_llm(
            base, require_https=bool(request.form.get("api_key")
                                    or _session_llm_key(provider)
                                    or cfg.llm.api_key)
        )
        if err_url:
            return _json_response({"ok": False, "error": err_url}, 400)

        key = ((request.form.get("api_key") or "").strip()
               or _session_llm_key(provider) or cfg.llm.api_key or "")
        fallback = list(DEFAULT_MODELS.get(provider, DEFAULT_MODELS["openai-compatible"]))
        try:
            modelos = list_available_models(
                base, key, provider=provider, fallback=fallback,
                timeout_s=cfg.llm.timeout_s,
            )
        except LlmError as exc:
            return _json_response(
                {"ok": False, "error": redactar(str(exc), (key,) if key else ())}, 502
            )

        origen = "default" if modelos == fallback else "api"
        mensaje = (
            f"{len(modelos)} modelo(s) disponibles."
            if origen == "api"
            else "El proveedor no expone /models o no devolvió una lista; "
                 "escribe el nombre del modelo manualmente."
        )
        return _json_response({
            "ok": True,
            "models": modelos,
            "source": origen,
            "message": mensaje,
            "provider": provider,
            "base_url": base,
        })

    @app.route("/config/llm/save", methods=["POST"])
    def llm_config_save():  # noqa: ANN202
        """Guarda proveedor, endpoint y modelo; la API key queda solo en sesión."""
        from batrade.config import validar_endpoint_llm
        from batrade.llm import save_llm_settings

        provider = (request.form.get("provider") or "").strip().lower()
        base_in = (request.form.get("base_url") or "").strip()
        model = (request.form.get("model") or "").strip()
        key = (request.form.get("api_key") or "").strip()

        errores: list[str] = []
        if provider not in LLM_PROVIDERS:
            errores.append("Proveedor de IA no soportado")
        if provider == "openai-compatible" and not base_in:
            errores.append("La Base URL es obligatoria para OpenAI-Compatible")
        if not model:
            errores.append("Indica el modelo que quieres usar")
        base = (base_in or "").strip().rstrip("/")
        if base:
            err_url = validar_endpoint_llm(base, require_https=bool(key))
            if err_url:
                errores.append(err_url)
        if errores:
            for error in errores:
                flash(error, "error")
            return redirect(url_for("llm_config"))

        if _llm_key_source(provider).startswith(".env"):
            flash(
                "Configuración gestionada por .env. Para cambiarla, edita el "
                f"archivo .env ({cfg.llm.api_key_env}) y reinicia el panel.",
                "warn",
            )
            return redirect(url_for("llm_config"))

        if key and not _remember_llm_key(key, provider):
            flash("La API key contiene caracteres no válidos", "error")
            return redirect(url_for("llm_config"))

        save_llm_settings(
            get_db(), provider=provider, endpoint=base, model=model, ts=now_ms(),
        )
        if key:
            flash(
                f"Configuración de IA guardada: {provider} / {model}. "
                f"La API key queda solo en la memoria de esta sesión; para "
                f"persistir, añádela a .env como {cfg.llm.api_key_env} (permisos 600).",
                "ok",
            )
        elif provider == "ollama":
            flash(
                f"Configuración de IA guardada: {provider} / {model}. "
                "Ollama no requiere API key.",
                "ok",
            )
        else:
            flash(
                f"Configuración de IA guardada: {provider} / {model}. "
                f"No hay API key en esta sesión; añádela a .env como "
                f"{cfg.llm.api_key_env} (permisos 600).",
                "warn",
            )
        return redirect(url_for("llm_config"))

    @app.route("/config/llm/reset", methods=["POST"])
    def llm_config_reset():  # noqa: ANN202
        """Borra la configuración de IA del panel y la clave temporal.

        Nunca toca ``.env``: si la clave persistente está allí, el panel queda
        en modo gestionado y este botón no está disponible.
        """
        from batrade.llm import (SETTING_LLM_ENDPOINT, SETTING_LLM_MODEL,
                                 SETTING_LLM_PROVIDER, SETTING_LLM_UPDATED_TS)

        conn = get_db()
        llm = _llm_efectivo(conn)
        if _llm_key_source(llm.provider).startswith(".env"):
            flash(
                "Configuración gestionada por .env. Para cambiarla, edita el "
                f"archivo .env ({cfg.llm.api_key_env}) y reinicia el panel.",
                "warn",
            )
            return redirect(url_for("llm_config"))

        _clear_session_llm_key()
        for clave in (SETTING_LLM_PROVIDER, SETTING_LLM_ENDPOINT,
                      SETTING_LLM_MODEL, SETTING_LLM_UPDATED_TS):
            db.set_meta(conn, clave, None, now_ms())
        if cfg.llm.api_key:
            flash(
                "Configuración del panel borrada. La clave de .env sigue activa "
                "y se usará como configuración de respaldo.",
                "ok",
            )
        else:
            flash("Configuración de IA desconectada. Puedes empezar de nuevo.", "ok")
        return redirect(url_for("llm_config"))

    @app.route("/devices/<int:device_id>/recomendar", methods=["POST"])
    def device_recommend(device_id: int):  # noqa: ANN202
        """Genera recomendaciones para un dispositivo con el LLM configurado."""
        from batrade.llm import LlmError, llm_config_ready, recommend_device

        conn = get_db()
        if store.get_device(conn, device_id) is None:
            abort(404)
        llm = _llm_efectivo(conn)
        if not llm_config_ready(llm):
            return _json_response(
                {"ok": False, "error": "Configure la IA en ajustes"}, 409
            )
        try:
            resultado = recommend_device(
                conn, device_id, llm,
                secretos=secretos_conocidos(cfg.secrets),
            )
        except LlmError as exc:
            return _json_response(
                {"ok": False, "error": redactar(
                    str(exc), (llm.api_key,) if llm.api_key else ())}, 502
            )
        return _json_response({"ok": True, **resultado})

    # ---------------------------------------------------- panel en vivo (JSON)
    @app.route("/api/live")
    def api_live() -> Response:
        """Ruta JSON de lectura del panel; sólo GET.

        ``?after=<id>`` entrega los eventos warn/crit posteriores al cursor, en
        orden ascendente y con tope de 50. Sin ``after`` sólo se devuelven el
        cursor inicial (``max_id``), el resumen y el latido: abrir o recargar el
        panel no dispara una avalancha de avisos. Las repeticiones deduplicadas
        no crean filas nuevas y por tanto no se repiten; una escalada warn→crit
        sí llega con su id nuevo.

        ``max_id`` se lee **antes** que los eventos para que el cursor del
        cliente nunca pueda saltarse una fila insertada mientras se responde.
        Cada evento lleva ``device_id`` (o ``null``) para que la fila que el
        cliente inserta en /events enlace al equipo del origen.
        """
        conn = get_db()
        payload: dict[str, Any] = {"max_id": store.max_event_id(conn)}
        raw_after = request.args.get("after")
        if raw_after is not None:
            try:
                after = int(raw_after)
            except (TypeError, ValueError):
                return _json_response({"error": "after debe ser un entero"}, 400)
            if after < 0:
                return _json_response({"error": "after no puede ser negativo"}, 400)
            cache: dict[tuple[str, str], int | None] = {}
            eventos = []
            for row in store.events_since(conn, after, limit=store.LIVE_MAX_EVENTS):
                evento = _live_event(row)
                # Mismo criterio que la tabla: el panel en vivo necesita el id
                # para enlazar la fila recién insertada al dispositivo.
                evento["device_id"] = _origen_device_id(
                    conn, evento["ip_origen"], evento["mac_origen"], cache)
                eventos.append(evento)
            payload["eventos"] = eventos
        payload["resumen"] = store.live_summary(conn, _start_of_today_ms())
        health = _health(conn)
        payload["sensor"] = {
            "vivo": not health["stale"],
            "edad_s": (None if health["age"] is None
                       else max(0, int(health["age"] // 1000))),
        }
        return _json_response(payload)

    # ------------------------------------------------------------- línea base
    @app.route("/learning")
    def learning():  # noqa: ANN202
        conn = get_db()
        return render_template("learning.html", base=baseline_status(conn),
                               pending=review_candidates(conn),
                               all_devices=store.list_devices(conn, limit=200))

    @app.route("/learning/approve", methods=["POST"])
    def learning_approve():  # noqa: ANN202
        conn = get_db()
        include = request.form.get("include_random") == "1"
        result = approve_baseline(conn, include_random_mac=include)
        flash(f"Línea base aprobada: {result['aprobados']} confiables, "
              f"{result['pendientes']} en revisión", "ok")
        return redirect(url_for("learning"))

    # ---------------------------------------------------------------- escaneo
    @app.route("/scan", methods=["POST"])
    def scan_request():  # noqa: ANN202
        conn = get_db()
        objetivo = valid_ipv4(request.form.get("objetivo"))
        perfil = request.form.get("perfil", "quick")
        back = _safe_redirect(request.form.get("back"), url_for("devices"))
        if not objetivo or not ip_in_cidr(objetivo, cfg.network.cidr):
            flash(f"Objetivo inválido o fuera de {cfg.network.cidr}", "error")
            return redirect(back)
        if ip_excluded(objetivo, cfg.scan.exclude):
            flash(f"{objetivo} está excluido en scan.exclude", "warn")
            return redirect(back)
        if perfil not in ("quick", "standard", "vuln"):
            flash("Perfil inválido", "error")
            return redirect(back)
        if perfil == "vuln" and request.form.get("confirm") != "1":
            flash("El escaneo de vulnerabilidades es intrusivo: hay que confirmarlo", "error")
            return redirect(back)
        req_id = store.create_scan_request(conn, objetivo, perfil, "dashboard", now_ms())
        if req_id is None:
            flash("Ya hay un escaneo pendiente para ese objetivo y perfil", "warn")
        else:
            flash(f"Escaneo {perfil} solicitado para {objetivo}", "ok")
        return redirect(back)

    # ------------------------------------------------------------------ salud
    @app.route("/health")
    def health_page():  # noqa: ANN202
        conn = get_db()
        health = _health(conn)
        try:
            size = cfg.paths.db.stat().st_size
        except OSError:
            size = 0
        tools = store.tool_status(conn)
        hb = store.get_heartbeat(conn, "sensor")
        return render_template("health.html", health=health, caps=caps,
                               caps_summary=caps.summary(), mode_notes=mode_notes,
                               udp_note=udp_note,
                               tools=tools, heartbeat=hb, db_size=size,
                               failed_scans=store.recent_failed_scans(conn),
                               requests=store.list_scan_requests(conn, limit=20),
                               effective_mode=mode)

    @app.errorhandler(404)
    def _404(_exc):  # noqa: ANN202
        return render_template("error.html", code=404,
                               message="Ese recurso no existe"), 404

    @app.errorhandler(sqlite3.OperationalError)
    def _db_error(exc):  # noqa: ANN202
        texto = str(exc).lower()
        if "locked" in texto or "busy" in texto:
            return render_template(
                "error.html", code=503,
                message=("La base de datos está ocupada (el sensor está escribiendo). "
                         "Espera unos segundos y vuelve a intentarlo."),
            ), 503
        # Cualquier otro error de SQLite es un fallo real: no se disfraza de 503.
        log.exception("error de base de datos en el panel: %s", exc)
        return render_template("error.html", code=500,
                               message="Error interno de la base de datos"), 500

    @app.errorhandler(400)
    def _400(exc):  # noqa: ANN202
        return render_template("error.html", code=400,
                               message=getattr(exc, "description", "Petición inválida")), 400

    return app
