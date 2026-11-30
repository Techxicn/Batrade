"""Carga y validación de config.yaml + .env.

Todo lo configurable vive aquí; nada está hardcodeado en el código fuente (RNF-03).
Los secretos se resuelven por nombre de variable de entorno, nunca del YAML.
"""
from __future__ import annotations

import ipaddress
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from batrade.net import ifaces
from batrade.net.iputil import default_gateway, valid_ipv4

log = logging.getLogger("batrade.config")


class ConfigError(Exception):
    """Error de configuración con todos los problemas detectados."""

    def __init__(self, errors: list[str]):
        self.errors = list(errors)
        super().__init__("; ".join(self.errors))


# --------------------------------------------------------------------------- #
# Secciones
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class NetworkCfg:
    interface: str = "eth0"
    # Interfaz de captura (puerto espejo). Ya resuelta: si el YAML trae null,
    # es igual a ``interface``. Puede no tener IPv4: es lo normal en un espejo.
    capture_interface: str = "eth0"
    cidr: str = "192.168.1.0/24"
    gateway_ip: str | None = None
    dhcp_server_ip: str | None = None


@dataclass(slots=True)
class SensorCfg:
    mode: str = "auto"
    sweep_interval: int = 30
    presence_misses: int = 3
    heartbeat_interval: int = 15
    retention_days: int = 90
    neighbor_watch: bool = True
    # Segundos sin ninguna observación en modo live antes de avisar en /health.
    capture_idle_warn_s: int = 600


@dataclass(frozen=True, slots=True)
class RiskyPort:
    port: int
    protocol: str
    service: str
    reason: str


@dataclass(slots=True)
class ScanCfg:
    enabled: bool = True
    max_concurrent: int = 2
    timing: str = "-T3"
    standard_timeout: int = 300
    quick_timeout: int = 120
    udp_timeout: int = 60
    quick_periodic_hours: int = 24
    weekly_rescan_days: int = 7
    # Objetivos que no se escanean nunca: IPs sueltas o redes CIDR. Sirve para
    # equipos que no responden y sólo dejarían XML a medias en cada intento.
    exclude: tuple[str, ...] = ()
    risky_ports: dict[tuple[str, int], RiskyPort] = field(default_factory=dict)


@dataclass(slots=True)
class DetectCfg:
    window_s: int = 10
    syn_ports_warn: int = 15
    syn_ports_crit: int = 100
    syn_dsts_crit: int = 25
    arp_sweep_ips: int = 30
    arp_verify: bool = True
    arp_verify_timeout: float = 1.5
    arp_exceptions: tuple[str, ...] = ()
    cooldown_s: int = 300


@dataclass(slots=True)
class FlowCfg:
    """Motor de flujos (detector de anomalías por conversación)."""

    # Apagado por defecto: el sensor se comporta igual que sin este módulo.
    enabled: bool = False
    # Ventana de agrupación, medida desde el primer paquete de cada flujo.
    window_s: int = 60
    # Puntuación a partir de la cual un flujo es anómalo.
    anomaly_threshold: float = 0.95
    # Ruta base del modelo entrenado, sin extensión: el código añade .npz y .json.
    model_path: Path = Path("var/flow_model")
    # Segmentador del artefacto: none | kmeans | segmentado (D-07).
    # kmeans usa el IF global y etiqueta cada flujo con su segmento;
    # segmentado puntúa con el IF del segmento (cae al global si es pequeño).
    segmenter: str = "kmeans"


LLM_PROVIDERS: tuple[str, ...] = (
    "openai", "anthropic", "gemini", "ollama", "openai-compatible",
)


@dataclass(slots=True)
class LlmCfg:
    """Explicador bajo demanda de alertas con cualquier LLM vía API key (D-19)."""

    # Proveedor de API: openai (OpenAI oficial), openai-compatible (DeepSeek,
    # GLM, OpenRouter, Groq, Mistral, xAI, Together, LM Studio…), anthropic,
    # gemini u ollama.
    provider: str = "openai"
    # Vacío = endpoint oficial del proveedor; obligatorio para openai-compatible.
    endpoint: str = ""
    # Sin modelo por defecto en el tipo genérico: lo elige el usuario o lo
    # resuelve config.yaml. Evita enviar «gpt-4o-mini» a DeepSeek/GLM por error.
    model: str = ""
    api_key_env: str = "LLM_API_KEY"
    api_key: str | None = field(default=None, repr=False)
    # 45 s: la generación de texto en la nube puede tardar bastante más que un
    # listado de modelos. Sigue siendo configurable en config.yaml (1..120).
    timeout_s: float = 45.0
    max_chars: int = 1600


@dataclass(slots=True)
class NotifyCfg:
    channels: list[dict[str, Any]] = field(default_factory=lambda: [{"type": "local"}])
    timeout_s: float = 8.0
    max_attempts: int = 8
    # Rotación de var/alerts.log: tamaño máximo por archivo y copias que se
    # conservan (alerts.log.1, .2, ...). Sin tope, el archivo llenaba el disco.
    local_max_mb: int = 10
    local_backups: int = 3


@dataclass(slots=True)
class DashboardCfg:
    host: str = "127.0.0.1"
    port: int = 8000
    auth_token: str | None = None
    # Cadencia del sondeo de /api/live que hace el panel en vivo (segundos).
    live_poll_s: int = 3


@dataclass(slots=True)
class PathsCfg:
    db: Path = Path("var/batrade.db")
    scans_dir: Path = Path("var/scans")
    log_dir: Path = Path("var/log")
    alerts_log: Path = Path("var/alerts.log")
    oui_file: Path = Path("/usr/share/nmap/nmap-mac-prefixes")


@dataclass(slots=True)
class Config:
    root: Path
    network: NetworkCfg = field(default_factory=NetworkCfg)
    sensor: SensorCfg = field(default_factory=SensorCfg)
    scan: ScanCfg = field(default_factory=ScanCfg)
    detect: DetectCfg = field(default_factory=DetectCfg)
    flow: FlowCfg = field(default_factory=FlowCfg)
    llm: LlmCfg = field(default_factory=LlmCfg)
    notify: NotifyCfg = field(default_factory=NotifyCfg)
    dashboard: DashboardCfg = field(default_factory=DashboardCfg)
    paths: PathsCfg = field(default_factory=PathsCfg)
    # Interfaz/subred resueltas automáticamente y avisos para el operador.
    interface_auto: bool = False
    cidr_auto: bool = False
    # True si network.capture_interface venía en el YAML (no resuelta por defecto).
    capture_explicit: bool = False
    warnings: list[str] = field(default_factory=list)
    # Secretos cargados desde .env sin contaminar os.environ (S-02).
    secrets: dict[str, str] = field(default_factory=dict, repr=False)

    @property
    def network_obj(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(self.network.cidr, strict=False)

    def ensure_dirs(self) -> None:
        for d in (self.paths.db.parent, self.paths.scans_dir, self.paths.log_dir,
                  self.paths.alerts_log.parent):
            d.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------------------------------- #
# .env
# --------------------------------------------------------------------------- #
def load_dotenv(path: Path) -> dict[str, str]:
    """Parser mínimo de .env. Devuelve los pares sin escribir en ``os.environ`` (S-02).

    Un `.env` ilegible no puede tumbar el arranque: en una instalación systemd
    el fichero puede pertenecer a otro usuario. Se avisa y se sigue sin él.
    """
    values: dict[str, str] = {}
    if not path.exists():
        return values
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        log.warning("no se pudo leer %s: %s", path, exc)
        return values
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if not key:
            continue
        values[key] = val
    return values


# --------------------------------------------------------------------------- #
# Carga
# --------------------------------------------------------------------------- #
def _get(section: dict[str, Any], key: str, default: Any) -> Any:
    val = section.get(key, default)
    return default if val is None else val


def _parse_risky(raw: Any, errors: list[str]) -> dict[tuple[str, int], RiskyPort]:
    out: dict[tuple[str, int], RiskyPort] = {}
    if not isinstance(raw, list):
        errors.append("scan.risky_ports debe ser una lista de objetos")
        return out
    for item in raw:
        if not isinstance(item, dict):
            errors.append(f"scan.risky_ports: entrada inválida {item!r}")
            continue
        try:
            port = int(item["port"])
            proto = str(item.get("protocol", "tcp")).lower()
        except (KeyError, TypeError, ValueError):
            errors.append(f"scan.risky_ports: entrada sin port/protocol válido: {item!r}")
            continue
        if not 1 <= port <= 65535:
            errors.append(f"scan.risky_ports: puerto fuera de rango: {port}")
            continue
        if proto not in ("tcp", "udp"):
            errors.append(f"scan.risky_ports: protocolo inválido {proto!r} en puerto {port}")
            continue
        if (proto, port) in out:
            errors.append(f"scan.risky_ports: {proto}/{port} está duplicado")
            continue
        out[(proto, port)] = RiskyPort(
            port=port,
            protocol=proto,
            service=str(item.get("service") or f"{proto}/{port}"),
            reason=str(item.get("reason") or "Servicio considerado riesgoso"),
        )
    return out


def _parse_exclude(raw: Any, errors: list[str]) -> tuple[str, ...]:
    """Normaliza ``scan.exclude``: IPv4 sueltas o redes CIDR normalizadas.

    Se valida al cargar para que un typo no deje un objetivo «excluido» que en
    realidad se sigue escaneando: es la vía que ofrece el mensaje de /health.
    """
    if not isinstance(raw, list):
        errors.append("scan.exclude debe ser una lista de IPs o redes CIDR")
        return ()
    out: list[str] = []
    for item in raw:
        texto = str(item).strip()
        ip = valid_ipv4(texto)
        if ip:
            out.append(ip)
            continue
        try:
            red = ipaddress.IPv4Network(texto, strict=False)
        except ValueError:
            errors.append(f"scan.exclude: {item!r} no es una IP ni una red IPv4")
            continue
        out.append(str(red))
    return tuple(dict.fromkeys(out))


def _ruta_modelo(valor: Any, base: Path) -> Path:
    """Ruta del modelo sin extensión; relativa a la raíz del proyecto."""
    ruta = Path(str(valor))
    return ruta if ruta.is_absolute() else (base / ruta)


# Hosts que no exponen el panel fuera de la máquina.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def validar_host_expuesto(host: str, token: str | None) -> str | None:
    """Error si ``host`` saca el panel de loopback sin token; ``None`` si vale.

    Una sola regla para los dos caminos que pueden mover el panel:
    ``dashboard.host`` en config.yaml (lo valida ``load_config``) y
    ``batrade dashboard --host``, que se salta el YAML. Con la regla duplicada
    uno de los dos acaba olvidándose, y fue el de la CLI: sólo advertía.
    """
    if host in LOOPBACK_HOSTS or token:
        return None
    return (f"dashboard.host={host!r} expone el panel fuera de loopback: "
            "definir DASHBOARD_TOKEN en .env (RNF-05)")


def _es_host_local_o_privado(host: str) -> bool:
    h = host.lower()
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(ip.is_loopback or ip.is_private)


def validar_endpoint_llm(endpoint: str, *, require_https: bool = False) -> str | None:
    """Valida una URL de API LLM: http(s), sin credenciales embebidas ni controles.

    Con ``require_https=True`` (cuando se envía una API key) exige HTTPS para
    hosts públicos de internet, permitiendo HTTP únicamente en loopback o LAN
    privada.
    """
    raw = str(endpoint or "").strip()
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        return f"llm.endpoint inválido: {endpoint!r}"
    parts = urlsplit(raw)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return f"llm.endpoint debe ser una URL http(s) válida: {endpoint!r}"
    if parts.username or parts.password:
        return "llm.endpoint no admite credenciales embebidas en la URL"
    if require_https and parts.scheme != "https" and not _es_host_local_o_privado(parts.hostname):
        return (
            f"llm.endpoint ({parts.hostname}) usa HTTP en claro hacia un host público; "
            "usa HTTPS para no exponer tu API key"
        )
    return None


def save_dotenv_secret(root: Path, key: str, value: str) -> Path:
    """Guarda o actualiza una clave en ``<root>/.env`` con permisos ``0o600``."""
    nombre = str(key or "").strip()
    if not nombre or not all(c.isupper() or c.isdigit() or c == "_" for c in nombre) or not nombre[0].isalpha():
        raise ValueError(f"nombre de variable inválido en .env: {key!r}")
    secreto = str(value or "").strip()
    if not secreto or any(ord(c) < 0x20 or ord(c) == 0x7F for c in secreto):
        raise ValueError("la clave no puede estar vacía ni contener saltos de línea o controles")
    ruta = Path(root) / ".env"
    lineas: list[str] = []
    if ruta.exists():
        lineas = ruta.read_text(encoding="utf-8", errors="replace").splitlines()
    actualizada = False
    nuevas: list[str] = []
    for linea in lineas:
        stripped = linea.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k, _ = stripped.split("=", 1)
            if k.strip() == nombre:
                nuevas.append(f"{nombre}={secreto}")
                actualizada = True
                continue
        nuevas.append(linea)
    if not actualizada:
        nuevas.append(f"{nombre}={secreto}")
    ruta.write_text("\n".join(nuevas) + "\n", encoding="utf-8")
    try:
        ruta.chmod(0o600)
    except OSError:  # pragma: no cover - sistemas sin permisos POSIX
        pass
    return ruta


def load_config(path: str | Path = "config.yaml",
                root: str | Path | None = None, *,
                env: Mapping[str, str] | None = None) -> Config:
    """Carga config.yaml y valida todo lo que puede romper el arranque.

    No crea directorios en disco (D-04): los puntos de entrada que escriben
    estado llaman a ``cfg.ensure_dirs()``. ``env`` recibe los pares leídos de
    ``.env``; las variables ya presentes en ``os.environ`` tienen prioridad.
    """
    cfg_path = Path(path)
    if not cfg_path.is_absolute():
        cfg_path = Path(root or Path.cwd()) / cfg_path
    if not cfg_path.exists():
        raise ConfigError([f"No existe el archivo de configuración: {cfg_path}"])

    try:
        raw_config = cfg_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError([f"No se pudo leer {cfg_path}: {exc}"]) from exc

    try:
        data = yaml.safe_load(raw_config) or {}
    except yaml.YAMLError as exc:
        raise ConfigError([f"YAML inválido en {cfg_path}: {exc}"]) from exc
    if not isinstance(data, dict):
        raise ConfigError([f"{cfg_path} debe contener un mapa en la raíz"])

    base = Path(root or cfg_path.parent).resolve()
    errors: list[str] = []

    net_raw = data.get("network") or {}
    sen_raw = data.get("sensor") or {}
    scan_raw = data.get("scan") or {}
    det_raw = data.get("detect") or {}
    flow_raw = data.get("flow") or {}
    llm_raw = data.get("llm") or {}
    not_raw = data.get("notify") or {}
    dash_raw = data.get("dashboard") or {}
    path_raw = data.get("paths") or {}

    mode = str(_get(sen_raw, "mode", "auto")).lower()
    warnings: list[str] = []
    info: ifaces.IfaceInfo | None = None

    # ------------------------------------------------------- interfaz/subred
    # ``auto`` permite arrancar en cualquier equipo (Ethernet o Wi-Fi) sin
    # editar el YAML: se elige la interfaz de la ruta por defecto.
    requested_iface = str(_get(net_raw, "interface", "auto")).strip()
    requested_cidr = str(_get(net_raw, "cidr", "auto")).strip()
    interface_auto = requested_iface.lower() in ifaces.AUTO_VALUES
    cidr_auto = requested_cidr.lower() in ifaces.AUTO_VALUES

    if interface_auto:
        info, reason = ifaces.pick(None)
        if info is None:
            interface = ""
            if mode in ("replay", "simulate"):
                warnings.append(
                    f"sin interfaz IPv4 autodetectable; el modo {mode} no necesita red real"
                )
            else:
                errors.append(
                    "no se pudo autodetectar una interfaz IPv4; define network.interface "
                    "con un nombre real (ver `python3 -m batrade interfaces`)"
                )
        else:
            interface = info.name
            warnings.append(f"interfaz autodetectada: {info.name} ({info.kind}) — {reason}")
            if info.wireless:
                warnings.append(
                    "interfaz Wi-Fi: la captura pasiva sólo verá el tráfico del propio "
                    "equipo; el barrido ARP y netlink siguen funcionando (para ver todo "
                    "el tráfico usa un puerto espejo)"
                )
    else:
        interface = requested_iface
        info = ifaces.find(interface)
        if info is None:
            errors.append(f"network.interface inexistente en este sistema: {interface}")

    if cidr_auto:
        derived = info.cidr if info is not None else None
        if derived:
            cidr = derived
            warnings.append(f"subred derivada de {interface}: {cidr}")
        else:
            cidr = "192.168.1.0/24"
            if mode in ("replay", "simulate"):
                warnings.append(
                    f"sin IPv4 para derivar la subred; se usa {cidr} para la simulación"
                )
            elif info is not None or interface_auto:
                errors.append(
                    f"network.cidr=auto pero {interface or 'la interfaz'} no tiene IPv4"
                )
    else:
        cidr = requested_cidr

    gateway_ip = net_raw.get("gateway_ip") or None
    if gateway_ip is None and mode in ("auto", "live", "degraded"):
        auto_gw = default_gateway()
        if auto_gw:
            try:
                inside = ipaddress.IPv4Address(auto_gw) in ipaddress.IPv4Network(cidr, strict=False)
            except ValueError:
                inside = False
            if inside:
                gateway_ip = auto_gw
                warnings.append(f"gateway autodetectado: {auto_gw}")
            else:
                warnings.append(
                    f"la ruta por defecto apunta a {auto_gw}, fuera de {cidr}; se deja sin "
                    "gateway hasta que definas network.gateway_ip"
                )

    network = NetworkCfg(
        interface=interface,
        capture_interface=interface,
        cidr=cidr,
        gateway_ip=gateway_ip,
        dhcp_server_ip=net_raw.get("dhcp_server_ip"),
    )
    # Si el YAML trae un gateway vacío, _get ya lo habría dejado en None.
    if network.gateway_ip in ("", "null", "None"):
        network.gateway_ip = None
    if network.dhcp_server_ip in ("", "null", "None"):
        network.dhcp_server_ip = None

    # --------------------------------------------------- interfaz de captura
    # null/auto = la misma que la de gestión. Una explícita se valida: existe
    # y no es loopback. Que no tenga IPv4 es lo normal en un puerto espejo, así
    # que solo se avisa en `doctor`, no aquí.
    pedida = str(net_raw.get("capture_interface") or "").strip()
    capture_explicit = False
    if pedida.lower() in ("", "null", "none", "auto"):
        pedida = ""          # igual que el gateway: null entre comillas también vale
    if pedida:
        cap_info = ifaces.find(pedida)
        if cap_info is None:
            errors.append(
                f"network.capture_interface inexistente en este sistema: {pedida}")
        elif cap_info.loopback:
            errors.append(
                f"network.capture_interface no puede ser loopback: {pedida}")
        else:
            network.capture_interface = pedida
            capture_explicit = True

    sensor = SensorCfg(
        mode=mode,
        sweep_interval=int(_get(sen_raw, "sweep_interval", 30)),
        presence_misses=int(_get(sen_raw, "presence_misses", 3)),
        heartbeat_interval=int(_get(sen_raw, "heartbeat_interval", 15)),
        retention_days=int(_get(sen_raw, "retention_days", 90)),
        neighbor_watch=bool(_get(sen_raw, "neighbor_watch", True)),
        capture_idle_warn_s=int(_get(sen_raw, "capture_idle_warn_s", 600)),
    )
    detect = DetectCfg(
        window_s=int(_get(det_raw, "window_s", 10)),
        syn_ports_warn=int(_get(det_raw, "syn_ports_warn", 15)),
        syn_ports_crit=int(_get(det_raw, "syn_ports_crit", 100)),
        syn_dsts_crit=int(_get(det_raw, "syn_dsts_crit", 25)),
        arp_sweep_ips=int(_get(det_raw, "arp_sweep_ips", 30)),
        arp_verify=bool(_get(det_raw, "arp_verify", True)),
        arp_verify_timeout=float(_get(det_raw, "arp_verify_timeout", 1.5)),
        arp_exceptions=tuple(str(m).lower() for m in (det_raw.get("arp_exceptions") or [])),
        cooldown_s=int(_get(det_raw, "cooldown_s", 300)),
    )
    flow = FlowCfg(
        enabled=bool(_get(flow_raw, "enabled", False)),
        window_s=int(_get(flow_raw, "window_s", 60)),
        anomaly_threshold=float(_get(flow_raw, "anomaly_threshold", 0.95)),
        model_path=_ruta_modelo(_get(flow_raw, "model_path", "var/flow_model"), base),
        segmenter=str(_get(flow_raw, "segmenter", "kmeans")).strip().lower(),
    )
    if flow.segmenter not in ("none", "kmeans", "segmentado"):
        errors.append(
            f"flow.segmenter debe ser none, kmeans o segmentado: {flow.segmenter!r}")
    if not 1 <= flow.window_s <= 3600:
        errors.append(f"flow.window_s debe estar entre 1 y 3600: {flow.window_s}")
    if not 0.0 <= flow.anomaly_threshold <= 1.0:
        errors.append(
            f"flow.anomaly_threshold debe estar entre 0 y 1: {flow.anomaly_threshold}")
    dotenv = dict(env or {})
    llm_key_env = str(_get(llm_raw, "api_key_env", "LLM_API_KEY")).strip() or "LLM_API_KEY"
    llm_api_key = (os.environ.get(llm_key_env) or dotenv.get(llm_key_env) or None)
    if llm_api_key:
        dotenv[llm_key_env] = llm_api_key
    llm_provider = str(_get(llm_raw, "provider", "openai")).strip().lower()
    # Un endpoint genérico no hereda el modelo por defecto de OpenAI: el usuario
    # tiene que elegir el modelo real del proveedor (D-19).
    llm_model_default = "" if llm_provider == "openai-compatible" else "gpt-4o-mini"
    llm = LlmCfg(
        provider=llm_provider,
        endpoint=str(_get(llm_raw, "endpoint", "") or "").strip(),
        model=str(_get(llm_raw, "model", llm_model_default)).strip(),
        api_key_env=llm_key_env,
        api_key=llm_api_key,
        timeout_s=float(_get(llm_raw, "timeout_s", 45.0)),
        max_chars=int(_get(llm_raw, "max_chars", 1600)),
    )
    if llm.provider not in LLM_PROVIDERS:
        errors.append(
            f"llm.provider debe ser uno de {', '.join(LLM_PROVIDERS)}: {llm.provider!r}"
        )
    if llm.provider == "openai-compatible" and not llm.endpoint:
        errors.append(
            "llm.endpoint es obligatorio con provider openai-compatible "
            "(p. ej. https://api.deepseek.com/v1)"
        )
    if not llm.model:
        errors.append("llm.model no puede estar vacío")
    if not 1.0 <= llm.timeout_s <= 120.0:
        errors.append(f"llm.timeout_s fuera de rango 1..120: {llm.timeout_s}")
    if not 200 <= llm.max_chars <= 8000:
        errors.append(f"llm.max_chars fuera de rango 200..8000: {llm.max_chars}")
    if llm.endpoint:
        err_llm = validar_endpoint_llm(llm.endpoint, require_https=bool(llm.api_key))
        if err_llm:
            errors.append(err_llm)
    scan = ScanCfg(
        enabled=bool(_get(scan_raw, "enabled", True)),
        max_concurrent=max(1, int(_get(scan_raw, "max_concurrent", 2))),
        timing=str(_get(scan_raw, "timing", "-T3")),
        standard_timeout=int(_get(scan_raw, "standard_timeout", 300)),
        quick_timeout=int(_get(scan_raw, "quick_timeout", 120)),
        udp_timeout=int(_get(scan_raw, "udp_timeout", 60)),
        quick_periodic_hours=int(_get(scan_raw, "quick_periodic_hours", 24)),
        weekly_rescan_days=int(_get(scan_raw, "weekly_rescan_days", 7)),
        exclude=_parse_exclude(scan_raw.get("exclude") or [], errors),
        risky_ports=_parse_risky(scan_raw.get("risky_ports") or [], errors),
    )
    notify = NotifyCfg(
        channels=list(not_raw.get("channels") or [{"type": "local"}]),
        timeout_s=float(_get(not_raw, "timeout_s", 8)),
        max_attempts=max(1, int(_get(not_raw, "max_attempts", 8))),
        local_max_mb=int(_get(not_raw, "local_max_mb", 10)),
        local_backups=int(_get(not_raw, "local_backups", 3)),
    )
    token_env = str(_get(dash_raw, "auth_token_env", "DASHBOARD_TOKEN"))
    dashboard = DashboardCfg(
        host=str(_get(dash_raw, "host", "127.0.0.1")),
        port=int(_get(dash_raw, "port", 8000)),
        auth_token=os.environ.get(token_env) or dotenv.get(token_env) or None,
        live_poll_s=int(_get(dash_raw, "live_poll_s", 3)),
    )

    def _path(key: str, default: str) -> Path:
        p = Path(str(_get(path_raw, key, default)))
        return p if p.is_absolute() else (base / p)

    paths = PathsCfg(
        db=_path("db", "var/batrade.db"),
        scans_dir=_path("scans_dir", "var/scans"),
        log_dir=_path("log_dir", "var/log"),
        alerts_log=_path("alerts_log", "var/alerts.log"),
        oui_file=_path("oui_file", "/usr/share/nmap/nmap-mac-prefixes"),
    )

    # ---------------------------------------------------------------- checks
    if sensor.mode not in ("auto", "live", "degraded", "replay", "simulate"):
        errors.append(f"sensor.mode inválido: {sensor.mode!r}")

    try:
        net = ipaddress.IPv4Network(network.cidr, strict=False)
        if not 16 <= net.prefixlen <= 30:
            errors.append(
                f"network.cidr fuera de alcance MVP (/{net.prefixlen}); usar /16../30, "
                "recomendado /24"
            )
        if str(net) != network.cidr:
            errors.append(
                f"network.cidr no está normalizado: {network.cidr!r} debería ser {str(net)!r}"
            )
    except ValueError as exc:
        errors.append(f"network.cidr inválido: {exc}")
        net = None

    for label, ip in (("network.gateway_ip", network.gateway_ip),
                      ("network.dhcp_server_ip", network.dhcp_server_ip)):
        if ip is None:
            continue
        try:
            addr = ipaddress.IPv4Address(str(ip))
        except ValueError:
            errors.append(f"{label} no es una IPv4 válida: {ip!r}")
            continue
        if net is not None and addr not in net:
            errors.append(f"{label} ({addr}) no pertenece a network.cidr ({net})")

    if not 15 <= sensor.sweep_interval <= 300:
        errors.append(f"sensor.sweep_interval fuera de rango 15..300: {sensor.sweep_interval}")
    if sensor.presence_misses < 1:
        errors.append("sensor.presence_misses debe ser >= 1")
    if sensor.heartbeat_interval < 5:
        errors.append("sensor.heartbeat_interval debe ser >= 5")
    if sensor.capture_idle_warn_s < 60:
        errors.append(
            f"sensor.capture_idle_warn_s debe ser >= 60: {sensor.capture_idle_warn_s}"
        )
    if sensor.retention_days < 1:
        errors.append("sensor.retention_days debe ser >= 1")
    if not 2 <= detect.window_s <= 600:
        errors.append(f"detect.window_s fuera de rango 2..600: {detect.window_s}")
    for name, val in (("syn_ports_warn", detect.syn_ports_warn),
                      ("syn_ports_crit", detect.syn_ports_crit),
                      ("syn_dsts_crit", detect.syn_dsts_crit),
                      ("arp_sweep_ips", detect.arp_sweep_ips)):
        if val < 1:
            errors.append(f"detect.{name} debe ser >= 1")
    if detect.syn_ports_warn >= detect.syn_ports_crit:
        errors.append("detect.syn_ports_warn debe ser menor que detect.syn_ports_crit")
    if detect.cooldown_s < 0:
        errors.append("detect.cooldown_s no puede ser negativo")
    if scan.quick_timeout < 1:
        errors.append(f"scan.quick_timeout debe ser >= 1: {scan.quick_timeout}")
    if scan.udp_timeout < 5:
        errors.append(f"scan.udp_timeout debe ser >= 5: {scan.udp_timeout}")
    if scan.quick_periodic_hours < 1:
        errors.append(f"scan.quick_periodic_hours debe ser >= 1: {scan.quick_periodic_hours}")
    if scan.weekly_rescan_days < 1:
        errors.append(f"scan.weekly_rescan_days debe ser >= 1: {scan.weekly_rescan_days}")
    # Un timeout absurdo bloquea un worker de escaneo durante horas.
    for nombre in ("standard_timeout", "quick_timeout", "udp_timeout"):
        valor = getattr(scan, nombre)
        if valor > 3600:
            errors.append(f"scan.{nombre} no puede superar 3600 s: {valor}")
    if not 1 <= dashboard.port <= 65535:
        errors.append(f"dashboard.port inválido: {dashboard.port}")
    if not 1 <= dashboard.live_poll_s <= 60:
        errors.append(
            "dashboard.live_poll_s fuera de rango 1..60: "
            f"{dashboard.live_poll_s}"
        )
    error_host = validar_host_expuesto(dashboard.host, dashboard.auth_token)
    if error_host:
        errors.append(error_host)
    if not 0.5 <= notify.timeout_s <= 60:
        errors.append(f"notify.timeout_s fuera de rango 0.5..60: {notify.timeout_s}")
    if notify.local_max_mb < 1:
        errors.append(f"notify.local_max_mb debe ser >= 1: {notify.local_max_mb}")
    if notify.local_backups < 0:
        errors.append(f"notify.local_backups debe ser >= 0: {notify.local_backups}")
    valid_channels = {"local", "telegram", "discord"}
    for ch in notify.channels:
        if not isinstance(ch, dict) or ch.get("type") not in valid_channels:
            errors.append(f"notify.channels: canal inválido {ch!r}")

    if errors:
        raise ConfigError(errors)

    cfg = Config(root=base, network=network, sensor=sensor, scan=scan,
                 detect=detect, flow=flow, llm=llm, notify=notify,
                 dashboard=dashboard, paths=paths,
                 interface_auto=interface_auto, cidr_auto=cidr_auto,
                 capture_explicit=capture_explicit, warnings=warnings,
                 secrets=dotenv)
    return cfg


def load(config_path: str = "config.yaml", root: str | Path | None = None) -> Config:
    """Carga .env (sin modificar ``os.environ``) y después config.yaml."""
    base = Path(root or Path.cwd())
    dotenv = load_dotenv(base / ".env")
    return load_config(config_path, base, env=dotenv)
