"""Clasificación del tipo de dispositivo por reglas explicables (D-17).

Deduce una categoría doméstica (``router``, ``camara``, ``impresora``, ``tv``,
``movil``, ``pc``, ``servidor``, ``iot`` o ``desconocido``) a partir de los
datos que Batrade ya recoge: fabricante (OUI), hostname, si la MAC es
aleatoria, si es el gateway de la red y los puertos/servicios observados por
``nmap``. No necesita puerto espejo ni dependencias externas.

Cada señal suma peso a su categoría y queda registrada en ``motivos`` para que
el operador pueda ver *por qué* un equipo recibió esa etiqueta y corregirla si
hace falta. Los fabricantes multi-categoría (Apple, Samsung, HP, Sony, LG…) no
clasifican por sí solos: sólo deciden cuando hay hostname o puertos que lo
confirmen.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

DEVICE_TYPES: tuple[str, ...] = (
    "router",
    "camara",
    "impresora",
    "tv",
    "movil",
    "pc",
    "servidor",
    "iot",
    "desconocido",
)

DEVICE_TYPE_ORIGINS: tuple[str, ...] = ("auto", "manual")

DEVICE_TYPE_LABEL: dict[str, str] = {
    "router": "Router / red",
    "camara": "Cámara IP",
    "impresora": "Impresora",
    "tv": "TV / media",
    "movil": "Móvil / tablet",
    "pc": "PC / portátil",
    "servidor": "Servidor / NAS",
    "iot": "IoT / domótica",
    "desconocido": "Desconocido",
}

# Prioridad determinista en caso de empate exacto de puntuación.
_TIE_ORDER: dict[str, int] = {t: i for i, t in enumerate(DEVICE_TYPES)}

# --------------------------------------------------------------------------- #
# Tablas de señales: (tipo, peso, descripción)
# --------------------------------------------------------------------------- #
# Puertos muy característicos de una categoría. Sólo se aplican a puertos open.
_PORT_SIGNALS: dict[tuple[str, int], tuple[str, int, str]] = {
    # Cámaras IP / NVR
    ("tcp", 554): ("camara", 6, "puerto 554/tcp (RTSP)"),
    ("tcp", 8554): ("camara", 5, "puerto 8554/tcp (RTSP)"),
    ("tcp", 37777): ("camara", 6, "puerto 37777/tcp (Dahua/NVR)"),
    ("tcp", 8899): ("camara", 5, "puerto 8899/tcp (ONVIF)"),
    # Impresoras
    ("tcp", 9100): ("impresora", 6, "puerto 9100/tcp (JetDirect)"),
    ("tcp", 631): ("impresora", 5, "puerto 631/tcp (IPP)"),
    ("tcp", 515): ("impresora", 5, "puerto 515/tcp (LPD)"),
    # TV / media / streaming
    ("tcp", 8008): ("tv", 5, "puerto 8008/tcp (Chromecast)"),
    ("tcp", 8009): ("tv", 5, "puerto 8009/tcp (Google Cast)"),
    ("tcp", 8060): ("tv", 6, "puerto 8060/tcp (Roku)"),
    ("tcp", 55000): ("tv", 5, "puerto 55000/tcp (Smart TV)"),
    ("tcp", 7000): ("tv", 4, "puerto 7000/tcp (AirPlay)"),
    # Móviles
    ("tcp", 62078): ("movil", 6, "puerto 62078/tcp (iOS sync)"),
    # PC / escritorio
    ("tcp", 3389): ("pc", 5, "puerto 3389/tcp (RDP)"),
    # Servidores / NAS / domótica central
    ("tcp", 2049): ("servidor", 5, "puerto 2049/tcp (NFS)"),
    ("tcp", 32400): ("servidor", 5, "puerto 32400/tcp (Plex)"),
    ("tcp", 5000): ("servidor", 4, "puerto 5000/tcp (DSM/NAS)"),
    ("tcp", 5001): ("servidor", 4, "puerto 5001/tcp (DSM HTTPS)"),
    ("tcp", 8123): ("servidor", 5, "puerto 8123/tcp (Home Assistant)"),
    ("tcp", 8006): ("servidor", 5, "puerto 8006/tcp (Proxmox)"),
    # IoT
    ("tcp", 1883): ("iot", 5, "puerto 1883/tcp (MQTT)"),
    ("tcp", 8883): ("iot", 5, "puerto 8883/tcp (MQTT TLS)"),
    ("udp", 5683): ("iot", 5, "puerto 5683/udp (CoAP)"),
    ("tcp", 6668): ("iot", 5, "puerto 6668/tcp (Tuya)"),
    # Infraestructura / router
    ("udp", 67): ("router", 5, "puerto 67/udp (DHCP)"),
    ("tcp", 53): ("router", 3, "puerto 53/tcp (DNS)"),
    ("udp", 53): ("router", 3, "puerto 53/udp (DNS)"),
}

# Palabras clave en el nombre de servicio o versión devuelto por nmap.
_SERVICE_SIGNALS: tuple[tuple[re.Pattern[str], str, int, str], ...] = (
    (re.compile(r"\b(rtsp|onvif|hikvision|dahua)\b", re.I), "camara", 5, "servicio de vídeo/cámara"),
    (re.compile(r"\b(ipp|jetdirect|printer|lpd)\b", re.I), "impresora", 5, "servicio de impresión"),
    (re.compile(r"\b(chromecast|airplay|roku|sonos|dlna)\b", re.I), "tv", 5, "servicio multimedia"),
    (re.compile(r"\b(iphone-sync|lockdownd)\b", re.I), "movil", 5, "servicio móvil"),
    (re.compile(r"\b(ms-wbt-server|rdp)\b", re.I), "pc", 4, "servicio RDP"),
    (re.compile(r"\b(mqtt|coap)\b", re.I), "iot", 4, "servicio IoT"),
    (re.compile(r"\b(dnsmasq|mikrotik|routeros|openwrt|dropbear)\b", re.I),
     "router", 4, "servicio de router/AP"),
    (re.compile(r"\b(synology|proxmox|plex|nfs|nginx|apache|openssh)\b", re.I),
     "servidor", 2, "servicio de servidor"),
)

# Patrones en hostname (saneado, sin confiar en mayúsculas/minúsculas).
_HOSTNAME_SIGNALS: tuple[tuple[re.Pattern[str], str, int, str], ...] = (
    (re.compile(r"(^|[-_.])(router|gateway|gw|ap|unifi|mikrotik|fritz|openwrt|tplink|asus-rt|rt-ax|rt-ac)([-_.\d]|$)", re.I),
     "router", 5, "hostname de red"),
    (re.compile(r"(^|[-_.])(cam|camara|camera|ipcam|nvr|dvr|hikvision|dahua|reolink|foscam|tapo|ezviz|wyze|ring)([-_.\d]|$)", re.I),
     "camara", 5, "hostname de cámara"),
    (re.compile(r"(^|[-_.])(printer|impresora|laserjet|deskjet|officejet|envy|epson|brother|canon|xerox|lexmark|kyocera|ricoh|brw[0-9a-f]|npi[0-9a-f])", re.I),
     "impresora", 5, "hostname de impresora"),
    (re.compile(r"(^|[-_.])(tv|smarttv|smart-tv|chromecast|roku|firetv|fire-tv|appletv|apple-tv|bravia|webos|tizen|shield|sonos|playstation|ps4|ps5|xbox|nintendo|switch)([-_.\d]|$)", re.I),
     "tv", 5, "hostname de TV/media"),
    (re.compile(r"(^|[-_.])(iphone|ipad|galaxy|pixel|android|redmi|poco|oneplus|xiaomi|huawei|moto|motorola|phone|movil|tablet)([-_.\d]|$)", re.I),
     "movil", 5, "hostname móvil"),
    (re.compile(r"(^|[-_.])(desktop|laptop|macbook|imac|mac-mini|macpro|thinkpad|ideapad|xps|pavilion|surface|workstation|pc|ubuntu|fedora|archlinux|manjaro|win10|win11)([-_.\d]|$)", re.I),
     "pc", 4, "hostname de PC"),
    (re.compile(r"(^|[-_.])(nas|server|srv|synology|qnap|truenas|proxmox|raspberrypi|raspberry|rpi|pihole|homeassistant|hassio|plex|docker|esxi|homelab)([-_.\d]|$)", re.I),
     "servidor", 5, "hostname de servidor/NAS"),
    (re.compile(r"(^|[-_.])(esp|esp32|esp8266|shelly|tasmota|sonoff|tuya|hue|philips-hue|nest|ecobee|roomba|roborock|alexa|echo|smartplug|plug|bulb|sensor|thermostat|aqara|meross)([-_.\d]|$)", re.I),
     "iot", 5, "hostname IoT"),
)

# Fabricantes (OUI) con categoría principal bastante definida. Se excluyen a
# propósito marcas generalistas (Apple, Samsung, HP, Sony, LG, Xiaomi, Huawei,
# Asus…) porque fabrican móviles, portátiles, TVs o routers por igual.
_VENDOR_SIGNALS: tuple[tuple[re.Pattern[str], str, int, str], ...] = (
    (re.compile(r"\b(hikvision|hangzhou hikvision|dahua|zhejiang dahua|axis communications|reolink|foscam|uniview|vivotek|hanwha|wyze|ezviz|arlo|ring)\b", re.I),
     "camara", 5, "fabricante de cámaras"),
    (re.compile(r"\b(brother|epson|seiko epson|xerox|lexmark|kyocera|ricoh|konica minolta|zebra technologies)\b", re.I),
     "impresora", 4, "fabricante de impresoras"),
    (re.compile(r"\b(mikrotik|ubiquiti|cisco|aruba|ruckus|juniper|avm|netgear|d-link|linksys|zyxel|fortinet|watchguard|meraki|sagemcom|technicolor|arris|humax|huawei technologies)\b", re.I),
     "router", 4, "fabricante de red"),
    (re.compile(r"\b(roku|sonos|vizio|hisense|tcl|nvidia)\b", re.I),
     "tv", 4, "fabricante de TV/media"),
    (re.compile(r"\b(espressif|tuya|shelly|allterco|signify|philips lighting|irobot|roborock|ecobee|nest labs|meross|broadlink|aqara|lumi united|lifx|sonoff|itead|bosch)\b", re.I),
     "iot", 4, "fabricante IoT"),
    (re.compile(r"\b(synology|qnap|raspberry pi|supermicro|proxmox|vmware|qemu|asustor|terramaster)\b", re.I),
     "servidor", 4, "fabricante de servidor/NAS"),
    (re.compile(r"\b(dell|lenovo|acer|msi|micro-star|gigabyte|asrock|framework|system76)\b", re.I),
     "pc", 3, "fabricante de PC"),
)


@dataclass(frozen=True, slots=True)
class DeviceClassification:
    """Resultado explicable de clasificar un dispositivo."""

    tipo: str
    confianza: str
    motivos: tuple[str, ...] = ()

    @property
    def motivo_texto(self) -> str | None:
        return ", ".join(self.motivos) if self.motivos else None


def _confianza(puntos: int) -> str:
    if puntos >= 6:
        return "alta"
    if puntos >= 3:
        return "media"
    if puntos >= 1:
        return "baja"
    return "ninguna"


def _port_fields(item: Any) -> tuple[str, int, str, str, str] | None:
    """Extrae (protocolo, puerto, estado, servicio, version) de Row o dict."""
    if isinstance(item, Mapping):
        getter = item.get
    else:
        try:
            keys = set(item.keys())
            getter = lambda k, d=None: item[k] if k in keys else d  # noqa: E731
        except Exception:
            return None
    raw_port = getter("puerto") if getter("puerto") is not None else getter("port")
    if raw_port is None:
        return None
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    proto = str(getter("protocolo") or getter("protocol") or "tcp").lower()
    estado = str(getter("estado") or getter("state") or "open").lower()
    servicio = str(getter("servicio") or getter("service") or "")
    version = str(getter("version") or "")
    return proto, port, estado, servicio, version


def classify_device(
    *,
    fabricante: str | None = None,
    hostname: str | None = None,
    mac_aleatoria: bool = False,
    ports: Iterable[Any] = (),
    is_gateway: bool = False,
) -> DeviceClassification:
    """Deduce el tipo de dispositivo y devuelve categoría, confianza y motivos."""
    puntos: dict[str, int] = {}
    motivos: dict[str, list[str]] = {}

    def sumar(tipo: str, peso: int, motivo: str) -> None:
        puntos[tipo] = puntos.get(tipo, 0) + peso
        lista = motivos.setdefault(tipo, [])
        if motivo not in lista:
            lista.append(motivo)

    if is_gateway:
        sumar("router", 8, "gateway de la subred")

    # Puertos y servicios abiertos observados por nmap.
    open_ports: set[tuple[str, int]] = set()
    for item in ports:
        parsed = _port_fields(item)
        if parsed is None:
            continue
        proto, port, estado, servicio, version = parsed
        if estado != "open":
            continue
        open_ports.add((proto, port))
        sig = _PORT_SIGNALS.get((proto, port))
        if sig is not None:
            sumar(sig[0], sig[1], sig[2])
        texto_srv = f"{servicio} {version}".strip()
        if texto_srv:
            for patron, tipo, peso, desc in _SERVICE_SIGNALS:
                if patron.search(texto_srv):
                    sumar(tipo, peso, f"{desc} ({port}/{proto})")

    # Combinaciones de puertos que caracterizan mejor un rol cuando van juntas.
    if ("tcp", 445) in open_ports and (("tcp", 135) in open_ports or ("tcp", 139) in open_ports):
        sumar("pc", 3, "compartición SMB/RPC")
    if ("tcp", 22) in open_ports and (("tcp", 80) in open_ports or ("tcp", 443) in open_ports):
        sumar("servidor", 2, "SSH + HTTP/HTTPS")

    # Hostname.
    host = (hostname or "").strip()
    if host:
        for patron, tipo, peso, desc in _HOSTNAME_SIGNALS:
            if patron.search(host):
                sumar(tipo, peso, f"{desc} ({host})")

    # Fabricante OUI.
    vendor = (fabricante or "").strip()
    if vendor:
        for patron, tipo, peso, desc in _VENDOR_SIGNALS:
            if patron.search(vendor):
                sumar(tipo, peso, f"{desc} ({vendor})")

    # MAC aleatoria: pista muy débil (sólo aporta si no hay nada más fuerte).
    if mac_aleatoria and not puntos:
        sumar("movil", 1, "MAC aleatoria (pista débil)")

    if not puntos:
        return DeviceClassification(tipo="desconocido", confianza="ninguna", motivos=())

    ganador = max(puntos.keys(), key=lambda t: (puntos[t], -_TIE_ORDER.get(t, 99)))
    return DeviceClassification(
        tipo=ganador,
        confianza=_confianza(puntos[ganador]),
        motivos=tuple(motivos.get(ganador, ())),
    )


# --------------------------------------------------------------------------- #
# Políticas de puertos por tipo de dispositivo (D-18)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class PortPolicyHit:
    """Incoherencia entre un puerto abierto y el rol del equipo."""

    severidad: str          # "warn" | "crit"
    motivo: str
    accion: str


_ACCION_AISLAR = (
    "Desactivar el servicio en el equipo, actualizar su firmware o aislarlo en "
    "una VLAN/red de invitados."
)

# Sólo se listan puertos claramente incoherentes con cada rol doméstico.
# `pc`, `servidor` y `desconocido` no tienen restricciones extra por defecto
# para no generar ruido en equipos legítimos de propósito general.
_PORT_POLICIES: dict[str, dict[tuple[str, int], PortPolicyHit]] = {
    "camara": {
        ("tcp", 23): PortPolicyHit(
            "crit",
            "Una cámara IP con Telnet abierto es el blanco típico de botnets IoT.",
            _ACCION_AISLAR,
        ),
        ("tcp", 2323): PortPolicyHit(
            "crit",
            "Una cámara IP con Telnet alternativo abierto suele indicar firmware vulnerable o comprometido.",
            _ACCION_AISLAR,
        ),
        ("tcp", 445): PortPolicyHit(
            "crit",
            "Una cámara IP no debería exponer compartición SMB.",
            _ACCION_AISLAR,
        ),
        ("tcp", 139): PortPolicyHit(
            "crit",
            "Una cámara IP no debería exponer NetBIOS/SMB.",
            _ACCION_AISLAR,
        ),
        ("tcp", 3389): PortPolicyHit(
            "crit",
            "Una cámara IP no tiene escritorio remoto RDP legítimo.",
            _ACCION_AISLAR,
        ),
        ("tcp", 22): PortPolicyHit(
            "warn",
            "SSH abierto en una cámara IP suele ser acceso de depuración de fábrica o no esperado.",
            _ACCION_AISLAR,
        ),
        ("tcp", 21): PortPolicyHit(
            "warn",
            "FTP en una cámara IP expone credenciales de acceso en claro.",
            _ACCION_AISLAR,
        ),
    },
    "iot": {
        ("tcp", 23): PortPolicyHit(
            "crit",
            "Un dispositivo IoT con Telnet abierto es altamente vulnerable a secuestro automatizado.",
            _ACCION_AISLAR,
        ),
        ("tcp", 2323): PortPolicyHit(
            "crit",
            "Un dispositivo IoT con Telnet alternativo abierto suele ser vector de botnets.",
            _ACCION_AISLAR,
        ),
        ("tcp", 445): PortPolicyHit(
            "crit",
            "Un dispositivo IoT no debería exponer compartición SMB.",
            _ACCION_AISLAR,
        ),
        ("tcp", 139): PortPolicyHit(
            "crit",
            "Un dispositivo IoT no debería exponer NetBIOS/SMB.",
            _ACCION_AISLAR,
        ),
        ("tcp", 3389): PortPolicyHit(
            "crit",
            "Un dispositivo IoT no tiene escritorio remoto RDP legítimo.",
            _ACCION_AISLAR,
        ),
        ("tcp", 5900): PortPolicyHit(
            "warn",
            "VNC expuesto en un dispositivo IoT es inusual y sin cifrar.",
            _ACCION_AISLAR,
        ),
        ("tcp", 22): PortPolicyHit(
            "warn",
            "SSH abierto en un dispositivo IoT suele ser innecesario o dejado por el fabricante.",
            _ACCION_AISLAR,
        ),
        ("tcp", 21): PortPolicyHit(
            "warn",
            "FTP en un dispositivo IoT expone credenciales en claro.",
            _ACCION_AISLAR,
        ),
    },
    "impresora": {
        ("tcp", 23): PortPolicyHit(
            "crit",
            "Una impresora con Telnet activo permite cambiar su configuración sin cifrar.",
            "Desactivar Telnet en la interfaz web de la impresora y usar HTTPS.",
        ),
        ("tcp", 2323): PortPolicyHit(
            "crit",
            "Una impresora con Telnet alternativo abierto permite gestión sin cifrar.",
            "Desactivar Telnet en la configuración de red de la impresora.",
        ),
        ("tcp", 3389): PortPolicyHit(
            "crit",
            "Una impresora no debería exponer escritorio remoto RDP.",
            _ACCION_AISLAR,
        ),
        ("tcp", 5900): PortPolicyHit(
            "warn",
            "VNC expuesto en una impresora es inusual.",
            _ACCION_AISLAR,
        ),
    },
    "tv": {
        ("tcp", 23): PortPolicyHit(
            "crit",
            "Un televisor o reproductor multimedia no debería exponer Telnet.",
            _ACCION_AISLAR,
        ),
        ("tcp", 2323): PortPolicyHit(
            "crit",
            "Un televisor o reproductor multimedia no debería exponer Telnet alternativo.",
            _ACCION_AISLAR,
        ),
        ("tcp", 445): PortPolicyHit(
            "crit",
            "Un televisor o reproductor multimedia no debería exponer SMB.",
            _ACCION_AISLAR,
        ),
        ("tcp", 139): PortPolicyHit(
            "crit",
            "Un televisor o reproductor multimedia no debería exponer NetBIOS/SMB.",
            _ACCION_AISLAR,
        ),
        ("tcp", 3389): PortPolicyHit(
            "crit",
            "Un televisor o reproductor multimedia no tiene escritorio remoto RDP legítimo.",
            _ACCION_AISLAR,
        ),
        ("tcp", 22): PortPolicyHit(
            "warn",
            "SSH abierto en una Smart TV o reproductor suele ser depuración no deseada.",
            _ACCION_AISLAR,
        ),
    },
    "movil": {
        ("tcp", 5555): PortPolicyHit(
            "crit",
            "ADB por red (5555/tcp) en un móvil permite control total del equipo sin cable.",
            "Desactivar «Depuración inalámbrica / ADB por red» en las opciones de desarrollador.",
        ),
        ("tcp", 23): PortPolicyHit(
            "crit",
            "Un móvil o tablet no debería exponer Telnet.",
            "Revisar apps instaladas y desconectar el dispositivo hasta verificarlo.",
        ),
        ("tcp", 2323): PortPolicyHit(
            "crit",
            "Un móvil o tablet no debería exponer Telnet alternativo.",
            "Revisar apps instaladas y desconectar el dispositivo hasta verificarlo.",
        ),
        ("tcp", 445): PortPolicyHit(
            "crit",
            "Un móvil o tablet no debería exponer compartición SMB.",
            "Revisar aplicaciones de compartición de archivos activas en el dispositivo.",
        ),
        ("tcp", 139): PortPolicyHit(
            "crit",
            "Un móvil o tablet no debería exponer NetBIOS/SMB.",
            "Revisar aplicaciones de compartición de archivos activas en el dispositivo.",
        ),
        ("tcp", 3389): PortPolicyHit(
            "crit",
            "Un móvil o tablet no debería exponer escritorio remoto RDP.",
            "Revisar aplicaciones de acceso remoto activas en el dispositivo.",
        ),
        ("tcp", 22): PortPolicyHit(
            "warn",
            "SSH abierto en un móvil o tablet es inusual salvo configuración explícita.",
            "Confirmar que el servicio SSH fue instalado y protegido por ti.",
        ),
    },
    "router": {
        ("tcp", 23): PortPolicyHit(
            "crit",
            "El router con Telnet expuesto permite administrar toda la red en texto claro.",
            "Desactivar Telnet en el router y usar únicamente SSH o HTTPS.",
        ),
        ("tcp", 2323): PortPolicyHit(
            "crit",
            "El router con Telnet alternativo expuesto permite administración en texto claro.",
            "Desactivar el acceso Telnet en la administración del router.",
        ),
        ("tcp", 445): PortPolicyHit(
            "crit",
            "SMB en el router expone compartición de archivos en el equipo central de la red.",
            "Desactivar la compartición USB/SMB del router si no es imprescindible.",
        ),
        ("tcp", 139): PortPolicyHit(
            "crit",
            "NetBIOS/SMB en el router aumenta la superficie de ataque del gateway.",
            "Desactivar la compartición SMB/NetBIOS en el router.",
        ),
        ("tcp", 3389): PortPolicyHit(
            "crit",
            "Un router no debería exponer escritorio remoto RDP.",
            "Revisar el reenvío de puertos y comprobar que el equipo no está comprometido.",
        ),
        ("tcp", 21): PortPolicyHit(
            "warn",
            "FTP en el router transmite credenciales de acceso en claro.",
            "Desactivar el servidor FTP del router o sustituirlo por SFTP.",
        ),
    },
}


def evaluate_port_policy(tipo_dispositivo: str | None, protocol: str,
                         port: int) -> PortPolicyHit | None:
    """Devuelve la política infringida para ``(tipo_dispositivo, protocol, port)``, o ``None``."""
    if not tipo_dispositivo:
        return None
    reglas = _PORT_POLICIES.get(str(tipo_dispositivo).lower())
    if not reglas:
        return None
    try:
        puerto = int(port)
    except (TypeError, ValueError):
        return None
    return reglas.get((str(protocol).lower(), puerto))
