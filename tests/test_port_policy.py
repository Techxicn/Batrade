"""Políticas de puertos por tipo de dispositivo (D-18)."""
from __future__ import annotations

import pytest

from batrade import db, store
from batrade.config import load_config
from batrade.device_type import evaluate_port_policy
from batrade.inventory import Inventory, reclassify_device
from batrade.net.oui import OuiDB
from batrade.sensor import ScanJob, Sensor

_YAML_SIM = """
network:
  interface: auto
  cidr: 10.10.10.0/24
  gateway_ip: 10.10.10.1
sensor:
  mode: simulate
scan:
  risky_ports:
    - { port: 23, protocol: tcp, service: "Telnet", reason: "Acceso remoto sin cifrar" }
paths:
  db: var/test.db
  scans_dir: var/scans
  log_dir: var/log
  alerts_log: var/alerts.log
"""


@pytest.fixture
def cfg_local(tmp_path, monkeypatch):
    monkeypatch.delenv("DASHBOARD_TOKEN", raising=False)
    ruta = tmp_path / "config.yaml"
    ruta.write_text(_YAML_SIM, encoding="utf-8")
    loaded = load_config(ruta, tmp_path)
    loaded.ensure_dirs()
    return loaded


@pytest.mark.parametrize("tipo,proto,puerto,sev_esperada", [
    ("camara", "tcp", 23, "crit"),
    ("camara", "tcp", 445, "crit"),
    ("camara", "tcp", 22, "warn"),
    ("iot", "tcp", 23, "crit"),
    ("iot", "tcp", 3389, "crit"),
    ("iot", "tcp", 5900, "warn"),
    ("impresora", "tcp", 23, "crit"),
    ("tv", "tcp", 445, "crit"),
    ("movil", "tcp", 5555, "crit"),
    ("movil", "tcp", 22, "warn"),
    ("router", "tcp", 23, "crit"),
    ("router", "tcp", 21, "warn"),
])
def test_politicas_detectan_puertos_incoherentes_por_rol(tipo, proto, puerto, sev_esperada):
    hit = evaluate_port_policy(tipo, proto, puerto)
    assert hit is not None
    assert hit.severidad == sev_esperada
    assert hit.motivo and hit.accion


@pytest.mark.parametrize("tipo,proto,puerto", [
    ("pc", "tcp", 22),
    ("pc", "tcp", 445),
    ("pc", "tcp", 3389),
    ("servidor", "tcp", 22),
    ("servidor", "tcp", 445),
    ("desconocido", "tcp", 23),
    (None, "tcp", 23),
    ("camara", "tcp", 554),
    ("camara", "tcp", 80),
    ("impresora", "tcp", 9100),
    ("router", "tcp", 22),
])
def test_politicas_no_generan_ruido_en_puertos_esperados_o_roles_generales(tipo, proto, puerto):
    assert evaluate_port_policy(tipo, proto, puerto) is None


def test_sensor_escala_port_risky_a_crit_en_camara_con_telnet(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        inv = Inventory(conn, cfg_local, OuiDB({"4419B6": "Hikvision"}), learning=False)
        inv.observe_host("10.10.10.50", "44:19:b6:11:22:33", ts=1000)
        dev = store.get_device_by_mac(conn, "44:19:b6:11:22:33")
        dev_id = int(dev["id"])

        diff = store.apply_scan_ports(
            conn, dev_id,
            [{"port": 23, "protocol": "tcp", "state": "open", "service": "telnet"}],
            ts=2000, risky=cfg_local.scan.risky_ports,
        )
        reclassify_device(conn, dev_id, gateway_ip=cfg_local.network.gateway_ip)
        sensor = Sensor(cfg_local, mode="simulate")
        findings = sensor._scan_findings(
            conn, dev_id, ScanJob(ip="10.10.10.50", profile="quick", device_id=dev_id), diff, None
        )
    finally:
        conn.close()

    assert len(findings) == 1
    assert findings[0].tipo == "port_risky"
    assert findings[0].severidad == "crit"
    assert findings[0].detalle["tipo_dispositivo"] == "camara"
    assert "politica_tipo" in findings[0].detalle


def test_sensor_emite_port_policy_para_adb_en_movil_aun_sin_ser_confiable(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        inv = Inventory(conn, cfg_local, OuiDB({}), learning=False)
        inv.observe_host("10.10.10.70", "00:11:22:33:44:70", ts=1000, hostname="Pixel-8")
        dev = store.get_device_by_mac(conn, "00:11:22:33:44:70")
        assert dev["tipo_dispositivo"] == "movil"
        assert dev["estado_confianza"] == "desconocido"
        dev_id = int(dev["id"])

        # 5555/tcp no está en scan.risky_ports pero vulnera la política de móvil.
        diff = store.apply_scan_ports(
            conn, dev_id,
            [{"port": 5555, "protocol": "tcp", "state": "open", "service": "adb"}],
            ts=2000, risky=cfg_local.scan.risky_ports,
        )
        sensor = Sensor(cfg_local, mode="simulate")
        findings = sensor._scan_findings(
            conn, dev_id, ScanJob(ip="10.10.10.70", profile="quick", device_id=dev_id), diff, None
        )
    finally:
        conn.close()

    assert len(findings) == 1
    assert findings[0].tipo == "port_policy"
    assert findings[0].severidad == "crit"
    assert findings[0].detalle["puerto"] == 5555
    assert "ADB" in findings[0].detalle["por_que"]
