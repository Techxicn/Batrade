"""Clasificación de tipo de dispositivo (D-17): reglas, inventario y panel."""
from __future__ import annotations

import pytest

from batrade import db, store
from batrade.config import load_config
from batrade.dashboard.app import create_app
from batrade.device_type import DEVICE_TYPES, classify_device
from batrade.inventory import Inventory, reclassify_device
from batrade.net.oui import OuiDB

_YAML_SIM = """
network:
  interface: auto
  cidr: 10.10.10.0/24
  gateway_ip: 10.10.10.1
sensor:
  mode: simulate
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


# --------------------------------------------------------------------------- #
# Motor de reglas (puro, sin BD)
# --------------------------------------------------------------------------- #
def test_gateway_clasifica_como_router_con_confianza_alta():
    res = classify_device(is_gateway=True)
    assert res.tipo == "router"
    assert res.confianza == "alta"
    assert any("gateway" in m for m in res.motivos)


@pytest.mark.parametrize("kwargs,esperado", [
    ({"ports": [{"puerto": 554, "protocolo": "tcp", "estado": "open", "servicio": "rtsp"}]}, "camara"),
    ({"fabricante": "Hangzhou Hikvision Digital Technology"}, "camara"),
    ({"ports": [{"puerto": 9100, "protocolo": "tcp", "estado": "open"}]}, "impresora"),
    ({"hostname": "HP-LaserJet-Pro", "fabricante": "HP Inc."}, "impresora"),
    ({"ports": [{"puerto": 8009, "protocolo": "tcp", "estado": "open", "servicio": "chromecast"}]}, "tv"),
    ({"hostname": "Apple-TV-Salon", "fabricante": "Apple"}, "tv"),
    ({"ports": [{"puerto": 62078, "protocolo": "tcp", "estado": "open", "servicio": "iphone-sync"}]}, "movil"),
    ({"hostname": "iPhone-de-Ana", "fabricante": "Apple"}, "movil"),
    ({"ports": [{"puerto": 3389, "protocolo": "tcp", "estado": "open", "servicio": "ms-wbt-server"}]}, "pc"),
    ({"hostname": "MacBook-Pro-Luis", "fabricante": "Apple"}, "pc"),
    ({"ports": [{"puerto": 8123, "protocolo": "tcp", "estado": "open"}]}, "servidor"),
    ({"fabricante": "Synology Incorporated", "hostname": "nas-casa"}, "servidor"),
    ({"fabricante": "Espressif Inc.", "hostname": "shelly-salon"}, "iot"),
    ({"ports": [{"puerto": 1883, "protocolo": "tcp", "estado": "open", "servicio": "mqtt"}]}, "iot"),
])
def test_clasificacion_por_senales_caracteristicas(kwargs, esperado):
    res = classify_device(**kwargs)
    assert res.tipo == esperado
    assert res.tipo in DEVICE_TYPES
    assert res.motivos


@pytest.mark.parametrize("fabricante", ["Apple", "Samsung Electronics", "HP Inc.", "LG Electronics"])
def test_fabricantes_multicategoria_no_adivinan_solos(fabricante):
    res = classify_device(fabricante=fabricante)
    assert res.tipo == "desconocido"
    assert res.confianza == "ninguna"
    assert res.motivos == ()


def test_puertos_cerrados_no_clasifican_y_mac_aleatoria_es_pista_debil():
    # Un 554 cerrado no debe etiquetar el equipo como cámara.
    cerrado = classify_device(
        ports=[{"puerto": 554, "protocolo": "tcp", "estado": "closed", "servicio": "rtsp"}]
    )
    assert cerrado.tipo == "desconocido"

    # MAC aleatoria sin otra señal -> pista débil hacia móvil.
    solo_mac = classify_device(mac_aleatoria=True)
    assert solo_mac.tipo == "movil"
    assert solo_mac.confianza == "baja"

    # Con señal real (puerto 554 abierto), la pista débil no domina.
    con_puerto = classify_device(
        mac_aleatoria=True,
        ports=[{"puerto": 554, "protocolo": "tcp", "estado": "open"}],
    )
    assert con_puerto.tipo == "camara"


# --------------------------------------------------------------------------- #
# Inventario, escaneo, override manual y store
# --------------------------------------------------------------------------- #
def test_observe_host_clasifica_y_enriquece_alerta_device_new(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        oui = OuiDB({"4419B6": "Hikvision", "005056": "VMware"})
        inv = Inventory(conn, cfg_local, oui, learning=False)

        findings = inv.observe_host("10.10.10.50", "44:19:b6:11:22:33", ts=1000)
        assert len(findings) == 1
        f = findings[0]
        assert f.tipo == "device_new"
        assert "Cámara IP" in f.detalle["resumen"]
        assert f.detalle["tipo_dispositivo"] == "camara"
        assert "Hikvision" in f.detalle["tipo_motivo"]

        dev = store.get_device_by_mac(conn, "44:19:b6:11:22:33")
        assert dev["tipo_dispositivo"] == "camara"
        assert dev["tipo_origen"] == "auto"
    finally:
        conn.close()


def test_reclassify_tras_escaneo_de_puertos_y_respeto_a_manual(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        inv = Inventory(conn, cfg_local, OuiDB({}), learning=False)
        # MAC globalmente administrada (bit U/L = 0) y OUI desconocido -> desconocido.
        inv.observe_host("10.10.10.60", "00:bb:cc:11:22:33", ts=1000)
        dev = store.get_device_by_mac(conn, "00:bb:cc:11:22:33")
        assert dev["tipo_dispositivo"] == "desconocido"

        # Llega un escaneo nmap que descubre JetDirect (9100/tcp).
        store.apply_scan_ports(
            conn, int(dev["id"]),
            [{"port": 9100, "protocol": "tcp", "state": "open", "service": "jetdirect"}],
            ts=2000, risky={},
        )
        clasif = reclassify_device(conn, int(dev["id"]), gateway_ip=cfg_local.network.gateway_ip)
        assert clasif is not None and clasif.tipo == "impresora"
        dev2 = store.get_device(conn, int(dev["id"]))
        assert dev2["tipo_dispositivo"] == "impresora"
        assert dev2["tipo_origen"] == "auto"

        # El operador corrige manualmente a 'servidor'; una reclasificación
        # automática no debe pisar esa decisión.
        store.set_device_type(conn, int(dev["id"]), "servidor", origen="manual",
                              motivo="fijado por el operador")
        reclassify_device(conn, int(dev["id"]), gateway_ip=cfg_local.network.gateway_ip)
        dev3 = store.get_device(conn, int(dev["id"]))
        assert dev3["tipo_dispositivo"] == "servidor"
        assert dev3["tipo_origen"] == "manual"

        # Con force=True vuelve a automático y recupera 'impresora'.
        reclassify_device(conn, int(dev["id"]), gateway_ip=cfg_local.network.gateway_ip,
                          force=True)
        dev4 = store.get_device(conn, int(dev["id"]))
        assert dev4["tipo_dispositivo"] == "impresora"
        assert dev4["tipo_origen"] == "auto"

        # Validaciones de store y exportación.
        with pytest.raises(ValueError):
            store.set_device_type(conn, int(dev["id"]), "nave_espacial")
        with pytest.raises(ValueError):
            store.set_device_type(conn, int(dev["id"]), "pc", origen="otro")
        assert len(store.list_devices(conn, tipo="impresora")) == 1
        assert len(store.list_devices(conn, tipo="camara")) == 0
        exportados = store.export_rows(conn, "devices")
        assert exportados[0]["tipo_dispositivo"] == "impresora"
        assert exportados[0]["tipo_origen"] == "auto"
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Panel web: /devices y /devices/<id>
# --------------------------------------------------------------------------- #
def test_panel_filtra_por_tipo_y_permite_override_manual_y_vuelta_a_auto(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        inv = Inventory(conn, cfg_local, OuiDB({"4419B6": "Hikvision"}), learning=False)
        inv.observe_host("10.10.10.1", "00:11:22:33:44:01", ts=1000)
        inv.observe_host("10.10.10.50", "44:19:b6:11:22:33", ts=1000)
        cam = store.get_device_by_mac(conn, "44:19:b6:11:22:33")
        cam_id = int(cam["id"])
    finally:
        conn.close()

    client = create_app(cfg_local).test_client()

    # Filtro /devices?tipo=camara muestra la cámara y no el gateway.
    resp = client.get("/devices?tipo=camara")
    assert resp.status_code == 200
    html = resp.data.decode("utf-8")
    assert "44:19:b6:11:22:33" in html
    assert "00:11:22:33:44:01" not in html
    assert "Cámara IP" in html

    # Un tipo inválido en la query se ignora limpiamente.
    assert client.get("/devices?tipo=invalido").status_code == 200

    # Ficha de detalle muestra el tipo y el motivo.
    det = client.get(f"/devices/{cam_id}")
    assert det.status_code == 200
    assert "Hikvision" in det.data.decode("utf-8")

    with client.session_transaction() as sess:
        csrf = sess["csrf"]

    # Override manual a 'iot'.
    post_manual = client.post(
        f"/devices/{cam_id}",
        data={"csrf": csrf, "alias": "Camara Entrada", "estado": "confiable", "tipo": "iot"},
    )
    assert post_manual.status_code == 302
    conn = db.connect(cfg_local.paths.db, readonly=True)
    try:
        row = store.get_device(conn, cam_id)
        assert row["tipo_dispositivo"] == "iot"
        assert row["tipo_origen"] == "manual"
    finally:
        conn.close()

    # Volver a 'auto' recalcula 'camara'.
    post_auto = client.post(
        f"/devices/{cam_id}",
        data={"csrf": csrf, "alias": "Camara Entrada", "estado": "confiable", "tipo": "auto"},
    )
    assert post_auto.status_code == 302
    conn = db.connect(cfg_local.paths.db, readonly=True)
    try:
        row = store.get_device(conn, cam_id)
        assert row["tipo_dispositivo"] == "camara"
        assert row["tipo_origen"] == "auto"
    finally:
        conn.close()
