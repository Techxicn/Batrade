"""Feedback de disposiciones (tp/fp): métricas por regla y reentrenamiento (D-16)."""
from __future__ import annotations

import dataclasses
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from batrade import cli, db, store
from batrade.config import load_config
from batrade.dashboard.app import create_app
from batrade.flow import Flow, FlowFeatures, extract
from batrade.flow.features import features_from_dict
from batrade.flow.scorer import Scorer
from batrade.flow.training import (DIA_MS, FeedbackFlujos, feedback_from_conn,
                                   feedback_from_db, medir_feedback)

REPO = Path(__file__).resolve().parent.parent

# Config independiente de `/sys/class/net/lo` (mode: simulate + interface: auto
# funciona igual en Linux y macOS sin tocar red).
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


def _flujo(**cambios: Any) -> Flow:
    datos: dict[str, Any] = dict(
        src_ip="10.10.10.50", dst_ip="93.184.216.34", src_port=51234,
        dst_port=443, proto="tcp", ts_start=1_000_000, ts_end=1_002_000,
        packets=6, bytes=1200, syn_count=1, ack_count=5,
        packet_sizes=[200] * 6, inter_arrival_ms=[400] * 5,
        bytes_src=300, bytes_dst=900,
    )
    datos.update(cambios)
    return Flow(**datos)


def _features_dict(**cambios: Any) -> dict[str, Any]:
    return dataclasses.asdict(extract(_flujo(**cambios)))


def _insertar_flow_anomaly(conn, *, ts: int, clave: str, disposicion: str,
                           features: Any, repeat: int = 1) -> int:
    res = store.add_event(
        conn, ts=ts, tipo="flow_anomaly", severidad="warn",
        clave_dedupe=clave, ip_origen="10.10.10.50", ip_destino="93.184.216.34",
        detalle={"resumen": "flujo raro", "features": features, "score": 0.98},
        cooldown_s=0,
    )
    eid = int(res["event_id"])
    if repeat > 1:
        # Repetición dentro de cooldown para simular repeat_count > 1.
        for _ in range(repeat - 1):
            store.add_event(
                conn, ts=ts + 1000, tipo="flow_anomaly", severidad="warn",
                clave_dedupe=clave, ip_origen="10.10.10.50",
                ip_destino="93.184.216.34",
                detalle={"resumen": "flujo raro", "features": features, "score": 0.98},
                cooldown_s=300,
            )
    store.set_disposition(conn, eid, disposicion)
    return eid


# --------------------------------------------------------------------------- #
# Reconstrucción segura de FlowFeatures
# --------------------------------------------------------------------------- #
def test_features_from_dict_roundtrip_bidireccional_y_unidireccional():
    f_bi = extract(_flujo())
    assert features_from_dict(dataclasses.asdict(f_bi)) == f_bi

    f_uni = extract(_flujo(bytes_src=1200, bytes_dst=0))
    assert f_uni.bytes_por_direccion is None
    assert features_from_dict(dataclasses.asdict(f_uni)) == f_uni


def test_features_from_dict_normaliza_diccionario_vacio_y_rechaza_basura():
    base = _features_dict()
    base["bytes_por_direccion"] = {}
    reconstruida = features_from_dict(base)
    assert reconstruida is not None and reconstruida.bytes_por_direccion is None

    assert features_from_dict(None) is None
    assert features_from_dict("no es un dict") is None
    assert features_from_dict({}) is None

    invalido_bool = {**_features_dict(), "packets": True}
    assert features_from_dict(invalido_bool) is None

    invalido_nan = {**_features_dict(), "tamano_medio": float("nan")}
    assert features_from_dict(invalido_nan) is None

    invalido_neg = {**_features_dict(), "bytes": -10}
    assert features_from_dict(invalido_neg) is None

    invalido_dir = {**_features_dict(), "bytes_por_direccion": {"10.0.0.1": "mal"}}
    assert features_from_dict(invalido_dir) is None


# --------------------------------------------------------------------------- #
# Consultas en store.py
# --------------------------------------------------------------------------- #
def test_disposition_stats_calcula_tasa_sobre_evaluados_y_respeta_since(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        # syn_scan: 1 tp, 2 fp, 1 sin_evaluar => 66.7 % FP (2/3)
        for i, disp in enumerate(("tp", "fp", "fp", "sin_evaluar")):
            ev = store.add_event(conn, ts=10_000 + i, tipo="syn_scan", severidad="warn",
                                 clave_dedupe=f"syn:{i}", cooldown_s=0)
            store.set_disposition(conn, ev["event_id"], disp)
        # device_new: 2 sin_evaluar => tasa None
        for i in range(2):
            store.add_event(conn, ts=50_000 + i, tipo="device_new", severidad="warn",
                            clave_dedupe=f"dev:{i}", cooldown_s=0)
        # flow_anomaly: 1 fp reciente
        ev = store.add_event(conn, ts=60_000, tipo="flow_anomaly", severidad="warn",
                             clave_dedupe="flow:1", cooldown_s=0)
        store.set_disposition(conn, ev["event_id"], "fp")

        todo = store.disposition_stats(conn)
        assert [r["tipo"] for r in todo] == ["syn_scan", "flow_anomaly", "device_new"]

        por_tipo = {r["tipo"]: r for r in todo}
        assert por_tipo["syn_scan"]["evaluados"] == 3
        assert por_tipo["syn_scan"]["tasa_fp"] == pytest.approx(2 / 3)
        assert por_tipo["flow_anomaly"]["tasa_fp"] == pytest.approx(1.0)
        assert por_tipo["device_new"]["evaluados"] == 0
        assert por_tipo["device_new"]["tasa_fp"] is None

        reciente = store.disposition_stats(conn, since=40_000)
        assert {r["tipo"] for r in reciente} == {"flow_anomaly", "device_new"}
    finally:
        conn.close()


def test_list_events_filtra_por_disposicion(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        for i, disp in enumerate(("sin_evaluar", "tp", "fp")):
            ev = store.add_event(conn, ts=1000 + i, tipo="arp_spoof", severidad="crit",
                                 clave_dedupe=f"arp:{i}", cooldown_s=0)
            store.set_disposition(conn, ev["event_id"], disp)
        assert len(store.list_events(conn, disposicion="fp")) == 1
        assert len(store.list_events(conn, disposicion="tp")) == 1
        assert len(store.list_events(conn, disposicion="sin_evaluar")) == 1
    finally:
        conn.close()


def test_flow_anomalies_by_disposition_rechaza_valor_no_etiquetado(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        with pytest.raises(ValueError):
            store.flow_anomalies_by_disposition(conn, "sin_evaluar")
    finally:
        conn.close()


# --------------------------------------------------------------------------- #
# Extracción y medida de feedback (sin numpy)
# --------------------------------------------------------------------------- #
def test_feedback_from_db_no_multiplica_por_repeat_y_descarta_invalidos(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        # 1 fp válido con repeat_count=4 -> debe aportar 1 solo vector.
        _insertar_flow_anomaly(conn, ts=1000, clave="f1", disposicion="fp",
                               features=_features_dict(bytes=2400), repeat=4)
        # 1 fp sin features -> descartado.
        _insertar_flow_anomaly(conn, ts=2000, clave="f2", disposicion="fp",
                               features=None)
        # 1 fp con < 3 paquetes (D-14) -> descartado.
        _insertar_flow_anomaly(conn, ts=3000, clave="f3", disposicion="fp",
                               features=_features_dict(packets=2, bytes=120,
                                                       packet_sizes=[60, 60],
                                                       inter_arrival_ms=[10]))
        # 1 tp válido.
        _insertar_flow_anomaly(conn, ts=4000, clave="f4", disposicion="tp",
                               features=_features_dict(bytes=90_000))
        # Un evento de otro tipo marcado como fp no debe entrar.
        otro = store.add_event(conn, ts=5000, tipo="syn_scan", severidad="warn",
                               clave_dedupe="s1", cooldown_s=0)
        store.set_disposition(conn, otro["event_id"], "fp")

        fb = feedback_from_conn(conn)
    finally:
        conn.close()

    assert len(fb.fp) == 1
    assert fb.fp[0].bytes == 2400
    assert fb.descartados_fp == 2
    assert len(fb.tp) == 1
    assert fb.tp[0].bytes == 90_000
    assert fb.descartados == 2

    # Mismo resultado abriendo en sólo lectura por ruta.
    assert feedback_from_db(cfg_local.paths.db) == fb


def test_medir_feedback_usa_el_mismo_umbral_estricto_que_el_motor():
    class _PorBytes(Scorer):
        def fit(self, flows_normales, **kwargs):
            return None

        def score(self, flow: FlowFeatures) -> float:
            # 0.95 exacto NO supera el umbral 0.95 (igual que FlowEngine).
            if flow.bytes >= 50_000:
                return 0.98
            if flow.bytes >= 10_000:
                return 0.95
            return 0.40

    fb = FeedbackFlujos(
        fp=[extract(_flujo(bytes=2000)), extract(_flujo(bytes=12_000))],
        tp=[extract(_flujo(bytes=60_000)), extract(_flujo(bytes=10_000))],
        descartados_fp=1,
    )
    medida = medir_feedback(_PorBytes(), fb, umbral=0.95)
    assert medida.fp_incorporados == 2
    assert medida.fp_sobre_umbral == 0
    assert medida.tp_evaluados == 2
    assert medida.tp_detectados == 1
    assert medida.tp_perdidos == 1
    meta = medida.to_meta()
    json.dumps(meta)
    assert meta["tp_perdidos"] == 1 and meta["descartados"] == 1


# --------------------------------------------------------------------------- #
# Panel /events: filtro por disposición y tabla de precisión
# --------------------------------------------------------------------------- #
def test_panel_events_filtra_por_disposicion_y_muestra_precision(cfg_local):
    conn = db.initialize(cfg_local.paths.db)
    try:
        ev1 = store.add_event(conn, ts=1000, tipo="syn_scan", severidad="warn",
                              clave_dedupe="k1", cooldown_s=0)
        store.set_disposition(conn, ev1["event_id"], "fp")
        ev2 = store.add_event(conn, ts=2000, tipo="syn_scan", severidad="warn",
                              clave_dedupe="k2", cooldown_s=0)
        store.set_disposition(conn, ev2["event_id"], "tp")
        store.add_event(conn, ts=3000, tipo="arp_spoof", severidad="crit",
                        clave_dedupe="k3", cooldown_s=0)
    finally:
        conn.close()

    client = create_app(cfg_local).test_client()

    r_all = client.get("/events")
    assert r_all.status_code == 200
    html = r_all.data.decode("utf-8")
    assert "Precisión por tipo de alerta" in html
    assert "50%" in html
    assert "(1/2)" in html

    r_fp = client.get("/events?disposicion=fp")
    assert r_fp.status_code == 200
    html_fp = r_fp.data.decode("utf-8")
    assert 'data-disp="fp"' in html_fp
    assert "1 mostradas" in html_fp

    # Valor desconocido se ignora sin error 500.
    r_bad = client.get("/events?disposicion=invalida")
    assert r_bad.status_code == 200
    assert 'data-disp=""' in r_bad.data.decode("utf-8")


# --------------------------------------------------------------------------- #
# CLI: batrade stats
# --------------------------------------------------------------------------- #
def test_cli_stats_texto_json_y_validacion(tmp_path, capsys):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "network: { interface: auto, cidr: 10.10.10.0/24 }\nsensor: { mode: simulate }\n",
        encoding="utf-8",
    )

    # Sin base todavía: salida limpia.
    assert cli.main(["--root", str(tmp_path), "--config", str(cfg_file),
                     "stats", "--json"]) == 0
    vacio = json.loads(capsys.readouterr().out)
    assert vacio["totales"]["total"] == 0
    assert vacio["flow_feedback"]["fp_listos"] == 0

    # Poblar con eventos etiquetados (incluyendo flow_anomaly fp/tp).
    conn = db.initialize(tmp_path / "var" / "batrade.db")
    try:
        ahora = cli.store_now()
        _insertar_flow_anomaly(conn, ts=ahora, clave="fa:fp", disposicion="fp",
                               features=_features_dict(bytes=5000))
        _insertar_flow_anomaly(conn, ts=ahora, clave="fa:tp", disposicion="tp",
                               features=_features_dict(bytes=80_000))
        ev_viejo = store.add_event(conn, ts=ahora - 10 * DIA_MS, tipo="arp_sweep",
                                   severidad="warn", clave_dedupe="old", cooldown_s=0)
        store.set_disposition(conn, ev_viejo["event_id"], "fp")
    finally:
        conn.close()

    assert cli.main(["--root", str(tmp_path), "--config", str(cfg_file), "stats"]) == 0
    texto = capsys.readouterr().out
    assert "flow_anomaly" in texto
    assert "fp listos para reentrenar : 1" in texto
    assert "tp para comprobación      : 1" in texto

    # --days 3 excluye el evento de hace 10 días.
    assert cli.main(["--root", str(tmp_path), "--config", str(cfg_file),
                     "stats", "--days", "3", "--json"]) == 0
    datos = json.loads(capsys.readouterr().out)
    assert datos["days"] == 3
    assert [r["tipo"] for r in datos["por_tipo"]] == ["flow_anomaly"]
    assert datos["totales"]["tasa_fp"] == pytest.approx(0.5)
    assert datos["flow_feedback"]["fp_listos"] == 1
    assert datos["flow_feedback"]["tp_listos"] == 1

    # --days <= 0 es error de uso (código 2).
    assert cli.main(["--root", str(tmp_path), "--config", str(cfg_file),
                     "stats", "--days", "0"]) == 2
    assert "positivo" in capsys.readouterr().err


# --------------------------------------------------------------------------- #
# Reentrenamiento de punta a punta con scripts/train_baseline.py --db
# --------------------------------------------------------------------------- #
def _script():
    spec = importlib.util.spec_from_file_location(
        "train_baseline", REPO / "scripts" / "train_baseline.py")
    modulo = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(modulo)
    return modulo


def test_reentrenar_con_fp_baja_su_score_sin_contaminar_el_holdout(tmp_path, capsys):
    pytest.importorskip("numpy")
    pytest.importorskip("scapy.all")
    from batrade.detect.scenarios import write_baseline_pcap
    from batrade.flow.scorer import leer_artefacto
    from batrade.flow.training import flows_from_pcap

    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text(
        "network: { interface: auto, cidr: 10.10.10.0/24 }\nsensor: { mode: simulate }\n",
        encoding="utf-8",
    )
    pcap = tmp_path / "baseline.pcap"
    write_baseline_pcap(str(pcap), load_config(cfg_file, tmp_path), clientes=12)

    # 1. Modelo base sin feedback.
    modelo_v1 = tmp_path / "model_v1"
    assert _script().main(["--pcap", str(pcap), "--out", str(modelo_v1),
                           "--holdout", "0.2"]) == 0
    capsys.readouterr()
    meta_v1 = json.loads(Path(str(modelo_v1) + ".json").read_text(encoding="utf-8"))
    scorer_v1 = leer_artefacto(Path(str(modelo_v1) + ".npz"),
                               Path(str(modelo_v1) + ".json"))["global"]

    # Un flujo claramente fuera de la línea base sintética (backup nocturno legítimo).
    flujo_fp = extract(_flujo(packets=80, bytes=120_000, syn_count=1, ack_count=79,
                              packet_sizes=[1500] * 80, inter_arrival_ms=[5] * 79,
                              bytes_src=115_000, bytes_dst=5_000))
    assert scorer_v1.score(flujo_fp) > 0.95

    # Una anomalía real aún más distinta (confirmada como tp).
    flujo_tp = extract(_flujo(packets=400, bytes=600_000, syn_count=10, ack_count=1,
                              packet_sizes=[1500] * 400,
                              inter_arrival_ms=[5000] * 399,
                              bytes_src=600_000, bytes_dst=0))
    assert scorer_v1.score(flujo_tp) > 0.95

    # 2. Guardar ambas marcas en SQLite y reentrenar con --db.
    ruta_db = tmp_path / "batrade.db"
    conn = db.initialize(ruta_db)
    try:
        _insertar_flow_anomaly(conn, ts=10_000, clave="fp:backup", disposicion="fp",
                               features=dataclasses.asdict(flujo_fp))
        _insertar_flow_anomaly(conn, ts=20_000, clave="tp:exfil", disposicion="tp",
                               features=dataclasses.asdict(flujo_tp))
    finally:
        conn.close()

    modelo_v2 = tmp_path / "model_v2"
    assert _script().main(["--pcap", str(pcap), "--out", str(modelo_v2),
                           "--holdout", "0.2", "--db", str(ruta_db)]) == 0
    salida = capsys.readouterr().out

    meta_v2 = json.loads(Path(str(modelo_v2) + ".json").read_text(encoding="utf-8"))
    scorer_v2 = leer_artefacto(Path(str(modelo_v2) + ".npz"),
                               Path(str(modelo_v2) + ".json"))["global"]

    # El holdout del pcap no cambia de tamaño ni se contamina con el fp.
    total_pcap = len(flows_from_pcap(pcap))
    assert meta_v2["holdout"]["flujos"] == meta_v1["holdout"]["flujos"]
    assert meta_v2["n_flows"] == meta_v1["n_flows"] + 1
    assert meta_v2["n_flows"] + meta_v2["holdout"]["flujos"] == total_pcap + 1

    # El flujo marcado como fp ahora puntúa <= 0.90 (deja de alertar).
    assert scorer_v2.score(flujo_fp) <= 0.90
    assert meta_v2["feedback"]["fp_incorporados"] == 1
    assert meta_v2["feedback"]["fp_sobre_umbral"] == 0
    assert meta_v2["feedback"]["tp_evaluados"] == 1
    assert "feedback panel" in salida
    assert "1 fp del panel" in salida


def test_train_baseline_avisa_si_un_fp_oculta_un_tp_conocido(tmp_path, capsys):
    pytest.importorskip("numpy")
    pytest.importorskip("scapy.all")
    from batrade.detect.scenarios import write_baseline_pcap

    cfg_file = tmp_path / "c.yaml"
    cfg_file.write_text(
        "network: { interface: auto, cidr: 10.10.10.0/24 }\nsensor: { mode: simulate }\n",
        encoding="utf-8",
    )
    pcap = tmp_path / "baseline.pcap"
    write_baseline_pcap(str(pcap), load_config(cfg_file, tmp_path), clientes=12)

    # Si un flujo marcado como fp coincide con uno marcado como tp (o lo cubre
    # por completo en el techo del entrenamiento), el tp baja a <= 0.90 y el
    # script debe advertirlo en vez de callarlo.
    flujo_extremo = extract(_flujo(packets=400, bytes=600_000, syn_count=10, ack_count=1,
                                   packet_sizes=[1500] * 400,
                                   inter_arrival_ms=[5000] * 399,
                                   bytes_src=600_000, bytes_dst=0))
    ruta_db = tmp_path / "batrade.db"
    conn = db.initialize(ruta_db)
    try:
        _insertar_flow_anomaly(conn, ts=10_000, clave="fp:extremo", disposicion="fp",
                               features=dataclasses.asdict(flujo_extremo))
        _insertar_flow_anomaly(conn, ts=20_000, clave="tp:extremo", disposicion="tp",
                               features=dataclasses.asdict(flujo_extremo))
    finally:
        conn.close()

    salida_modelo = tmp_path / "model_aviso"
    assert _script().main(["--pcap", str(pcap), "--out", str(salida_modelo),
                           "--db", str(ruta_db)]) == 0
    out = capsys.readouterr().out
    meta = json.loads(Path(str(salida_modelo) + ".json").read_text(encoding="utf-8"))
    assert meta["feedback"]["tp_evaluados"] == 1
    assert meta["feedback"]["tp_perdidos"] == 1
    assert "AVISO" in out


def test_train_baseline_rechaza_db_inexistente_o_corrupta(tmp_path, capsys):
    pcap = tmp_path / "vacio.pcap"
    pcap.write_bytes(b"")
    code = _script().main(["--pcap", str(pcap), "--out", str(tmp_path / "m"),
                           "--db", str(tmp_path / "no_existe.db")])
    assert code == 2
    assert "no existe la base de datos" in capsys.readouterr().err

    roto = tmp_path / "roto.db"
    roto.write_bytes(b"esto no es sqlite")
    code2 = _script().main(["--pcap", str(pcap), "--out", str(tmp_path / "m"),
                            "--db", str(roto)])
    assert code2 == 1
    assert "no se pudo leer el feedback" in capsys.readouterr().err
