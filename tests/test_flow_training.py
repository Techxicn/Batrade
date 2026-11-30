"""Entrenamiento con holdout temporal (D-15): corte, medida y script."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("scapy.all")

from batrade.config import load_config  # noqa: E402
from batrade.detect.scenarios import write_baseline_pcap  # noqa: E402
from batrade.flow import Flow, extract  # noqa: E402
from batrade.flow.scorer import Scorer  # noqa: E402
from batrade.flow.training import (DIA_MS, MIN_FLUJOS_LINEA_BASE,  # noqa: E402
                                   MedidaHoldout, features_from_pcap,
                                   flows_from_pcap, medir_holdout,
                                   motivos_linea_base_invalida,
                                   separar_holdout)

REPO = Path(__file__).resolve().parent.parent


def _flujo(ts_start: int, **cambios) -> Flow:
    datos: dict[str, Any] = dict(src_ip="10.0.0.9", dst_ip="10.0.0.2", src_port=40000,
                 dst_port=80, proto="tcp", ts_start=ts_start, ts_end=ts_start + 500,
                 packets=4, bytes=240, syn_count=1, ack_count=3,
                 packet_sizes=[60] * 4, inter_arrival_ms=[100, 200, 200],
                 bytes_src=180, bytes_dst=60)
    datos.update(cambios)
    return Flow(**datos)


class _ScoresFijos(Scorer):
    """Puntúa todo con 0.0: basta para lo que no mira los scores."""

    def fit(self, flows_normales, **kwargs):
        return None

    def score(self, flow):
        return 0.0


@pytest.fixture(scope="module")
def pcap_base(tmp_path_factory) -> Path:
    raiz = tmp_path_factory.mktemp("captura")
    ruta_cfg = raiz / "c.yaml"
    ruta_cfg.write_text("network: { interface: lo, cidr: 10.10.10.0/24 }\n",
                        encoding="utf-8")
    pcap = raiz / "baseline.pcap"
    write_baseline_pcap(str(pcap), load_config(ruta_cfg, raiz), clientes=12)
    return pcap


# --------------------------------------------------------------------------- #
# Lectura del pcap
# --------------------------------------------------------------------------- #
def test_features_son_las_de_los_flujos_en_el_mismo_orden(pcap_base):
    flujos = flows_from_pcap(pcap_base)
    assert flujos and all(f.packets >= 3 for f in flujos)
    # Mismo orden que antes del cambio: el IF muestrea por índice y un orden
    # distinto daría otro modelo con la misma semilla.
    assert features_from_pcap(pcap_base) == [extract(f) for f in flujos]


# --------------------------------------------------------------------------- #
# Corte temporal
# --------------------------------------------------------------------------- #
def test_el_holdout_es_el_final_de_la_captura():
    # Desordenados a propósito: el corte va por tiempo, no por posición.
    flujos = [_flujo(ts) for ts in (5000, 1000, 9000, 3000, 7000,
                                    2000, 10000, 4000, 8000, 6000)]
    entrenamiento, holdout = separar_holdout(flujos, 0.2)

    assert sorted(f.ts_start for f in holdout) == [9000, 10000]
    assert max(f.ts_start for f in entrenamiento) < min(f.ts_start for f in holdout)
    # Cada parte conserva el orden de entrada.
    assert [f.ts_start for f in entrenamiento] == [5000, 1000, 3000, 7000,
                                                   2000, 4000, 8000, 6000]
    assert [f.ts_start for f in holdout] == [9000, 10000]


@pytest.mark.parametrize("fraccion", [0.0, 1.0, -0.1, 1.5])
def test_el_holdout_exige_una_fraccion_abierta(fraccion):
    with pytest.raises(ValueError):
        separar_holdout([_flujo(1000)], fraccion)


def test_el_holdout_de_nada_es_nada():
    assert separar_holdout([], 0.2) == ([], [])


# --------------------------------------------------------------------------- #
# Medida
# --------------------------------------------------------------------------- #
def test_la_medida_cuenta_como_el_motor():
    # El motor descarta `score <= umbral`: un score igual al umbral no avisa.
    scores = iter([0.10, 0.95, 0.96, 0.99])

    class _Secuencia(Scorer):
        def fit(self, flows_normales, **kwargs):
            return None

        def score(self, flow):
            return next(scores)

    holdout = [_flujo(0), _flujo(DIA_MS // 4), _flujo(DIA_MS // 2),
               _flujo(DIA_MS - 500)]
    medida = medir_holdout(_Secuencia(), holdout, umbral=0.95)

    assert medida.flujos == 4
    assert medida.sobre_umbral == 2
    assert medida.tasa == pytest.approx(0.5)
    assert medida.maximo == pytest.approx(0.99)
    assert medida.duracion_ms == DIA_MS            # del primer inicio al último fin
    assert medida.avisos_por_dia == pytest.approx(2.0)
    meta = medida.to_meta()
    json.dumps(meta)
    assert meta["sobre_umbral"] == 2 and meta["avisos_por_dia"] == pytest.approx(2.0)


def test_la_medida_sin_duracion_no_inventa_un_ritmo():
    medida = MedidaHoldout(flujos=3, umbral=0.95, sobre_umbral=1, mediana=0.4,
                           maximo=0.97, duracion_ms=0)
    assert medida.avisos_por_dia is None
    assert medida.to_meta()["avisos_por_dia"] is None


def test_medir_un_holdout_vacio_es_error():
    with pytest.raises(ValueError):
        medir_holdout(_ScoresFijos(), [], umbral=0.95)


# --------------------------------------------------------------------------- #
# Condición D-15
# --------------------------------------------------------------------------- #
def _medida(sobre: int, flujos: int = 1000) -> MedidaHoldout:
    return MedidaHoldout(flujos=flujos, umbral=0.95, sobre_umbral=sobre,
                         mediana=0.4, maximo=0.99, duracion_ms=DIA_MS)


def test_d15_se_cumple_con_datos_y_pocos_avisos():
    assert motivos_linea_base_invalida(MIN_FLUJOS_LINEA_BASE, _medida(10)) == []


def test_d15_sin_holdout_no_se_cumple_nunca():
    motivos = motivos_linea_base_invalida(10_000, None)
    assert len(motivos) == 1 and "holdout" in motivos[0]


def test_d15_dice_todos_los_motivos():
    motivos = motivos_linea_base_invalida(60, _medida(11))
    assert len(motivos) == 2
    assert "60 flujos" in motivos[0] and "1.10%" in motivos[1]


# --------------------------------------------------------------------------- #
# Script y artefacto (necesitan numpy)
# --------------------------------------------------------------------------- #
def _script():
    spec = importlib.util.spec_from_file_location(
        "train_baseline", REPO / "scripts" / "train_baseline.py")
    modulo = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(modulo)
    return modulo


def test_el_script_mide_el_holdout_y_lo_guarda(pcap_base, tmp_path, capsys):
    pytest.importorskip("numpy")
    from batrade.flow.scorer import leer_artefacto

    salida = tmp_path / "flow_model"
    assert _script().main(["--pcap", str(pcap_base), "--out", str(salida),
                           "--holdout", "0.2"]) == 0
    texto = capsys.readouterr().out

    meta = json.loads(Path(str(salida) + ".json").read_text(encoding="utf-8"))
    holdout = meta["holdout"]
    total = len(flows_from_pcap(pcap_base))
    assert holdout["fraccion"] == 0.2 and holdout["umbral"] == 0.95
    assert meta["n_flows"] + holdout["flujos"] == total
    assert meta["n_flows"] < total                 # entrenó sin el holdout
    assert "holdout         : últimos 20%" in texto
    assert "línea base D-15 : NO válida" in texto  # 60 flujos sintéticos
    # El bloque nuevo no estorba al cargar el modelo.
    artefacto = leer_artefacto(Path(str(salida) + ".npz"), Path(str(salida) + ".json"))
    assert artefacto["global"].n_flows == meta["n_flows"]


def test_el_script_sin_holdout_lo_dice_y_no_lo_guarda(pcap_base, tmp_path, capsys):
    pytest.importorskip("numpy")
    salida = tmp_path / "flow_model"
    assert _script().main(["--pcap", str(pcap_base), "--out", str(salida),
                           "--segmenter", "segmentado"]) == 0
    texto = capsys.readouterr().out

    meta = json.loads(Path(str(salida) + ".json").read_text(encoding="utf-8"))
    assert "holdout" not in meta
    assert meta["segmentado"] is not None
    assert "holdout         : no medido" in texto
    assert "el máximo es 0.90 por construcción" in texto


@pytest.mark.parametrize("valor", ["0", "1", "1.5", "-0.2"])
def test_el_script_rechaza_un_holdout_fuera_de_rango(pcap_base, tmp_path, valor):
    with pytest.raises(SystemExit) as salida:
        _script().main(["--pcap", str(pcap_base), "--out", str(tmp_path / "m"),
                        "--holdout", valor])
    assert salida.value.code == 2
