"""Entrenamiento del modelo de flujos a partir de un pcap de tráfico normal.

Se separa del motor y de la CLI para poder probarlo sin entrenar de verdad:
el script ``scripts/train_baseline.py`` es un envoltorio de estas funciones.
"""
from __future__ import annotations

import json
import sqlite3
import statistics
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from batrade import db, store
from batrade.flow.collector import FlowCollector
from batrade.flow.features import FlowFeatures, extract, features_from_dict
from batrade.flow.flow import Flow
from batrade.flow.scorer import MIN_PAQUETES_ENTRENAMIENTO, Scorer

DIA_MS = 86_400_000


def flows_from_pcap(pcap: str | Path, window_s: float = 60.0,
                    min_packets: int = MIN_PAQUETES_ENTRENAMIENTO) -> list[Flow]:
    """Agrupa el pcap en flujos, en el orden en que se cierran.

    Se leen paquetes crudos (no ``observations_from_pcap``): el colector
    necesita tamaño, puertos y flags, que la observación normalizada ya no
    conserva.

    Se descartan los flujos con menos de ``min_packets``: un flujo de uno o dos
    paquetes no tiene dos huecos que medir, su desviación es trivialmente cero y
    enseñaría al modelo que "sin jitter" es normal. Esos flujos los cubren las
    reglas de escaneo (D-09) y el motor tampoco los puntúa (D-14).
    """
    from scapy.all import PcapReader

    colector = FlowCollector(window_s)
    flujos: list[Flow] = []
    ultimo = 0
    with PcapReader(str(pcap)) as lector:
        for paquete in lector:
            ts = int(float(paquete.time) * 1000)
            ultimo = ts
            flujos.extend(colector.add(paquete, ts))
    flujos.extend(colector.flush(ultimo))
    return [f for f in flujos if f.packets >= min_packets]


def features_from_pcap(pcap: str | Path, window_s: float = 60.0,
                       min_packets: int = MIN_PAQUETES_ENTRENAMIENTO) -> list[FlowFeatures]:
    """Características de los flujos de ``flows_from_pcap``, en el mismo orden."""
    return [extract(f) for f in flows_from_pcap(pcap, window_s, min_packets)]


def separar_holdout(flujos: Sequence[Flow],
                    fraccion: float) -> tuple[list[Flow], list[Flow]]:
    """Parte la captura por tiempo: se entrena con el principio y se mide con el final.

    Por tiempo y no al azar: un reparto aleatorio deja en el entrenamiento
    vecinos casi idénticos de los flujos de evaluación (la misma sesión partida
    por la ventana, la misma consulta repetida) y la medida sale optimista. El
    final de la captura es lo más parecido que hay a "el tráfico de mañana".

    Cada mitad conserva el orden de entrada, para que entrenar con ella sea tan
    determinista como entrenar con la captura entera.
    """
    if not 0.0 < fraccion < 1.0:
        raise ValueError(f"la fracción de holdout debe estar entre 0 y 1 (llegó {fraccion})")
    if not flujos:
        return [], []
    inicios = sorted(f.ts_start for f in flujos)
    corte = inicios[min(len(inicios) - 1, int(len(inicios) * (1.0 - fraccion)))]
    entrenamiento = [f for f in flujos if f.ts_start < corte]
    holdout = [f for f in flujos if f.ts_start >= corte]
    return entrenamiento, holdout


@dataclass(slots=True)
class MedidaHoldout:
    """Cómo puntúa el modelo un tráfico normal que no vio al entrenar."""

    flujos: int
    umbral: float
    sobre_umbral: int
    mediana: float
    maximo: float
    duracion_ms: int

    @property
    def tasa(self) -> float:
        """Fracción del holdout que el motor habría convertido en aviso."""
        return self.sobre_umbral / self.flujos if self.flujos else 0.0

    @property
    def avisos_por_dia(self) -> float | None:
        """Avisos por día que daría ese ritmo, antes de deduplicar.

        Es una cota superior: en producción ``detect.cooldown_s`` agrupa los
        avisos repetidos de un mismo origen, destino y puerto.
        """
        if self.duracion_ms <= 0:
            return None
        return self.sobre_umbral * DIA_MS / self.duracion_ms

    def to_meta(self) -> dict[str, Any]:
        """Bloque ``holdout`` del JSON del modelo."""
        por_dia = self.avisos_por_dia
        return {
            "flujos": self.flujos,
            "umbral": self.umbral,
            "sobre_umbral": self.sobre_umbral,
            "tasa": round(self.tasa, 6),
            "mediana": round(self.mediana, 4),
            "maximo": round(self.maximo, 4),
            "duracion_s": round(self.duracion_ms / 1000, 1),
            "avisos_por_dia": None if por_dia is None else round(por_dia, 2),
        }


def medir_holdout(scorer: Scorer, holdout: Sequence[Flow], umbral: float) -> MedidaHoldout:
    """Puntúa el holdout como lo haría el motor (supera si ``score > umbral``)."""
    if not holdout:
        raise ValueError("el holdout está vacío: no hay nada que medir")
    scores = [float(scorer.score(extract(f))) for f in holdout]
    duracion = max(f.ts_end for f in holdout) - min(f.ts_start for f in holdout)
    return MedidaHoldout(
        flujos=len(scores),
        umbral=float(umbral),
        sobre_umbral=sum(1 for s in scores if s > umbral),
        mediana=float(statistics.median(scores)),
        maximo=max(scores),
        duracion_ms=max(0, int(duracion)),
    )


# Condición de línea base válida (D-15, sustituye a la de D-10). El 1 % es
# provisional: se revisa con la primera captura real.
MIN_FLUJOS_LINEA_BASE = 300
TASA_HOLDOUT_MAX = 0.01


def motivos_linea_base_invalida(flujos_entrenamiento: int,
                                medida: MedidaHoldout | None) -> list[str]:
    """Por qué la línea base no cumple D-15; lista vacía si la cumple.

    D-15 pide bastantes flujos de entrenamiento y pocos avisos en un holdout
    que el modelo no vio. Sin holdout no se puede afirmar nada.
    """
    motivos: list[str] = []
    if flujos_entrenamiento < MIN_FLUJOS_LINEA_BASE:
        motivos.append(f"{flujos_entrenamiento} flujos de entrenamiento "
                       f"(hacen falta {MIN_FLUJOS_LINEA_BASE})")
    if medida is None:
        motivos.append("sin holdout no hay medida de falsos positivos")
    elif medida.tasa > TASA_HOLDOUT_MAX:
        motivos.append(f"{medida.tasa:.2%} del holdout supera el umbral "
                       f"(máximo {TASA_HOLDOUT_MAX:.0%})")
    return motivos


# --------------------------------------------------------------------------- #
# Feedback del panel: marcas fp / tp en events (D-16)
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class FeedbackFlujos:
    """Features recuperadas de los avisos ``flow_anomaly`` marcados en el panel.

    - ``fp`` son flujos que el operador declaró normales: entran en la línea
      base al reentrenar.
    - ``tp`` son anomalías confirmadas: no se entrenan, se usan para verificar
      que añadir los ``fp`` no ha dejado de detectarlas.
    - ``descartados_*`` cuenta filas sin ``features`` válidas o con menos de
      ``MIN_PAQUETES_ENTRENAMIENTO`` paquetes (D-14).
    """

    fp: list[FlowFeatures] = field(default_factory=list)
    tp: list[FlowFeatures] = field(default_factory=list)
    descartados_fp: int = 0
    descartados_tp: int = 0

    @property
    def descartados(self) -> int:
        return self.descartados_fp + self.descartados_tp


def _extraer_features_filas(filas: Sequence[sqlite3.Row],
                            min_packets: int) -> tuple[list[FlowFeatures], int]:
    """Reconstruye un vector por fila de evento; nunca multiplica por repeat_count."""
    validas: list[FlowFeatures] = []
    descartados = 0
    for fila in filas:
        try:
            detalle = json.loads(fila["detalle_json"] or "{}")
        except (TypeError, json.JSONDecodeError):
            descartados += 1
            continue
        if not isinstance(detalle, dict):
            descartados += 1
            continue
        feat = features_from_dict(detalle.get("features"))
        if feat is None or feat.packets < min_packets:
            descartados += 1
            continue
        validas.append(feat)
    return validas, descartados


def feedback_from_conn(conn: sqlite3.Connection,
                       min_packets: int = MIN_PAQUETES_ENTRENAMIENTO) -> FeedbackFlujos:
    """Lee ``fp`` y ``tp`` de ``flow_anomaly`` desde una conexión abierta."""
    fp_rows = store.flow_anomalies_by_disposition(conn, "fp")
    tp_rows = store.flow_anomalies_by_disposition(conn, "tp")
    fp, desc_fp = _extraer_features_filas(fp_rows, min_packets)
    tp, desc_tp = _extraer_features_filas(tp_rows, min_packets)
    return FeedbackFlujos(fp=fp, tp=tp, descartados_fp=desc_fp, descartados_tp=desc_tp)


def feedback_from_db(db_path: str | Path,
                     min_packets: int = MIN_PAQUETES_ENTRENAMIENTO) -> FeedbackFlujos:
    """Abre la base en sólo lectura y extrae el feedback ``fp``/``tp`` del panel."""
    conn = db.connect(db_path, readonly=True)
    try:
        return feedback_from_conn(conn, min_packets=min_packets)
    finally:
        conn.close()


@dataclass(slots=True)
class MedidaFeedback:
    """Comprobación del modelo reentrenado frente a las marcas del panel."""

    umbral: float
    fp_incorporados: int
    fp_sobre_umbral: int
    tp_evaluados: int
    tp_detectados: int
    descartados: int = 0

    @property
    def tp_perdidos(self) -> int:
        return self.tp_evaluados - self.tp_detectados

    def to_meta(self) -> dict[str, Any]:
        """Bloque ``feedback`` del JSON del modelo."""
        return {
            "umbral": self.umbral,
            "fp_incorporados": self.fp_incorporados,
            "fp_sobre_umbral": self.fp_sobre_umbral,
            "tp_evaluados": self.tp_evaluados,
            "tp_detectados": self.tp_detectados,
            "tp_perdidos": self.tp_perdidos,
            "descartados": self.descartados,
        }


def medir_feedback(scorer: Scorer, feedback: FeedbackFlujos,
                   umbral: float) -> MedidaFeedback:
    """Evalúa cómo puntúa el modelo los ``fp`` incorporados y los ``tp`` conocidos.

    Usa exactamente la misma regla que ``FlowEngine`` (avisa si ``score > umbral``).
    """
    fp_sobre = sum(1 for f in feedback.fp if float(scorer.score(f)) > umbral)
    tp_det = sum(1 for f in feedback.tp if float(scorer.score(f)) > umbral)
    return MedidaFeedback(
        umbral=float(umbral),
        fp_incorporados=len(feedback.fp),
        fp_sobre_umbral=fp_sobre,
        tp_evaluados=len(feedback.tp),
        tp_detectados=tp_det,
        descartados=feedback.descartados,
    )
