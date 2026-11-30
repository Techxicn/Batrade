"""Entrenamiento del modelo de flujos a partir de un pcap de tráfico normal.

Se separa del motor y de la CLI para poder probarlo sin entrenar de verdad:
el script ``scripts/train_baseline.py`` es un envoltorio de estas funciones.
"""
from __future__ import annotations

import statistics
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from batrade.flow.collector import FlowCollector
from batrade.flow.features import FlowFeatures, extract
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
