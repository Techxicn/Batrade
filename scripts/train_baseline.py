#!/usr/bin/env python3
"""Entrena el modelo de flujos (Isolation Forest, con o sin segmentador).

Lee el pcap paquete a paquete, agrupa conversaciones con ``FlowCollector``,
extrae características y guarda ``<out>.npz`` (árboles) y ``<out>.json``
(metadatos). Necesita el extra ``[ml]`` (numpy).

    python scripts/train_baseline.py --pcap fixtures/pcaps/baseline.pcap \\
        --out var/flow_model --segmenter segmentado

Con una captura real, reserva el final para medir falsos positivos (D-15):

    python scripts/train_baseline.py --pcap var/baseline.pcap --holdout 0.2

Al reentrenar tras revisar alertas en ``/events``, incorpora los falsos
positivos marcados (``fp``) y comprueba los reales (``tp``) (D-16):

    python scripts/train_baseline.py --pcap var/baseline.pcap --holdout 0.2 \\
        --db var/batrade.db
"""
from __future__ import annotations

import argparse
import hashlib
import sqlite3
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from batrade.flow.features import extract  # noqa: E402
from batrade.flow.scorer import (IsolationForestScorer,  # noqa: E402
                                 KMeansSegmenter, SegmentadoScorer,
                                 guardar_artefacto)
from batrade.flow.training import (FeedbackFlujos,  # noqa: E402
                                   feedback_from_db, flows_from_pcap,
                                   medir_feedback, medir_holdout,
                                   motivos_linea_base_invalida,
                                   separar_holdout)


def _fraccion(valor: str) -> float:
    numero = float(valor)
    if not 0.0 < numero < 1.0:
        raise argparse.ArgumentTypeError("debe estar entre 0 y 1, sin incluirlos (p. ej. 0.2)")
    return numero


def _duracion(ms: int) -> str:
    segundos = ms / 1000
    if segundos < 3600:
        return f"{segundos / 60:.0f} min" if segundos >= 60 else f"{segundos:.0f} s"
    if segundos < 86_400:
        return f"{segundos / 3600:.1f} h"
    return f"{segundos / 86_400:.1f} días"


def _umbral(valor: str) -> float:
    numero = float(valor)
    if not 0.0 <= numero <= 1.0:
        raise argparse.ArgumentTypeError("debe estar entre 0 y 1")
    return numero


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Entrena el modelo de flujos con un pcap de tráfico normal.")
    parser.add_argument("--pcap", required=True, help="pcap de tráfico normal")
    parser.add_argument("--out", default="var/flow_model",
                        help="ruta base del modelo, sin extensión")
    parser.add_argument("--window-s", type=int, default=60,
                        help="ventana de agrupación de flujos; la misma que "
                             "flow.window_s (default 60)")
    parser.add_argument("--estimators", type=int, default=100,
                        help="número de árboles de aislamiento (default 100)")
    parser.add_argument("--seed", type=int, default=42,
                        help="semilla del bosque (default 42, determinista)")
    parser.add_argument("--segmenter", default="kmeans",
                        choices=("none", "kmeans", "segmentado"),
                        help="none: sólo IF global · kmeans: segmentador sin "
                             "cambiar el score · segmentado: un IF por segmento "
                             "(default kmeans)")
    parser.add_argument("--k", type=int, default=None,
                        help="número de segmentos; si se omite se elige por silueta (2..8)")
    parser.add_argument("--holdout", type=_fraccion, default=None,
                        help="fracción final de la captura que se reserva para medir "
                             "falsos positivos (p. ej. 0.2). El modelo guardado se "
                             "entrena sólo con el resto: es exactamente el que se midió")
    parser.add_argument("--threshold", type=_umbral, default=0.95,
                        help="umbral con el que se mide el holdout y el feedback; "
                             "pon el de flow.anomaly_threshold (default 0.95)")
    parser.add_argument("--db", default=None,
                        help="base SQLite de Batrade para incorporar los eventos "
                             "flow_anomaly marcados como falso positivo (fp) al "
                             "entrenamiento y verificar los reales (tp) (D-16)")
    args = parser.parse_args(argv)

    pcap = Path(args.pcap)
    if not pcap.is_file():
        print(f"no existe el pcap: {pcap}", file=sys.stderr)
        return 2

    feedback: FeedbackFlujos | None = None
    db_path: Path | None = None
    if args.db is not None:
        db_path = Path(args.db)
        if not db_path.is_file():
            print(f"no existe la base de datos: {db_path}", file=sys.stderr)
            return 2
        try:
            feedback = feedback_from_db(db_path)
        except sqlite3.Error as exc:
            print(f"no se pudo leer el feedback de {db_path}: {exc}", file=sys.stderr)
            return 1

    flujos = flows_from_pcap(pcap, args.window_s)
    if not flujos:
        print("el pcap no produjo flujos TCP/UDP/ARP; no hay nada que entrenar",
              file=sys.stderr)
        return 1
    reservados = []
    if args.holdout is not None:
        flujos, reservados = separar_holdout(flujos, args.holdout)
        if not flujos or not reservados:
            print("la captura es demasiado corta para separar un holdout",
                  file=sys.stderr)
            return 1
    features_pcap = [extract(f) for f in flujos]
    features = features_pcap + (feedback.fp if feedback is not None else [])

    huella = hashlib.sha256(pcap.read_bytes()).hexdigest()[:16]
    try:
        if args.segmenter == "segmentado":
            modelo: IsolationForestScorer | SegmentadoScorer = SegmentadoScorer(
                random_state=args.seed)
            modelo.fit(features, k=args.k, pcap_hash=huella)
        else:
            modelo = IsolationForestScorer(n_estimators=args.estimators,
                                           random_state=args.seed)
            modelo.fit(features, pcap_hash=huella)
            if args.segmenter == "kmeans":
                modelo.segmenter = KMeansSegmenter(random_state=args.seed)
                modelo.segmenter.fit(features, k=args.k)
    except RuntimeError as exc:      # numpy ausente
        print(exc, file=sys.stderr)
        return 1
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1

    medida = medir_holdout(modelo, reservados, args.threshold) if reservados else None
    medida_fb = (medir_feedback(modelo, feedback, args.threshold)
                 if feedback is not None else None)

    salida = Path(args.out)
    salida.parent.mkdir(parents=True, exist_ok=True)
    ruta_npz = Path(str(salida) + ".npz")
    ruta_json = Path(str(salida) + ".json")
    meta_holdout = None if medida is None else {
        "fraccion": args.holdout, **medida.to_meta()}
    meta_feedback = None if medida_fb is None else medida_fb.to_meta()
    if isinstance(modelo, SegmentadoScorer):
        global_if, segmentador = modelo.global_scorer, modelo.segmenter
        guardar_artefacto(ruta_npz, ruta_json, global_if, segmenter=segmentador,
                          segmentado=modelo.por_segmento, holdout=meta_holdout,
                          feedback=meta_feedback)
    else:
        global_if, segmentador = modelo, modelo.segmenter
        guardar_artefacto(ruta_npz, ruta_json, modelo, segmenter=segmentador,
                          holdout=meta_holdout, feedback=meta_feedback)

    mediana = statistics.median(modelo.score(f) for f in features)
    print(f"pcap            : {pcap}  (sha256 {huella})")
    desglose_fp = (f" ({len(features_pcap)} pcap + {len(feedback.fp)} fp del panel)"
                   if feedback is not None and feedback.fp else "")
    print(f"flujos          : {len(features)} de entrenamiento{desglose_fp}"
          + (f" · {len(reservados)} de holdout" if reservados else ""))
    print(f"árboles         : {global_if.n_estimators} · muestras "
          f"{global_if.max_samples} · semilla {args.seed}")
    print(f"segmentador     : {args.segmenter}")
    if segmentador is not None:
        assert isinstance(segmentador, KMeansSegmenter)
        print(f"  k             : {segmentador.k}  (inercia {segmentador.inertia:.1f}"
              f" · silueta {segmentador.silhouette:.3f})")
    if isinstance(modelo, SegmentadoScorer):
        reparto = [0 if m is None else m.n_flows for m in modelo.por_segmento]
        print(f"  flujos/seg    : {reparto}  (0 = sin IF propio, cae al global)")
    # El score es el percentil dentro del propio entrenamiento escalado a 0.9:
    # su máximo es 0.9 siempre y no dice nada de la calidad del modelo (D-15).
    print(f"score entrena.  : mediana {mediana:.3f} · el máximo es 0.90 por construcción")
    if medida is None:
        print("holdout         : no medido. Sin --holdout no hay estimación de falsos")
        print("                  positivos; con una captura real usa --holdout 0.2")
    else:
        print(f"holdout         : últimos {args.holdout:.0%} de la captura "
              f"({medida.flujos} flujos, {_duracion(medida.duracion_ms)})")
        print(f"  score         : mediana {medida.mediana:.3f} · máx {medida.maximo:.3f}")
        por_dia = medida.avisos_por_dia
        ritmo = "" if por_dia is None else f" · ~{por_dia:.1f} avisos/día sin deduplicar"
        print(f"  sobre {medida.umbral:.2f}    : {medida.sobre_umbral} "
              f"({medida.tasa:.2%}){ritmo}")
    if medida_fb is not None:
        print(f"feedback panel  : {db_path}")
        extra_fp = []
        if medida_fb.descartados:
            extra_fp.append(f"{medida_fb.descartados} descartados sin features válidas")
        if medida_fb.fp_sobre_umbral:
            extra_fp.append(f"{medida_fb.fp_sobre_umbral} siguen > {medida_fb.umbral:.2f}")
        sufijo_fp = f" ({'; '.join(extra_fp)})" if extra_fp else ""
        print(f"  fp añadidos   : {medida_fb.fp_incorporados}{sufijo_fp}")
        if medida_fb.tp_evaluados:
            print(f"  tp comprobados: {medida_fb.tp_detectados}/{medida_fb.tp_evaluados} "
                  f"sobre {medida_fb.umbral:.2f}")
            if medida_fb.tp_perdidos:
                print(f"  AVISO         : {medida_fb.tp_perdidos} alerta(s) marcada(s) "
                      f"como real (tp) quedan bajo {medida_fb.umbral:.2f}; revisa si "
                      "algún fp extremo ensanchó demasiado la línea base")
        else:
            print("  tp comprobados: ninguno marcado")
    motivos = motivos_linea_base_invalida(len(features), medida)
    print(f"línea base D-15 : {'NO válida' if motivos else 'válida'}")
    for motivo in motivos:
        print(f"  - {motivo}")
    print(f"modelo          : {ruta_npz}")
    print(f"metadatos       : {ruta_json}")
    print("\nPara usarlo: flow.enabled: true en config.yaml y reiniciar el sensor.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
