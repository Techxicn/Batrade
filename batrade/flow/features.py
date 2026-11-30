"""Características de un flujo, listas para puntuar o serializar."""
from __future__ import annotations

import math
import statistics
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from batrade.flow.flow import Flow

# Tope del ratio SYN/ACK. Un barrido produce cientos de SYN sin respuesta; sin
# tope, ese valor se come al resto de features al normalizar y el modelo aprende
# "todo lo que no es un barrido es igual". Con el tope, 10 SYN por ACK ya es el
# máximo de sospecha que un flujo puede aportar: los barridos los detecta
# SynScanRule, no este módulo (D-09).
RATIO_SYN_ACK_MAX = 10.0


@dataclass(slots=True)
class FlowFeatures:
    """Números que describen un flujo. Todos serializables a JSON."""

    packets: int
    bytes: int
    # None cuando no se puede atribuir el tráfico a cada extremo: en un puerto
    # espejo no hay forma de saber quién inició, y un flujo de una sola
    # dirección no distingue "sin respuesta" de "el espejo no lo mostró".
    # Un dict con ceros fingiría un dato que no tenemos.
    bytes_por_direccion: dict[str, int] | None = None
    tamano_medio: float = 0.0
    desviacion_estandar_tiempo_entre_paquetes: float = 0.0
    # Media del hueco entre paquetes y su coeficiente de variación (desviación
    # / media). Un balizamiento C2 es un flujo con muchos paquetes, hueco
    # grande y variación casi nula; sin estas dos, ese perfil se confunde con
    # un flujo de un solo paquete (que también tiene desviación cero).
    intervalo_medio_ms: float = 0.0
    regularidad_intervalos: float = 0.0
    ratio_syn_ack: float = 0.0
    puertos_distintos_por_ip_origen: int = 0
    destinos_distintos_por_ip_origen: int = 0


def extract(flujo: Flow) -> FlowFeatures:
    """Calcula las características de un flujo.

    Las dos últimas son por flujo (una IP de origen, un puerto, un destino). El
    agregado por origen —cuántos puertos y destinos toca un mismo equipo— llega
    cuando se puntúe la ventana completa, no aquí.

    Nunca lanza con un flujo vacío: devuelve ceros, que es lo que un modelo
    entrenado espera ver y lo que evita dividir por cero al calcular medias.
    """
    paquetes = max(0, flujo.packets)
    # Sólo hay reparto cuando se vieron las dos direcciones: con una sola no se
    # puede afirmar quién envió qué (el espejo pudo perder la vuelta, o el
    # equipo no contestó). Un dict con ceros fingiría un dato que no tenemos.
    por_direccion: dict[str, int] | None = None
    if paquetes and flujo.bytes_src > 0 and flujo.bytes_dst > 0:
        por_direccion = {flujo.src_ip: flujo.bytes_src,
                         flujo.dst_ip: flujo.bytes_dst}

    # pstdev no necesita dos muestras y no falla con una; con cero, 0.0.
    intervalos = flujo.inter_arrival_ms
    desviacion = statistics.pstdev(intervalos) if len(intervalos) > 1 else 0.0
    intervalo_medio = (sum(intervalos) / len(intervalos)) if intervalos else 0.0
    # Coeficiente de variación: 0 = perfectamente periódico. Con media 0 no se
    # puede dividir y se deja 0 (flujo de un paquete).
    regularidad = (desviacion / intervalo_medio) if intervalo_medio > 0 else 0.0
    # Sin ACK no hay denominador: el valor es el número de SYN vistos, que es
    # justo la señal de un barrido (muchos SYN y ninguna respuesta).
    ratio = (flujo.syn_count / flujo.ack_count if flujo.ack_count
             else float(flujo.syn_count))

    return FlowFeatures(
        packets=paquetes,
        bytes=max(0, flujo.bytes),
        bytes_por_direccion=por_direccion,
        tamano_medio=(flujo.bytes / paquetes) if paquetes else 0.0,
        desviacion_estandar_tiempo_entre_paquetes=float(desviacion),
        intervalo_medio_ms=float(intervalo_medio),
        regularidad_intervalos=float(regularidad),
        ratio_syn_ack=min(float(ratio), RATIO_SYN_ACK_MAX),
        puertos_distintos_por_ip_origen=1 if paquetes else 0,
        destinos_distintos_por_ip_origen=1 if paquetes else 0,
    )


def _entero_no_negativo(valor: Any) -> int | None:
    if isinstance(valor, bool) or not isinstance(valor, int):
        return None
    return valor if valor >= 0 else None


def _flotante_finito(valor: Any) -> float | None:
    if isinstance(valor, bool) or not isinstance(valor, (int, float)):
        return None
    numero = float(valor)
    return numero if math.isfinite(numero) else None


def features_from_dict(data: Any) -> FlowFeatures | None:
    """Reconstruye ``FlowFeatures`` desde ``detalle_json["features"]``.

    Devuelve ``None`` si el diccionario está incompleto o tiene tipos
    corruptos, para que una fila antigua o dañada en ``events`` nunca rompa un
    reentrenamiento (D-16).
    """
    if not isinstance(data, Mapping):
        return None
    packets = _entero_no_negativo(data.get("packets"))
    total_bytes = _entero_no_negativo(data.get("bytes"))
    puertos = _entero_no_negativo(data.get("puertos_distintos_por_ip_origen"))
    destinos = _entero_no_negativo(data.get("destinos_distintos_por_ip_origen"))
    tamano = _flotante_finito(data.get("tamano_medio"))
    desv = _flotante_finito(data.get("desviacion_estandar_tiempo_entre_paquetes"))
    intervalo = _flotante_finito(data.get("intervalo_medio_ms"))
    regularidad = _flotante_finito(data.get("regularidad_intervalos"))
    ratio = _flotante_finito(data.get("ratio_syn_ack"))
    if None in (packets, total_bytes, puertos, destinos,
                tamano, desv, intervalo, regularidad, ratio):
        return None

    raw_dir = data.get("bytes_por_direccion")
    por_direccion: dict[str, int] | None = None
    if raw_dir is not None:
        if not isinstance(raw_dir, Mapping):
            return None
        parsed: dict[str, int] = {}
        for k, v in raw_dir.items():
            cantidad = _entero_no_negativo(v)
            if not isinstance(k, str) or cantidad is None:
                return None
            parsed[k] = cantidad
        por_direccion = parsed or None

    assert packets is not None and total_bytes is not None
    assert puertos is not None and destinos is not None
    assert tamano is not None and desv is not None and intervalo is not None
    assert regularidad is not None and ratio is not None
    return FlowFeatures(
        packets=packets,
        bytes=total_bytes,
        bytes_por_direccion=por_direccion,
        tamano_medio=tamano,
        desviacion_estandar_tiempo_entre_paquetes=desv,
        intervalo_medio_ms=intervalo,
        regularidad_intervalos=regularidad,
        ratio_syn_ack=ratio,
        puertos_distintos_por_ip_origen=puertos,
        destinos_distintos_por_ip_origen=destinos,
    )
