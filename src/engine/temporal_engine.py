"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 3 — MOTOR DE RELACIONES TEMPORALES
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo implementa tres capacidades temporales complementarias:

1. CLASIFICADOR DE ALLEN (Álgebra de Intervalos de Allen, 1983):
   Dado un par de eventos, determina su relación temporal precisa.
   Allen definió 13 relaciones posibles entre dos intervalos; nosotros
   usamos las 7 seleccionadas en la ontología (Módulo 1).

2. VENTANA DESLIZANTE:
   Recorre la serie temporal de eventos con una ventana configurable
   (por defecto 60 minutos) para detectar concentraciones de actividad
   que indican coordinación táctica.

3. CLUSTERING TEMPORAL (DBSCAN):
   Agrupa eventos en "cadenas de ataque" o "campañas" basándose en
   proximidad temporal. DBSCAN se elige sobre K-Means porque:
   - No requiere especificar el número de clusters a priori
   - Detecta outliers (eventos aislados que no pertenecen a ninguna cadena)
   - Funciona bien con clusters de forma y tamaño variable

TRATAMIENTO DE EVENTOS PUNTUALES VS INTERVALOS
───────────────────────────────────────────────
Un evento puede ser:
- INTERVALO: tiene start_time != end_time (e.g., DDoS de 40 min)
- PUNTUAL: tiene start_time == end_time (e.g., phishing instantáneo)

Los eventos puntuales se tratan como intervalos degenerados de duración 0.
El clasificador de Allen usa un umbral configurable (tolerance_seconds)
para determinar cuándo dos timestamps son "iguales" (compensando
imprecisiones en los feeds de inteligencia).

¿POR QUÉ NO SE USA SWRL?
─────────────────────────
Las relaciones temporales podrían expresarse como reglas SWRL en la
ontología. Se descartó esta opción porque:
1. SWRL no soporta aritmética sobre timestamps (comparar horas/minutos)
2. El rendimiento de razonadores SWRL degrada cuadráticamente con N eventos
3. La depuración de reglas SWRL es extremadamente difícil
4. Python permite umbrales configurables en runtime (SWRL no)

REFERENCIAS:
────────────
• Allen, J.F. (1983). "Maintaining knowledge about temporal intervals."
  Communications of the ACM, 26(11), 832-843.
• Ester, M. et al. (1996). "A density-based algorithm for discovering
  clusters in large spatial databases with noise." KDD-96.
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

import numpy as np
from sklearn.cluster import DBSCAN

from src.models import EventData


# ════════════════════════════════════════════════════════════════
# ENUMERACIÓN DE RELACIONES DE ALLEN
# ════════════════════════════════════════════════════════════════

class AllenRelation(str, Enum):
    """
    Las 7 relaciones de Allen seleccionadas para el dominio de
    amenazas híbridas (justificación en Módulo 1, _create_temporal_relations).

    Cada valor coincide con el nombre de la subclase OWL correspondiente
    en la ontología, permitiendo mapeo directo.
    """
    BEFORE = "Before"
    AFTER = "After"
    MEETS = "Meets"
    OVERLAPS = "Overlaps"
    DURING = "During"
    STARTS = "Starts"
    EQUALS = "Equals"


# ════════════════════════════════════════════════════════════════
# RESULTADO DE CLASIFICACIÓN TEMPORAL
# ════════════════════════════════════════════════════════════════

@dataclass
class TemporalRelationResult:
    """
    Resultado del análisis temporal entre dos eventos.

    Attributes
    ----------
    event_a_id : str
        ID del primer evento.
    event_b_id : str
        ID del segundo evento.
    relation : AllenRelation
        Relación de Allen clasificada.
    gap_minutes : float
        Diferencia temporal en minutos entre los eventos.
        - Positivo: event_a termina antes de que event_b empiece (gap)
        - Negativo: hay solapamiento
        - Cero: se tocan exactamente (MEETS) o son simultáneos
    description : str
        Descripción legible para informes de analista.
        Ejemplo: "El DDoS OVERLAPS con la FakeNews (gap: -20.0 min)"
    """
    event_a_id: str
    event_b_id: str
    relation: AllenRelation
    gap_minutes: float
    description: str


# ════════════════════════════════════════════════════════════════
# CONFIGURACIÓN DEL CLASIFICADOR
# ════════════════════════════════════════════════════════════════

@dataclass
class TemporalConfig:
    """
    Parámetros configurables del motor temporal.

    Todos los umbrales tienen valores por defecto razonables para
    el dominio de amenazas híbridas, pero son ajustables para
    adaptarse a distintos escenarios operativos.

    Attributes
    ----------
    tolerance_seconds : float
        Umbral para considerar dos timestamps como "iguales".
        Default 60s: en feeds de inteligencia real, la precisión
        temporal rara vez baja del minuto.
    meets_threshold_seconds : float
        Umbral para la relación MEETS: X termina y Y empieza
        con un gap menor que este valor.
        Default 300s (5 min): en un ataque coordinado, 5 minutos
        de gap entre fases es operativamente "inmediato".
    sliding_window_minutes : float
        Tamaño de la ventana deslizante para detección de
        concentración de eventos.
        Default 60 min: una hora es el umbral de coordinación
        definido en el Bloque 4 de reglas.
    dbscan_eps_minutes : float
        Epsilon de DBSCAN en minutos: distancia máxima entre
        dos eventos para considerarlos del mismo cluster.
        Default 120 min (2h): captura cadenas de ataque que
        se desarrollan en pocas horas.
    dbscan_min_samples : int
        Mínimo de eventos para formar un cluster en DBSCAN.
        Default 2: un par de eventos coordinados ya constituye
        una cadena mínima de ataque.
    """
    tolerance_seconds: float = 60.0
    meets_threshold_seconds: float = 300.0
    sliding_window_minutes: float = 60.0
    dbscan_eps_minutes: float = 120.0
    dbscan_min_samples: int = 2


# ════════════════════════════════════════════════════════════════
# CLASIFICADOR DE RELACIONES DE ALLEN
# ════════════════════════════════════════════════════════════════

class AllenClassifier:
    """
    Clasifica la relación temporal entre pares de eventos según
    el Álgebra de Intervalos de Allen (1983).

    La clasificación usa los intervalos [start, end] de cada evento.
    Para eventos puntuales (start == end), el algoritmo funciona
    correctamente tratándolos como intervalos degenerados.

    ALGORITMO:
    ──────────
    Sean A = [a_start, a_end] y B = [b_start, b_end]:

    1. Si a_end < b_start (con gap > meets_threshold):   → BEFORE
    2. Si a_end ≈ b_start (gap <= meets_threshold):      → MEETS
    3. Si a_start ≈ b_start Y a_end ≈ b_end:             → EQUALS
    4. Si a_start ≈ b_start Y a_end < b_end:             → STARTS
    5. Si a_start > b_start Y a_end < b_end:             → DURING
    6. Si a_start < b_start Y a_end > b_start Y a_end < b_end: → OVERLAPS
    7. Si b_end < a_start:                                → AFTER

    (≈ significa "dentro del tolerance_seconds")
    """

    def __init__(self, config: Optional[TemporalConfig] = None):
        self.config = config or TemporalConfig()

    def classify(self, event_a: EventData, event_b: EventData) -> TemporalRelationResult:
        """
        Clasifica la relación temporal entre event_a y event_b.

        Parameters
        ----------
        event_a, event_b : EventData
            Par de eventos a analizar.

        Returns
        -------
        TemporalRelationResult
            Relación clasificada con gap y descripción legible.
        """
        a_start = event_a.start_datetime
        a_end = event_a.end_datetime
        b_start = event_b.start_datetime
        b_end = event_b.end_datetime

        tol = timedelta(seconds=self.config.tolerance_seconds)
        meets_tol = timedelta(seconds=self.config.meets_threshold_seconds)

        # Gap entre fin de A e inicio de B (positivo = hay hueco)
        gap = (b_start - a_end).total_seconds() / 60.0

        relation = self._determine_relation(
            a_start, a_end, b_start, b_end, tol, meets_tol
        )

        description = self._build_description(
            event_a, event_b, relation, gap
        )

        return TemporalRelationResult(
            event_a_id=event_a.event_id,
            event_b_id=event_b.event_id,
            relation=relation,
            gap_minutes=round(gap, 2),
            description=description,
        )

    def _determine_relation(
        self,
        a_start: datetime, a_end: datetime,
        b_start: datetime, b_end: datetime,
        tol: timedelta, meets_tol: timedelta,
    ) -> AllenRelation:
        """
        Lógica de decisión principal del clasificador.

        Se evalúan las relaciones de mayor a menor especificidad
        para evitar ambigüedades.
        """
        # ── Caso 1: A completamente DESPUÉS de B ──────────
        if a_start > b_end + tol:
            return AllenRelation.AFTER

        # ── Caso 2: A completamente ANTES de B ────────────
        if a_end + tol < b_start:
            # ¿Es MEETS o BEFORE?
            gap_ab = b_start - a_end
            if gap_ab <= meets_tol:
                return AllenRelation.MEETS
            return AllenRelation.BEFORE

        # ── Caso 3: Exactamente iguales ───────────────────
        if abs(a_start - b_start) <= tol and abs(a_end - b_end) <= tol:
            return AllenRelation.EQUALS

        # ── Caso 4: A STARTS con B (mismo inicio, A más corto) ──
        if abs(a_start - b_start) <= tol and a_end < b_end - tol:
            return AllenRelation.STARTS

        # ── Caso 5: A DURING B (A dentro de B) ───────────
        if a_start > b_start + tol and a_end < b_end - tol:
            return AllenRelation.DURING

        # ── Caso 6: A empieza dentro de B (A DURING B, versión relajada) ──
        # Cuando A empieza después que B y A termina después que B
        # pero A empieza antes de que B termine → hay solapamiento
        if a_start >= b_start and a_start < b_end and a_end > b_end:
            return AllenRelation.OVERLAPS

        # ── Caso 7: A empieza antes que B, pero se solapan ──
        if a_start < b_start and a_end > b_start - tol and a_end <= b_end + tol:
            return AllenRelation.OVERLAPS

        # ── Caso 8: B dentro de A (B DURING A) ───────────
        # Desde la perspectiva de A, B ocurre "durante" A
        # pero como evaluamos A respecto a B, esto es que A "contiene" a B
        # Lo mapeamos a OVERLAPS como caso general de superposición
        if a_start <= b_start and a_end >= b_end:
            return AllenRelation.OVERLAPS

        # ── Fallback: OVERLAPS genérico ───────────────────
        # Si llegamos aquí, hay algún tipo de solapamiento no capturado
        return AllenRelation.OVERLAPS

    def _build_description(
        self,
        event_a: EventData, event_b: EventData,
        relation: AllenRelation, gap_minutes: float,
    ) -> str:
        """Construye descripción legible para el analista."""
        a_name = event_a.name
        b_name = event_b.name

        descriptions = {
            AllenRelation.BEFORE: (
                f'"{a_name}" ocurre ANTES que "{b_name}" '
                f"(gap: {gap_minutes:.1f} min)"
            ),
            AllenRelation.AFTER: (
                f'"{a_name}" ocurre DESPUÉS que "{b_name}" '
                f"(gap: {abs(gap_minutes):.1f} min)"
            ),
            AllenRelation.MEETS: (
                f'"{a_name}" CONECTA CON "{b_name}" '
                f"(gap: {gap_minutes:.1f} min)"
            ),
            AllenRelation.OVERLAPS: (
                f'"{a_name}" SE SOLAPA con "{b_name}" '
                f"(solapamiento: {abs(gap_minutes):.1f} min)"
            ),
            AllenRelation.DURING: (
                f'"{a_name}" ocurre DURANTE "{b_name}"'
            ),
            AllenRelation.STARTS: (
                f'"{a_name}" EMPIEZA AL MISMO TIEMPO que "{b_name}"'
            ),
            AllenRelation.EQUALS: (
                f'"{a_name}" ocurre SIMULTÁNEAMENTE con "{b_name}"'
            ),
        }
        return descriptions.get(relation, f"{a_name} {relation.value} {b_name}")

    def classify_all_pairs(
        self, events: list[EventData]
    ) -> list[TemporalRelationResult]:
        """
        Clasifica la relación temporal entre TODOS los pares de eventos.

        Complejidad: O(n²) donde n es el número de eventos.
        Para escenarios típicos (decenas de eventos) es aceptable.
        Para escenarios grandes (miles), considerar filtro previo
        por ventana temporal.

        Parameters
        ----------
        events : list[EventData]
            Lista de eventos (se recomienda ordenada cronológicamente).

        Returns
        -------
        list[TemporalRelationResult]
            Lista de relaciones para cada par (i, j) con i < j.
        """
        results = []
        for i in range(len(events)):
            for j in range(i + 1, len(events)):
                result = self.classify(events[i], events[j])
                results.append(result)
        return results


# ════════════════════════════════════════════════════════════════
# VENTANA DESLIZANTE
# ════════════════════════════════════════════════════════════════

@dataclass
class SlidingWindowMatch:
    """
    Resultado de una coincidencia en la ventana deslizante.

    Attributes
    ----------
    anchor_event_id : str
        Evento que define el inicio de la ventana.
    matched_event_ids : list[str]
        Eventos que caen dentro de la ventana.
    window_start : str
        Inicio de la ventana (ISO 8601).
    window_end : str
        Fin de la ventana (ISO 8601).
    event_count : int
        Número total de eventos en la ventana (incluyendo anchor).
    """
    anchor_event_id: str
    matched_event_ids: list[str]
    window_start: str
    window_end: str
    event_count: int


class SlidingWindowDetector:
    """
    Detecta concentraciones de eventos usando una ventana deslizante.

    ALGORITMO:
    ──────────
    Para cada evento E (ordenado cronológicamente):
    1. Definir ventana [E.start_time, E.start_time + window_size]
    2. Encontrar todos los eventos cuyo start_time cae en la ventana
    3. Si hay ≥ min_events, registrar el grupo

    La ventana se "desliza" avanzando al siguiente evento, NO de forma
    continua (esto es eficiente y suficiente para nuestro caso de uso
    donde los eventos son discretos).

    USO EN EL MOTOR:
    ────────────────
    El Bloque 4 (coordinación) usa esta ventana para identificar
    eventos que ocurren dentro de la misma hora (< 60 min), lo que
    es un indicador fuerte de coordinación táctica.
    """

    def __init__(self, config: Optional[TemporalConfig] = None):
        self.config = config or TemporalConfig()

    def detect(
        self,
        events: list[EventData],
        window_minutes: Optional[float] = None,
        min_events: int = 2,
    ) -> list[SlidingWindowMatch]:
        """
        Ejecuta la detección de ventana deslizante.

        Parameters
        ----------
        events : list[EventData]
            Eventos ordenados cronológicamente.
        window_minutes : float, optional
            Tamaño de la ventana en minutos. Default: config.sliding_window_minutes.
        min_events : int
            Mínimo de eventos (incluyendo anchor) para registrar una ventana.

        Returns
        -------
        list[SlidingWindowMatch]
            Ventanas con concentración de eventos.
        """
        if window_minutes is None:
            window_minutes = self.config.sliding_window_minutes

        window_delta = timedelta(minutes=window_minutes)
        sorted_events = sorted(events, key=lambda e: e.start_time)
        results = []

        for i, anchor in enumerate(sorted_events):
            window_end = anchor.start_datetime + window_delta
            matched_ids = []

            for j in range(i + 1, len(sorted_events)):
                candidate = sorted_events[j]
                if candidate.start_datetime <= window_end:
                    matched_ids.append(candidate.event_id)
                else:
                    # Eventos están ordenados, no hay más candidatos
                    break

            total_count = 1 + len(matched_ids)  # anchor + matches
            if total_count >= min_events:
                results.append(SlidingWindowMatch(
                    anchor_event_id=anchor.event_id,
                    matched_event_ids=matched_ids,
                    window_start=anchor.start_time,
                    window_end=window_end.isoformat(),
                    event_count=total_count,
                ))

        return results


# ════════════════════════════════════════════════════════════════
# CLUSTERING TEMPORAL (DBSCAN)
# ════════════════════════════════════════════════════════════════

@dataclass
class TemporalCluster:
    """
    Cluster temporal detectado por DBSCAN.

    Attributes
    ----------
    cluster_id : int
        Identificador del cluster (≥ 0). Los outliers tienen cluster_id = -1.
    event_ids : list[str]
        IDs de los eventos en el cluster.
    start_time : str
        Timestamp del primer evento del cluster.
    end_time : str
        Timestamp del último evento del cluster.
    span_minutes : float
        Duración total del cluster en minutos.
    """
    cluster_id: int
    event_ids: list[str]
    start_time: str
    end_time: str
    span_minutes: float


class TemporalClusterer:
    """
    Agrupa eventos en cadenas de ataque usando DBSCAN sobre timestamps.

    ELECCIÓN DE DBSCAN:
    ───────────────────
    • DBSCAN detecta clusters de forma y tamaño variable, ideal para
      cadenas de ataque que pueden durar minutos u horas.
    • Los eventos aislados (outliers) se marcan con cluster_id = -1,
      lo que permite distinguir ataques oportunistas de campañas coordinadas.
    • No requiere especificar el número de clusters a priori (a diferencia
      de K-Means), lo cual es esencial porque no sabemos cuántas campañas
      hay hasta analizarlas.

    PARÁMETROS DE DBSCAN EN CONTEXTO DE AMENAZAS:
    ──────────────────────────────────────────────
    • eps (epsilon): Distancia máxima en minutos entre dos eventos para
      considerarlos "vecinos". Un eps de 120 min significa que dos eventos
      separados por más de 2 horas no se agrupan juntos. Este valor captura
      la fase táctica de un ataque (los eventos del Día D del caso de uso
      ocurren en ~30 min, bien dentro de 2h).

    • min_samples: Mínimo de eventos para formar un cluster. Con 2, un
      par de eventos cercanos ya forma una cadena mínima. Valores más
      altos requerirían más evidencia para declarar una cadena, reduciendo
      falsos positivos pero arriesgando falsos negativos.
    """

    def __init__(self, config: Optional[TemporalConfig] = None):
        self.config = config or TemporalConfig()

    def cluster(
        self,
        events: list[EventData],
        eps_minutes: Optional[float] = None,
        min_samples: Optional[int] = None,
    ) -> list[TemporalCluster]:
        """
        Ejecuta DBSCAN sobre los timestamps de los eventos.

        La dimensión de clustering es unidimensional: el timestamp
        de inicio de cada evento convertido a minutos desde un punto
        de referencia (el primer evento).

        Parameters
        ----------
        events : list[EventData]
            Lista de eventos a clusterizar.
        eps_minutes : float, optional
            Epsilon en minutos. Default: config.dbscan_eps_minutes.
        min_samples : int, optional
            Mínimo de muestras. Default: config.dbscan_min_samples.

        Returns
        -------
        list[TemporalCluster]
            Clusters detectados (cluster_id ≥ 0) + outliers (cluster_id = -1).
        """
        if len(events) == 0:
            return []

        if eps_minutes is None:
            eps_minutes = self.config.dbscan_eps_minutes
        if min_samples is None:
            min_samples = self.config.dbscan_min_samples

        # Convertir timestamps a minutos desde el primer evento
        sorted_events = sorted(events, key=lambda e: e.start_time)
        reference = sorted_events[0].start_datetime
        time_features = np.array([
            [(e.start_datetime - reference).total_seconds() / 60.0]
            for e in sorted_events
        ])

        # Ejecutar DBSCAN
        db = DBSCAN(eps=eps_minutes, min_samples=min_samples, metric="euclidean")
        labels = db.fit_predict(time_features)

        # Agrupar eventos por cluster
        clusters_dict: dict[int, list[int]] = {}
        for idx, label in enumerate(labels):
            label_int = int(label)
            if label_int not in clusters_dict:
                clusters_dict[label_int] = []
            clusters_dict[label_int].append(idx)

        # Construir resultados
        results = []
        for cluster_id, indices in sorted(clusters_dict.items()):
            cluster_events = [sorted_events[i] for i in indices]
            event_ids = [e.event_id for e in cluster_events]

            start = min(e.start_time for e in cluster_events)
            end = max(e.end_time for e in cluster_events)

            start_dt = min(e.start_datetime for e in cluster_events)
            end_dt = max(e.end_datetime for e in cluster_events)
            span = (end_dt - start_dt).total_seconds() / 60.0

            results.append(TemporalCluster(
                cluster_id=cluster_id,
                event_ids=event_ids,
                start_time=start,
                end_time=end,
                span_minutes=round(span, 2),
            ))

        return results


# ════════════════════════════════════════════════════════════════
# FACHADA DEL MOTOR TEMPORAL
# ════════════════════════════════════════════════════════════════

class TemporalEngine:
    """
    Fachada que agrupa las tres capacidades temporales del módulo.

    Proporciona una interfaz unificada para que el orquestador principal
    ejecute todo el análisis temporal en un solo paso.
    """

    def __init__(self, config: Optional[TemporalConfig] = None):
        self.config = config or TemporalConfig()
        self.classifier = AllenClassifier(self.config)
        self.window_detector = SlidingWindowDetector(self.config)
        self.clusterer = TemporalClusterer(self.config)

    def analyze(self, events: list[EventData]) -> dict:
        """
        Ejecuta el análisis temporal completo.

        Parameters
        ----------
        events : list[EventData]
            Eventos a analizar.

        Returns
        -------
        dict con claves:
            "allen_relations": list[TemporalRelationResult]
            "sliding_windows": list[SlidingWindowMatch]
            "clusters": list[TemporalCluster]
        """
        sorted_events = sorted(events, key=lambda e: e.start_time)

        return {
            "allen_relations": self.classifier.classify_all_pairs(sorted_events),
            "sliding_windows": self.window_detector.detect(sorted_events),
            "clusters": self.clusterer.cluster(sorted_events),
        }
