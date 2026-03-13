"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 6 — DETECTOR DE COORDINACIÓN Y ESCALADO DE RIESGO
         (Bloques 4 y 5 de reglas)
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo implementa los dos bloques de reglas más críticos del motor:

BLOQUE 4 — COORDINACIÓN REAL:
Determina si dos eventos están realmente coordinados. La coordinación
es la señal más fuerte de que múltiples eventos forman parte de una
operación adversaria planificada. Se requiere la conjunción de:

  (A) Proximidad temporal: menos de 1 hora entre eventos
  (B) Contexto compartido: al menos una de estas condiciones:
      - Afectan a la misma misión
      - Hay desinformación ANTES o DESPUÉS de un ataque ciber
      - Comparten etiqueta de operación explícita

La coordinación NO se deduce solo del tiempo (dos ataques simultáneos
en misiones distintas pueden ser coincidencia) ni solo del contexto
(dos ataques a la misma misión con meses de diferencia no están
coordinados). La conjunción de ambos es lo que distingue una operación
coordinada de eventos independientes.

BLOQUE 5 — ESCALADO DE RIESGO:
Si hay coordinación temporal alta (< 1h) entre dos eventos que afectan
al mismo objetivo o misión, el riesgo se escala:
  - HIGH + CRITICAL → ambos CRITICAL
  - MEDIUM + HIGH → ambos HIGH
  - En general: ambos suben al nivel del más grave del par

El efecto multiplicador se justifica porque un ataque coordinado es
más difícil de contener que ataques independientes: los defensores
deben dividir su atención y recursos.

PATRÓN CROSS-DOMINIO (CIBER ↔ INFO):
─────────────────────────────────────
El indicador más fuerte de amenaza híbrida sofisticada es la combinación
de dominios. El módulo detecta explícitamente los patrones:
  - INFO antes de CIBER: desinformación prepara el terreno narrativo
    para que el ataque ciber tenga mayor impacto psicológico
  - CIBER antes de INFO: el ataque ciber crea confusión que la
    desinformación explota
  - CIBER + INFO simultáneo: máxima coordinación táctica

DECISIONES DE DISEÑO:
─────────────────────
• La coordinación se evalúa por PARES de eventos, no por grupos. Esto
  permite trazabilidad individual (por qué evento X está coordinado con Y)
  y es más explicable que un clustering opaco.
• El escalado modifica una COPIA del nivel de riesgo, no el original.
  Esto preserva la trazabilidad: siempre se puede ver el riesgo
  individual (Bloque 3) vs el riesgo escalado (Bloque 5).
• Se usa el concepto de "coordination_score" [0.0, 1.0] para dar
  granularidad: no toda coordinación es igual de fuerte.

REFERENCIAS:
────────────
• NATO AJP-3.10.1 — Allied Joint Doctrine for Psychological Operations
• MITRE ATT&CK — Campaign correlation techniques
• EU INTCEN — Hybrid threat assessment methodology
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from src.models import (
    EventData,
    ScenarioData,
    RiskLevelEnum,
    ThreatDomainEnum,
    EVENT_TYPE_TO_DOMAIN,
)
from src.engine.temporal_engine import (
    AllenRelation,
    TemporalRelationResult,
)
from src.engine.context_detector import (
    ContextType,
    SharedContextResult,
)
from src.engine.risk_assessor import RiskAssessment


# ════════════════════════════════════════════════════════════════
# TIPOS DE RAZÓN DE COORDINACIÓN
# ════════════════════════════════════════════════════════════════

class CoordinationReason(str, Enum):
    """
    Razones por las que dos eventos se consideran coordinados.
    Cada razón corresponde a una regla del Bloque 4.
    """
    TEMPORAL_PROXIMITY = "TEMPORAL_PROXIMITY"
    """Menos de coordination_window entre eventos de la misma misión."""

    CROSS_DOMAIN_INFO_BEFORE_CYBER = "CROSS_DOMAIN_INFO_BEFORE_CYBER"
    """Desinformación ANTES de un ataque ciber (preparación narrativa)."""

    CROSS_DOMAIN_CYBER_BEFORE_INFO = "CROSS_DOMAIN_CYBER_BEFORE_INFO"
    """Ataque ciber ANTES de desinformación (explotación de confusión)."""

    CROSS_DOMAIN_SIMULTANEOUS = "CROSS_DOMAIN_SIMULTANEOUS"
    """Ciber e Info simultáneos (máxima coordinación táctica)."""

    SHARED_OPERATION_LABEL = "SHARED_OPERATION_LABEL"
    """Etiqueta de operación explícita compartida."""


# ════════════════════════════════════════════════════════════════
# RESULTADO DE COORDINACIÓN
# ════════════════════════════════════════════════════════════════

@dataclass
class CoordinationResult:
    """
    Resultado del análisis de coordinación entre dos eventos.

    Attributes
    ----------
    event_a_id : str
        ID del primer evento.
    event_b_id : str
        ID del segundo evento.
    is_coordinated : bool
        True si se detecta coordinación real.
    reasons : list[CoordinationReason]
        Razones de la coordinación.
    coordination_score : float
        Puntuación de coordinación [0.0, 1.0].
        0.0 = no coordinado, 1.0 = máxima evidencia.
    is_cross_domain : bool
        True si los eventos son de dominios distintos.
    domains_involved : set[ThreatDomainEnum]
        Dominios implicados en el par.
    gap_minutes : float
        Diferencia temporal en minutos (del análisis Allen).
    description : str
        Descripción legible para el analista.
    """
    event_a_id: str
    event_b_id: str
    is_coordinated: bool
    reasons: list[CoordinationReason] = field(default_factory=list)
    coordination_score: float = 0.0
    is_cross_domain: bool = False
    domains_involved: set = field(default_factory=set)
    gap_minutes: float = 0.0
    description: str = ""


# ════════════════════════════════════════════════════════════════
# RESULTADO DE ESCALADO
# ════════════════════════════════════════════════════════════════

@dataclass
class EscalatedRisk:
    """
    Riesgo escalado de un evento tras considerar coordinación.

    Attributes
    ----------
    event_id : str
        ID del evento.
    original_risk : RiskLevelEnum
        Nivel de riesgo individual (Bloque 3).
    escalated_risk : RiskLevelEnum
        Nivel de riesgo tras escalado (Bloque 5).
    was_escalated : bool
        True si el riesgo subió por coordinación.
    escalation_reasons : list[str]
        Explicación de por qué se escaló.
    coordinated_with : list[str]
        IDs de los eventos con los que está coordinado.
    """
    event_id: str
    original_risk: RiskLevelEnum
    escalated_risk: RiskLevelEnum
    was_escalated: bool = False
    escalation_reasons: list[str] = field(default_factory=list)
    coordinated_with: list[str] = field(default_factory=list)


# ════════════════════════════════════════════════════════════════
# CONFIGURACIÓN
# ════════════════════════════════════════════════════════════════

@dataclass
class CoordinationConfig:
    """
    Parámetros configurables del detector de coordinación.

    Attributes
    ----------
    coordination_window_minutes : float
        Ventana temporal máxima para considerar coordinación.
        Default 60 min (1 hora), según la especificación del Bloque 4.
    cross_domain_window_minutes : float
        Ventana para patrones cross-dominio (INFO ↔ CIBER).
        Más amplia que la ventana general porque las fases
        preparatorias (desinformación) pueden preceder al ataque
        ciber por horas.
        Default 480 min (8 horas): captura el patrón del caso de uso
        donde los bots empiezan 8h después de la campaña.
    min_context_strength : int
        Fuerza mínima de contexto compartido para considerar
        coordinación (además de la proximidad temporal).
        Default 1: basta con una dimensión compartida.
    """
    coordination_window_minutes: float = 60.0
    cross_domain_window_minutes: float = 480.0
    min_context_strength: int = 1


# ════════════════════════════════════════════════════════════════
# DETECTOR DE COORDINACIÓN (Bloque 4)
# ════════════════════════════════════════════════════════════════

class CoordinationDetector:
    """
    Detecta coordinación real entre pares de eventos combinando
    análisis temporal (Módulo 3), contexto compartido (Módulo 4)
    y patrones cross-dominio.
    """

    def __init__(self, config: Optional[CoordinationConfig] = None):
        self.config = config or CoordinationConfig()

    def detect_coordination(
        self,
        events: list[EventData],
        temporal_relations: list[TemporalRelationResult],
        context_results: list[SharedContextResult],
    ) -> list[CoordinationResult]:
        """
        Analiza todos los pares de eventos para detectar coordinación.

        Parameters
        ----------
        events : list[EventData]
            Eventos del escenario.
        temporal_relations : list[TemporalRelationResult]
            Relaciones temporales de Allen (del Módulo 3).
        context_results : list[SharedContextResult]
            Resultados de contexto compartido (del Módulo 4).

        Returns
        -------
        list[CoordinationResult]
            Pares coordinados con razones y scores.
        """
        # Índices para búsqueda O(1)
        event_map = {e.event_id: e for e in events}
        temporal_map = self._build_temporal_map(temporal_relations)
        context_map = self._build_context_map(context_results)

        results = []

        for i in range(len(events)):
            for j in range(i + 1, len(events)):
                e_a = events[i]
                e_b = events[j]
                pair_key = (e_a.event_id, e_b.event_id)

                temporal = temporal_map.get(pair_key)
                context = context_map.get(pair_key)

                result = self._evaluate_pair(e_a, e_b, temporal, context)
                if result.is_coordinated:
                    results.append(result)

        # Ordenar por coordination_score descendente
        results.sort(key=lambda r: r.coordination_score, reverse=True)
        return results

    def _evaluate_pair(
        self,
        event_a: EventData,
        event_b: EventData,
        temporal: Optional[TemporalRelationResult],
        context: Optional[SharedContextResult],
    ) -> CoordinationResult:
        """
        Evalúa un par de eventos contra las reglas de coordinación.

        REGLAS DEL BLOQUE 4:
        1. Proximidad temporal + contexto compartido
        2. Patrón cross-dominio (INFO ↔ CIBER)
        3. Etiqueta de operación compartida
        """
        reasons = []
        score_components = []

        domain_a = event_a.domain
        domain_b = event_b.domain
        is_cross = domain_a != domain_b
        domains = {domain_a, domain_b}

        gap = abs(temporal.gap_minutes) if temporal else float("inf")

        # ── Regla 1: Proximidad temporal + contexto ────────
        if temporal and context and context.has_shared_context:
            if gap <= self.config.coordination_window_minutes:
                reasons.append(CoordinationReason.TEMPORAL_PROXIMITY)
                # Score: menor gap → mayor score
                proximity_score = 1.0 - (gap / self.config.coordination_window_minutes)
                # Bonus por fuerza de contexto
                context_bonus = min(context.context_strength * 0.15, 0.3)
                score_components.append(proximity_score + context_bonus)

        # ── Regla 2: Patrón cross-dominio ──────────────────
        if is_cross and temporal:
            cross_result = self._check_cross_domain_pattern(
                event_a, event_b, temporal, gap
            )
            if cross_result:
                reasons.append(cross_result)
                # Score alto para cross-dominio (indicador fuerte)
                cross_score = max(0.5, 1.0 - (gap / self.config.cross_domain_window_minutes))
                score_components.append(cross_score)

        # ── Regla 3: Etiqueta de operación ─────────────────
        if context and ContextType.SHARED_OPERATION in context.context_types:
            reasons.append(CoordinationReason.SHARED_OPERATION_LABEL)
            score_components.append(1.0)  # Máximo: atribución explícita

        # ── Calcular resultado ─────────────────────────────
        is_coordinated = len(reasons) > 0
        coord_score = min(max(score_components), 1.0) if score_components else 0.0

        description = self._build_description(
            event_a, event_b, reasons, gap, is_cross, coord_score
        )

        return CoordinationResult(
            event_a_id=event_a.event_id,
            event_b_id=event_b.event_id,
            is_coordinated=is_coordinated,
            reasons=reasons,
            coordination_score=round(coord_score, 3),
            is_cross_domain=is_cross,
            domains_involved=domains,
            gap_minutes=round(gap, 2),
            description=description,
        )

    def _check_cross_domain_pattern(
        self,
        event_a: EventData,
        event_b: EventData,
        temporal: TemporalRelationResult,
        gap: float,
    ) -> Optional[CoordinationReason]:
        """
        Detecta patrones cross-dominio INFO ↔ CIBER.

        Patrones:
        - INFO antes de CIBER: preparación narrativa
        - CIBER antes de INFO: explotación de confusión
        - Simultáneos: máxima coordinación

        La ventana para cross-dominio es más amplia que la general
        porque la fase de desinformación puede preceder al ataque
        ciber por horas (caso de uso: D-3 de preparación).
        """
        if gap > self.config.cross_domain_window_minutes:
            return None

        domain_a = event_a.domain
        domain_b = event_b.domain

        is_info_a = domain_a == ThreatDomainEnum.INFO_COGNITIVE
        is_info_b = domain_b == ThreatDomainEnum.INFO_COGNITIVE
        is_cyber_a = domain_a == ThreatDomainEnum.CYBER
        is_cyber_b = domain_b == ThreatDomainEnum.CYBER

        # Solo aplica a pares que involucran INFO y CIBER
        if not ((is_info_a and is_cyber_b) or (is_cyber_a and is_info_b)):
            # También aplica a FÍSICO + INFO o FÍSICO + CIBER
            is_physical_a = domain_a == ThreatDomainEnum.PHYSICAL
            is_physical_b = domain_b == ThreatDomainEnum.PHYSICAL
            if not ((is_physical_a or is_physical_b) and (is_info_a or is_info_b or is_cyber_a or is_cyber_b)):
                return None

        # Determinar orden temporal
        if temporal.relation == AllenRelation.EQUALS:
            return CoordinationReason.CROSS_DOMAIN_SIMULTANEOUS

        if temporal.relation in (AllenRelation.DURING, AllenRelation.STARTS,
                                  AllenRelation.OVERLAPS):
            return CoordinationReason.CROSS_DOMAIN_SIMULTANEOUS

        # A antes que B
        if temporal.relation in (AllenRelation.BEFORE, AllenRelation.MEETS):
            if is_info_a and (is_cyber_b or is_physical_b):
                return CoordinationReason.CROSS_DOMAIN_INFO_BEFORE_CYBER
            if (is_cyber_a or is_physical_a) and is_info_b:
                return CoordinationReason.CROSS_DOMAIN_CYBER_BEFORE_INFO

        # A después de B
        if temporal.relation == AllenRelation.AFTER:
            if is_info_a and (is_cyber_b or is_physical_b):
                return CoordinationReason.CROSS_DOMAIN_CYBER_BEFORE_INFO
            if (is_cyber_a or is_physical_a) and is_info_b:
                return CoordinationReason.CROSS_DOMAIN_INFO_BEFORE_CYBER

        return None

    def _build_description(
        self,
        event_a: EventData,
        event_b: EventData,
        reasons: list[CoordinationReason],
        gap: float,
        is_cross: bool,
        score: float,
    ) -> str:
        if not reasons:
            return ""

        reason_texts = {
            CoordinationReason.TEMPORAL_PROXIMITY:
                f"proximidad temporal ({gap:.0f} min)",
            CoordinationReason.CROSS_DOMAIN_INFO_BEFORE_CYBER:
                "patrón cross-dominio: INFO → CIBER",
            CoordinationReason.CROSS_DOMAIN_CYBER_BEFORE_INFO:
                "patrón cross-dominio: CIBER → INFO",
            CoordinationReason.CROSS_DOMAIN_SIMULTANEOUS:
                "cross-dominio simultáneo",
            CoordinationReason.SHARED_OPERATION_LABEL:
                "etiqueta de operación compartida",
        }

        parts = [reason_texts.get(r, r.value) for r in reasons]
        cross_tag = " [CROSS-DOMAIN]" if is_cross else ""

        return (
            f'COORDINACIÓN{cross_tag}: "{event_a.name}" ↔ "{event_b.name}" '
            f"| Razones: {', '.join(parts)} "
            f"| Score: {score:.2f}"
        )

    # ── Índices auxiliares ─────────────────────────────────

    @staticmethod
    def _build_temporal_map(
        relations: list[TemporalRelationResult],
    ) -> dict[tuple[str, str], TemporalRelationResult]:
        """Indexa relaciones temporales por par (a_id, b_id)."""
        m = {}
        for r in relations:
            m[(r.event_a_id, r.event_b_id)] = r
            m[(r.event_b_id, r.event_a_id)] = r
        return m

    @staticmethod
    def _build_context_map(
        results: list[SharedContextResult],
    ) -> dict[tuple[str, str], SharedContextResult]:
        """Indexa resultados de contexto por par (a_id, b_id)."""
        m = {}
        for r in results:
            m[(r.event_a_id, r.event_b_id)] = r
            m[(r.event_b_id, r.event_a_id)] = r
        return m


# ════════════════════════════════════════════════════════════════
# ESCALADOR DE RIESGO (Bloque 5)
# ════════════════════════════════════════════════════════════════

# Orden para escalar: índice más alto = más grave
_RISK_ORDER = [
    RiskLevelEnum.LOW,
    RiskLevelEnum.MEDIUM,
    RiskLevelEnum.HIGH,
    RiskLevelEnum.CRITICAL,
]


def _next_risk_level(current: RiskLevelEnum) -> RiskLevelEnum:
    """Sube un nivel de riesgo (o se queda en CRITICAL si ya lo es)."""
    idx = _RISK_ORDER.index(current)
    return _RISK_ORDER[min(idx + 1, len(_RISK_ORDER) - 1)]


class RiskEscalator:
    """
    Escala el riesgo de eventos coordinados según el Bloque 5.

    REGLA PRINCIPAL:
    Si dos eventos están coordinados y uno tiene riesgo >= HIGH,
    ambos escalan al nivel del más grave. Si ambos tienen el mismo
    nivel, suben uno. Esto refleja que la coordinación amplifica
    el impacto de cada ataque individual.

    REGLA CROSS-DOMINIO:
    Si además la coordinación es cross-dominio, se aplica un
    escalado adicional de un nivel (efecto multiplicador por
    atacar simultáneamente capacidad técnica y confianza pública).
    """

    def escalate(
        self,
        risk_assessments: list[RiskAssessment],
        coordinations: list[CoordinationResult],
    ) -> list[EscalatedRisk]:
        """
        Calcula el riesgo escalado para todos los eventos.

        Parameters
        ----------
        risk_assessments : list[RiskAssessment]
            Evaluaciones de riesgo individual (Bloque 3).
        coordinations : list[CoordinationResult]
            Pares coordinados detectados (Bloque 4).

        Returns
        -------
        list[EscalatedRisk]
            Riesgo escalado para cada evento.
        """
        # Mapa de riesgo individual
        risk_map: dict[str, RiskLevelEnum] = {
            r.event_id: r.risk_level for r in risk_assessments
        }

        # Inicializar resultado con riesgo original
        escalated: dict[str, EscalatedRisk] = {}
        for r in risk_assessments:
            escalated[r.event_id] = EscalatedRisk(
                event_id=r.event_id,
                original_risk=r.risk_level,
                escalated_risk=r.risk_level,
            )

        # Aplicar escalado por cada par coordinado
        for coord in coordinations:
            if not coord.is_coordinated:
                continue

            a_id = coord.event_a_id
            b_id = coord.event_b_id

            if a_id not in escalated or b_id not in escalated:
                continue

            risk_a = escalated[a_id].escalated_risk
            risk_b = escalated[b_id].escalated_risk

            # Determinar nuevo nivel
            new_level_a, new_level_b, reason = self._calculate_escalation(
                risk_a, risk_b, coord
            )

            # Aplicar si hay cambio
            if new_level_a > escalated[a_id].escalated_risk:
                escalated[a_id].escalated_risk = new_level_a
                escalated[a_id].was_escalated = True
                escalated[a_id].escalation_reasons.append(reason)
            if a_id not in escalated[a_id].coordinated_with:
                if b_id not in escalated[a_id].coordinated_with:
                    escalated[a_id].coordinated_with.append(b_id)

            if new_level_b > escalated[b_id].escalated_risk:
                escalated[b_id].escalated_risk = new_level_b
                escalated[b_id].was_escalated = True
                escalated[b_id].escalation_reasons.append(reason)
            if b_id not in escalated[b_id].coordinated_with:
                if a_id not in escalated[b_id].coordinated_with:
                    escalated[b_id].coordinated_with.append(a_id)

        return list(escalated.values())

    def _calculate_escalation(
        self,
        risk_a: RiskLevelEnum,
        risk_b: RiskLevelEnum,
        coord: CoordinationResult,
    ) -> tuple[RiskLevelEnum, RiskLevelEnum, str]:
        """
        Calcula el nivel escalado para un par coordinado.

        REGLAS:
        1. Ambos suben al nivel del más grave
        2. Si ambos son iguales y >= HIGH, suben uno
        3. Si es cross-dominio, escalado adicional de un nivel
        """
        max_risk = max(risk_a, risk_b)
        new_a = max(risk_a, max_risk)
        new_b = max(risk_b, max_risk)

        reason_parts = []

        # Regla de igualdad: si ambos >= HIGH y son iguales, subir
        if risk_a == risk_b and risk_a >= RiskLevelEnum.HIGH:
            new_a = _next_risk_level(risk_a)
            new_b = _next_risk_level(risk_b)
            reason_parts.append(
                f"Ambos eventos con riesgo {risk_a.value}, escalado a {new_a.value} por coordinación"
            )
        elif max_risk >= RiskLevelEnum.HIGH:
            reason_parts.append(
                f"Escalado al nivel del evento más grave ({max_risk.value}) por coordinación"
            )
        else:
            # Si ambos son MEDIUM o menor, subir uno
            new_a = _next_risk_level(risk_a)
            new_b = _next_risk_level(risk_b)
            reason_parts.append(
                f"Escalado por coordinación temporal"
            )

        # Bonus cross-dominio
        if coord.is_cross_domain:
            new_a = _next_risk_level(new_a)
            new_b = _next_risk_level(new_b)
            reason_parts.append("Escalado adicional por cross-dominio")

        reason = " + ".join(reason_parts)
        return new_a, new_b, reason
