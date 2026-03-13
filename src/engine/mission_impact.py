"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 7 — EVALUACIÓN DE IMPACTO EN MISIÓN E INTELIGENCIA ANTICIPATIVA
         (Bloques 6 y 7 de reglas)
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo implementa las dos capas superiores del motor de análisis:

BLOQUE 6 — IMPACTO EN MISIÓN:
Determina si la misión ha sido comprometida evaluando la convergencia
de ataques críticos sobre sus activos. La regla principal es:

  "Si ≥2 vectores críticos de DOMINIOS DISTINTOS se materializan
   dentro de la ventana crítica (default 4h), la misión pasa a CRITICAL."

¿Por qué dominios distintos?
La diversidad de dominios es el indicador más fuerte de amenaza híbrida
sofisticada. Un actor que solo opera en el dominio ciber puede causar
daño técnico, pero un adversario que combina ciber + desinformación
+ acción física demuestra capacidad de planificación estratégica y
ataca simultáneamente la capacidad técnica y la legitimidad de la
misión.

¿Por qué una ventana temporal?
Ataques separados por semanas podrían ser independientes. La ventana
temporal (4h por defecto) garantiza que estamos ante una ofensiva
coordinada, no ante coincidencias.

BLOQUE 7 — INTELIGENCIA ANTICIPATIVA:
Basándose en los patrones detectados (coordinación, cross-dominio,
clustering temporal), el sistema genera predicciones sobre:

1. VENTANAS DE VULNERABILIDAD: periodos futuros donde es probable
   que se intensifique la actividad adversaria, basándose en los
   patrones temporales observados.

2. DOMINIOS EN RIESGO: dominios que aún no han sido atacados pero
   que son probables objetivos según el patrón de la campaña.

3. ACTIVOS VULNERABLES: activos críticos que aún no han sido
   atacados directamente pero pertenecen a la misma misión.

4. ESCALADA ESPERADA: predicción de evolución basada en la
   progresión observada (ej: "si hay preparación INFO + ataque CIBER,
   es probable un ataque FÍSICO como tercer vector").

DECISIONES DE DISEÑO:
─────────────────────
• El impacto en misión se evalúa de forma binaria sobre la regla
  de dominios distintos, pero se complementa con un "mission_threat_score"
  continuo [0.0, 1.0] para dar granularidad al analista.
• Las predicciones son heurísticas basadas en patrones conocidos
  de amenazas híbridas (doctrina NATO), no machine learning.
  Esto es intencional: ML requeriría datos de entrenamiento que
  no existen para este dominio, y la explicabilidad total es requisito.
• Se incluye un nivel de confianza para cada predicción para que
  el analista pueda evaluar la fiabilidad.

REFERENCIAS:
────────────
• NATO AJP-3.10 — Allied Joint Doctrine for Information Operations
• EU Hybrid CoE — Framework for countering hybrid threats
• NIST SP 800-30 — Risk Assessment methodology
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Optional

from src.models import (
    EventData,
    ScenarioData,
    MissionData,
    AssetData,
    RiskLevelEnum,
    ThreatDomainEnum,
    MissionStatusEnum,
)
from src.engine.risk_assessor import RiskAssessment
from src.engine.coordination_detector import (
    CoordinationResult,
    EscalatedRisk,
)


# ════════════════════════════════════════════════════════════════
# RESULTADO DE IMPACTO EN MISIÓN
# ════════════════════════════════════════════════════════════════

@dataclass
class MissionImpactResult:
    """
    Resultado de la evaluación de impacto en misión (Bloque 6).

    Attributes
    ----------
    mission_id : str
        ID de la misión evaluada.
    mission_status : MissionStatusEnum
        Estado resultante (NOMINAL / DEGRADED / CRITICAL).
    mission_threat_score : float
        Puntuación de amenaza [0.0, 1.0] para granularidad.
    critical_events : list[str]
        IDs de eventos que contribuyen al estado crítico.
    compromised_domains : set[ThreatDomainEnum]
        Dominios comprometidos (con eventos CRITICAL/HIGH).
    compromised_assets : list[str]
        IDs de activos críticos afectados.
    multi_domain_attack : bool
        True si hay ≥2 dominios distintos comprometidos en la ventana.
    reasoning : list[str]
        Cadena de razonamiento para trazabilidad.
    """
    mission_id: str
    mission_status: MissionStatusEnum
    mission_threat_score: float
    critical_events: list[str] = field(default_factory=list)
    compromised_domains: set = field(default_factory=set)
    compromised_assets: list[str] = field(default_factory=list)
    multi_domain_attack: bool = False
    reasoning: list[str] = field(default_factory=list)


# ════════════════════════════════════════════════════════════════
# PREDICCIÓN ANTICIPATIVA
# ════════════════════════════════════════════════════════════════

class PredictionType(str, Enum):
    """Tipos de predicción anticipativa."""
    VULNERABILITY_WINDOW = "VULNERABILITY_WINDOW"
    DOMAIN_AT_RISK = "DOMAIN_AT_RISK"
    ASSET_AT_RISK = "ASSET_AT_RISK"
    EXPECTED_ESCALATION = "EXPECTED_ESCALATION"


class ConfidenceLevel(str, Enum):
    """Nivel de confianza de la predicción."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


@dataclass
class Prediction:
    """
    Predicción anticipativa generada por el Bloque 7.

    Attributes
    ----------
    prediction_type : PredictionType
        Tipo de predicción.
    confidence : ConfidenceLevel
        Nivel de confianza.
    description : str
        Descripción legible para el analista.
    details : dict
        Datos estructurados de la predicción.
    reasoning : str
        Justificación de la predicción.
    """
    prediction_type: PredictionType
    confidence: ConfidenceLevel
    description: str
    details: dict = field(default_factory=dict)
    reasoning: str = ""


# ════════════════════════════════════════════════════════════════
# CONFIGURACIÓN
# ════════════════════════════════════════════════════════════════

@dataclass
class MissionImpactConfig:
    """
    Parámetros del evaluador de impacto.

    Attributes
    ----------
    critical_window_hours : float
        Ventana temporal para la regla de impacto crítico.
        Default 4h según especificación del Bloque 6.
    min_domains_for_critical : int
        Mínimo de dominios distintos comprometidos para CRITICAL.
        Default 2.
    degraded_threshold : int
        Número mínimo de eventos HIGH/CRITICAL para DEGRADED.
        Default 2.
    prediction_window_hours : float
        Ventana de predicción hacia el futuro.
        Default 24h.
    """
    critical_window_hours: float = 4.0
    min_domains_for_critical: int = 2
    degraded_threshold: int = 2
    prediction_window_hours: float = 24.0


# ════════════════════════════════════════════════════════════════
# EVALUADOR DE IMPACTO EN MISIÓN (Bloque 6)
# ════════════════════════════════════════════════════════════════

class MissionImpactAssessor:
    """
    Evalúa si la misión ha sido comprometida por la convergencia
    de ataques coordinados sobre sus activos.
    """

    def __init__(self, config: Optional[MissionImpactConfig] = None):
        self.config = config or MissionImpactConfig()

    def assess(
        self,
        scenario: ScenarioData,
        events: list[EventData],
        escalated_risks: list[EscalatedRisk],
        coordinations: list[CoordinationResult],
    ) -> MissionImpactResult:
        """
        Evalúa el impacto en la misión.

        Parameters
        ----------
        scenario : ScenarioData
            Escenario con misión y activos.
        events : list[EventData]
            Eventos del escenario.
        escalated_risks : list[EscalatedRisk]
            Riesgos escalados (Bloque 5).
        coordinations : list[CoordinationResult]
            Pares coordinados (Bloque 4).

        Returns
        -------
        MissionImpactResult
            Evaluación de impacto con estado, score y razonamiento.
        """
        event_map = {e.event_id: e for e in events}
        risk_map = {r.event_id: r for r in escalated_risks}
        asset_map = {a.asset_id: a for a in scenario.mission.assets}

        reasoning = []
        critical_events = []
        compromised_domains = set()
        compromised_assets = []

        # ── Paso 1: Identificar eventos HIGH/CRITICAL ──────
        high_critical_events = []
        for esc in escalated_risks:
            if esc.escalated_risk in (RiskLevelEnum.HIGH, RiskLevelEnum.CRITICAL):
                evt = event_map.get(esc.event_id)
                if evt:
                    high_critical_events.append((evt, esc))

        reasoning.append(
            f"Eventos HIGH/CRITICAL detectados: {len(high_critical_events)}"
        )

        # ── Paso 2: Determinar dominios comprometidos ──────
        for evt, esc in high_critical_events:
            domain = evt.domain
            compromised_domains.add(domain)
            critical_events.append(evt.event_id)

            # Registrar activos afectados
            for aid in evt.target_asset_ids:
                asset = asset_map.get(aid)
                if asset and asset.is_critical and aid not in compromised_assets:
                    compromised_assets.append(aid)

        reasoning.append(
            f"Dominios comprometidos: {', '.join(d.value for d in compromised_domains)}"
        )

        # ── Paso 3: Verificar regla de ventana temporal ────
        multi_domain = False
        if len(compromised_domains) >= self.config.min_domains_for_critical:
            multi_domain = self._check_temporal_window(
                high_critical_events, self.config.critical_window_hours
            )
            if multi_domain:
                reasoning.append(
                    f"ALERTA: ≥{self.config.min_domains_for_critical} dominios "
                    f"comprometidos dentro de la ventana de "
                    f"{self.config.critical_window_hours}h"
                )
            else:
                reasoning.append(
                    f"Múltiples dominios comprometidos pero FUERA de la ventana "
                    f"de {self.config.critical_window_hours}h"
                )

        # ── Paso 4: Determinar estado de la misión ─────────
        n_critical_assets = len(scenario.mission.critical_assets)
        mission_status, threat_score = self._determine_status(
            events, escalated_risks, high_critical_events,
            compromised_domains, compromised_assets,
            n_critical_assets, multi_domain,
            coordinations, reasoning
        )

        return MissionImpactResult(
            mission_id=scenario.mission.mission_id,
            mission_status=mission_status,
            mission_threat_score=round(threat_score, 3),
            critical_events=critical_events,
            compromised_domains=compromised_domains,
            compromised_assets=compromised_assets,
            multi_domain_attack=multi_domain,
            reasoning=reasoning,
        )

    def _check_temporal_window(
        self,
        events_with_risk: list[tuple[EventData, EscalatedRisk]],
        window_hours: float,
    ) -> bool:
        """
        Verifica si hay eventos de ≥2 dominios distintos dentro
        de la ventana temporal.

        Usa ventana deslizante: para cada evento, comprueba si
        hay al menos otro evento de dominio distinto dentro de
        la ventana.
        """
        if len(events_with_risk) < 2:
            return False

        window = timedelta(hours=window_hours)
        sorted_events = sorted(events_with_risk, key=lambda x: x[0].start_time)

        for i, (evt_a, _) in enumerate(sorted_events):
            domains_in_window = {evt_a.domain}
            for j in range(i + 1, len(sorted_events)):
                evt_b, _ = sorted_events[j]
                gap = evt_b.start_datetime - evt_a.start_datetime
                if gap <= window:
                    domains_in_window.add(evt_b.domain)
                else:
                    break

            if len(domains_in_window) >= self.config.min_domains_for_critical:
                return True

        return False

    def _determine_status(
        self,
        events: list[EventData],
        escalated_risks: list[EscalatedRisk],
        high_critical_events: list[tuple[EventData, EscalatedRisk]],
        compromised_domains: set[ThreatDomainEnum],
        compromised_assets: list[str],
        n_critical_assets: int,
        multi_domain: bool,
        coordinations: list[CoordinationResult],
        reasoning: list[str],
    ) -> tuple[MissionStatusEnum, float]:
        """
        Determina el estado de la misión y calcula el threat score.

        THREAT SCORE — FÓRMULA DE 5 COMPONENTES:
        ──────────────────────────────────────────
        El threat score [0.0, 1.0] combina cinco dimensiones que un
        analista real evaluaría al valorar una operación híbrida:

        1. INTENSIDAD (25%): Gravedad ponderada de los eventos.
           No es un conteo — un evento CRITICAL pesa 10× más que uno LOW.
           Se divide entre 10.0 (normalización: 10 eventos CRITICAL = máximo).

        2. DIVERSIDAD DE DOMINIOS (25%): Escala no lineal.
           1 dominio = 0.20, 2 dominios = 0.60, 3 dominios = 1.00.
           El salto de 1→2 es mayor que el lineal porque comprometer
           un segundo dominio demuestra capacidad estratégica del adversario.

        3. CALIDAD DE COORDINACIÓN (20%): Media ponderada de tres factores:
           - Score medio de los pares coordinados (40%): cuán sincronizados
           - Densidad de coordinación (30%): pares / 15 (normalizado)
           - Ratio cross-dominio (30%): proporción de pares cross-dominio
           Un ataque con pocos pares pero muy sincronizados y cross-dominio
           puntúa más que muchos pares débiles del mismo dominio.

        4. CONCENTRACIÓN TEMPORAL (15%): Fracción de eventos que caen
           dentro de la ventana crítica (4h). Un ataque concentrado en
           2 horas es más peligroso que uno disperso en 7 días porque
           los defensores no tienen tiempo de reaccionar entre oleadas.

        5. COBERTURA DE ACTIVOS (15%): Proporción de activos críticos
           de la misión que han sido atacados. Ataca la pregunta directa
           del analista: "¿cuánto de lo que protejo está comprometido?"

        CLASIFICACIÓN DE ESTADO:
        - CRITICAL: ataque multidominio dentro de la ventana temporal
        - DEGRADED: ≥2 eventos HIGH/CRITICAL o coordinación cross-dominio
        - NOMINAL: ninguna de las anteriores
        """
        n_hc = len(high_critical_events)
        has_cross = any(c.is_cross_domain for c in coordinations if c.is_coordinated)

        # ── Componente 1: Intensidad (peso 0.25) ──────────
        # Pesos por nivel: reflejan que un CRITICAL causa ~10× más
        # daño operativo que un LOW
        severity_weights = {
            RiskLevelEnum.CRITICAL: 1.0,
            RiskLevelEnum.HIGH: 0.6,
            RiskLevelEnum.MEDIUM: 0.3,
            RiskLevelEnum.LOW: 0.1,
        }
        weighted_severity = sum(
            severity_weights.get(r.escalated_risk, 0.0)
            for r in escalated_risks
        )
        # Normalización: 10 eventos CRITICAL = 1.0
        intensity = min(weighted_severity / 10.0, 1.0)

        # ── Componente 2: Diversidad de dominios (peso 0.25) ──
        # Escala no lineal: 1 dominio es ruido; 2 es serio; 3 es
        # operación híbrida completa
        domain_scale = {0: 0.0, 1: 0.20, 2: 0.60, 3: 1.00}
        domain_diversity = domain_scale.get(
            len(compromised_domains), 1.0
        )

        # ── Componente 3: Calidad de coordinación (peso 0.20) ──
        coordinated = [c for c in coordinations if c.is_coordinated]
        if coordinated:
            # Sub-factor A: score medio de sincronización
            avg_score = sum(c.coordination_score for c in coordinated) / len(coordinated)
            # Sub-factor B: densidad (normalizado a 15 pares)
            density = min(len(coordinated) / 15.0, 1.0)
            # Sub-factor C: proporción cross-dominio
            n_cross = sum(1 for c in coordinated if c.is_cross_domain)
            cross_ratio = n_cross / len(coordinated)
            # Media ponderada: sincronización importa más que volumen
            coord_quality = avg_score * 0.4 + density * 0.3 + cross_ratio * 0.3
        else:
            coord_quality = 0.0

        # ── Componente 4: Concentración temporal (peso 0.15) ──
        # Fracción de eventos que caen en la ventana más densa
        if len(events) >= 2:
            window = timedelta(hours=self.config.critical_window_hours)
            sorted_evts = sorted(events, key=lambda e: e.start_time)
            max_in_window = 1
            for i, evt in enumerate(sorted_evts):
                count = 1
                for j in range(i + 1, len(sorted_evts)):
                    if sorted_evts[j].start_datetime - evt.start_datetime <= window:
                        count += 1
                    else:
                        break
                max_in_window = max(max_in_window, count)
            concentration = max_in_window / len(events)
        else:
            concentration = 0.0

        # ── Componente 5: Cobertura de activos (peso 0.15) ────
        if n_critical_assets > 0:
            asset_coverage = len(compromised_assets) / n_critical_assets
        else:
            asset_coverage = 0.0

        # ── Cálculo final ──────────────────────────────────
        threat_score = min(
            intensity * 0.25
            + domain_diversity * 0.25
            + coord_quality * 0.20
            + concentration * 0.15
            + asset_coverage * 0.15,
            1.0
        )

        # ── Razonamiento detallado ─────────────────────────
        reasoning.append(
            f"Threat score: {threat_score:.3f} = "
            f"intensidad({intensity:.2f})×0.25 + "
            f"dominios({domain_diversity:.2f})×0.25 + "
            f"coordinación({coord_quality:.2f})×0.20 + "
            f"concentración({concentration:.2f})×0.15 + "
            f"cobertura_activos({asset_coverage:.2f})×0.15"
        )

        # ── Clasificación de estado ────────────────────────
        if multi_domain:
            status = MissionStatusEnum.CRITICAL
            reasoning.append(
                f"MISIÓN CRITICAL: ataque multidominio confirmado "
                f"(threat score: {threat_score:.2f})"
            )
        elif n_hc >= self.config.degraded_threshold or has_cross:
            status = MissionStatusEnum.DEGRADED
            reasoning.append(
                f"MISIÓN DEGRADED: {n_hc} eventos HIGH/CRITICAL, "
                f"cross-dominio={'sí' if has_cross else 'no'} "
                f"(threat score: {threat_score:.2f})"
            )
        else:
            status = MissionStatusEnum.NOMINAL
            reasoning.append(
                f"MISIÓN NOMINAL (threat score: {threat_score:.2f})"
            )

        return status, threat_score


# ════════════════════════════════════════════════════════════════
# INTELIGENCIA ANTICIPATIVA (Bloque 7)
# ════════════════════════════════════════════════════════════════

class PredictiveAnalyzer:
    """
    Genera predicciones anticipativas basadas en los patrones
    detectados por los bloques anteriores.

    Las predicciones son heurísticas basadas en doctrina de
    amenazas híbridas, no machine learning. Cada predicción
    incluye un nivel de confianza y una justificación.
    """

    def __init__(self, config: Optional[MissionImpactConfig] = None):
        self.config = config or MissionImpactConfig()

    def analyze(
        self,
        scenario: ScenarioData,
        events: list[EventData],
        escalated_risks: list[EscalatedRisk],
        coordinations: list[CoordinationResult],
        mission_impact: MissionImpactResult,
    ) -> list[Prediction]:
        """
        Genera predicciones anticipativas.

        Parameters
        ----------
        scenario : ScenarioData
            Escenario completo.
        events : list[EventData]
            Eventos analizados.
        escalated_risks : list[EscalatedRisk]
            Riesgos escalados.
        coordinations : list[CoordinationResult]
            Coordinaciones detectadas.
        mission_impact : MissionImpactResult
            Impacto en misión evaluado.

        Returns
        -------
        list[Prediction]
            Predicciones ordenadas por confianza descendente.
        """
        predictions = []

        # Predicción 1: Ventana de vulnerabilidad
        predictions.extend(
            self._predict_vulnerability_windows(events, coordinations)
        )

        # Predicción 2: Dominios en riesgo
        predictions.extend(
            self._predict_domains_at_risk(
                events, mission_impact.compromised_domains
            )
        )

        # Predicción 3: Activos vulnerables
        predictions.extend(
            self._predict_assets_at_risk(scenario, events)
        )

        # Predicción 4: Escalada esperada
        predictions.extend(
            self._predict_escalation(
                events, coordinations, mission_impact
            )
        )

        # Ordenar por confianza
        confidence_order = {
            ConfidenceLevel.HIGH: 3,
            ConfidenceLevel.MEDIUM: 2,
            ConfidenceLevel.LOW: 1,
        }
        predictions.sort(
            key=lambda p: confidence_order.get(p.confidence, 0),
            reverse=True,
        )

        return predictions

    # ────────────────────────────────────────────────────────
    # Predicción 1: Ventanas de vulnerabilidad
    # ────────────────────────────────────────────────────────

    def _predict_vulnerability_windows(
        self,
        events: list[EventData],
        coordinations: list[CoordinationResult],
    ) -> list[Prediction]:
        """
        Predice ventanas temporales de mayor vulnerabilidad.

        Heurística: si se detectan clusters de actividad coordinada,
        es probable que el adversario intensifique en las horas
        siguientes al último evento.
        """
        predictions = []

        if not events:
            return predictions

        sorted_events = sorted(events, key=lambda e: e.start_time)
        last_event = sorted_events[-1]
        last_dt = last_event.end_datetime

        n_coordinated = sum(1 for c in coordinations if c.is_coordinated)
        has_cross = any(c.is_cross_domain for c in coordinations if c.is_coordinated)

        if n_coordinated >= 2:
            window_start = last_dt
            window_end = last_dt + timedelta(hours=self.config.prediction_window_hours)

            confidence = ConfidenceLevel.HIGH if has_cross else ConfidenceLevel.MEDIUM

            predictions.append(Prediction(
                prediction_type=PredictionType.VULNERABILITY_WINDOW,
                confidence=confidence,
                description=(
                    f"Ventana de vulnerabilidad estimada: "
                    f"{window_start.isoformat()} — {window_end.isoformat()}"
                ),
                details={
                    "window_start": window_start.isoformat(),
                    "window_end": window_end.isoformat(),
                    "based_on_events": n_coordinated,
                },
                reasoning=(
                    f"Se han detectado {n_coordinated} pares coordinados. "
                    f"{'Patrón cross-dominio activo. ' if has_cross else ''}"
                    f"Es probable que la actividad adversaria se intensifique "
                    f"en las próximas {self.config.prediction_window_hours}h."
                ),
            ))

        return predictions

    # ────────────────────────────────────────────────────────
    # Predicción 2: Dominios en riesgo
    # ────────────────────────────────────────────────────────

    def _predict_domains_at_risk(
        self,
        events: list[EventData],
        compromised_domains: set[ThreatDomainEnum],
    ) -> list[Prediction]:
        """
        Predice dominios que aún no han sido atacados pero son
        probables objetivos según el patrón de amenaza híbrida.

        Heurística: en una operación híbrida, si se han atacado
        2 dominios, el tercero es un objetivo probable.
        """
        predictions = []
        all_domains = {ThreatDomainEnum.CYBER, ThreatDomainEnum.INFO_COGNITIVE,
                       ThreatDomainEnum.PHYSICAL}

        attacked_domains = {e.domain for e in events}
        unattacked = all_domains - attacked_domains

        if len(attacked_domains) >= 2 and unattacked:
            for domain in unattacked:
                confidence = ConfidenceLevel.MEDIUM
                # Si ya hay cross-dominio, mayor confianza
                if len(attacked_domains) == 2:
                    confidence = ConfidenceLevel.HIGH

                predictions.append(Prediction(
                    prediction_type=PredictionType.DOMAIN_AT_RISK,
                    confidence=confidence,
                    description=(
                        f"Dominio {domain.value} no atacado aún — "
                        f"probable siguiente objetivo en operación híbrida"
                    ),
                    details={
                        "domain": domain.value,
                        "attacked_domains": [d.value for d in attacked_domains],
                    },
                    reasoning=(
                        f"Se han atacado los dominios "
                        f"{', '.join(d.value for d in attacked_domains)}. "
                        f"En una operación híbrida, el dominio {domain.value} "
                        f"es un objetivo probable para completar el ataque "
                        f"multidominio."
                    ),
                ))

        return predictions

    # ────────────────────────────────────────────────────────
    # Predicción 3: Activos vulnerables
    # ────────────────────────────────────────────────────────

    def _predict_assets_at_risk(
        self,
        scenario: ScenarioData,
        events: list[EventData],
    ) -> list[Prediction]:
        """
        Predice activos críticos no atacados que son vulnerables.

        Heurística: si se están atacando activos de una misión,
        los otros activos críticos de la misma misión son objetivos
        probables.
        """
        predictions = []

        # Activos ya atacados
        attacked_assets = set()
        for evt in events:
            attacked_assets.update(evt.target_asset_ids)

        # Activos críticos no atacados
        for asset in scenario.mission.critical_assets:
            if asset.asset_id not in attacked_assets:
                confidence = ConfidenceLevel.MEDIUM if asset.criticality_score >= 4 else ConfidenceLevel.LOW

                predictions.append(Prediction(
                    prediction_type=PredictionType.ASSET_AT_RISK,
                    confidence=confidence,
                    description=(
                        f"Activo crítico '{asset.name}' (criticidad={asset.criticality_score}) "
                        f"no atacado aún — posible objetivo"
                    ),
                    details={
                        "asset_id": asset.asset_id,
                        "asset_name": asset.name,
                        "criticality": asset.criticality_score,
                        "domain": asset.domain.value,
                    },
                    reasoning=(
                        f"El activo '{asset.name}' es crítico para la misión "
                        f"'{scenario.mission.name}' y pertenece al dominio "
                        f"{asset.domain.value}. Otros activos de la misma "
                        f"misión están siendo atacados."
                    ),
                ))

        return predictions

    # ────────────────────────────────────────────────────────
    # Predicción 4: Escalada esperada
    # ────────────────────────────────────────────────────────

    def _predict_escalation(
        self,
        events: list[EventData],
        coordinations: list[CoordinationResult],
        mission_impact: MissionImpactResult,
    ) -> list[Prediction]:
        """
        Predice la evolución esperada de la amenaza.

        Heurísticas basadas en doctrina NATO:
        - Fase 1 (INFO): Preparación narrativa → probable ataque ciber
        - Fase 2 (CIBER+INFO): Ataque coordinado → probable escalada física
        - Fase 3 (multidominio): Ofensiva completa → alta probabilidad de
          acción física o intensificación
        """
        predictions = []
        attacked_domains = {e.domain for e in events}
        has_cross = any(
            c.is_cross_domain for c in coordinations if c.is_coordinated
        )

        # Si solo hay INFO, predecir ataque ciber
        if (attacked_domains == {ThreatDomainEnum.INFO_COGNITIVE}
                and len(events) >= 2):
            predictions.append(Prediction(
                prediction_type=PredictionType.EXPECTED_ESCALATION,
                confidence=ConfidenceLevel.MEDIUM,
                description=(
                    "Fase de preparación narrativa detectada — "
                    "probable ataque ciber inminente"
                ),
                details={"current_phase": "INFO_PREPARATION",
                         "expected_next": "CYBER_ATTACK"},
                reasoning=(
                    "Se detectan múltiples eventos INFO/COGNITIVO sin ataques "
                    "ciber ni físicos. Según doctrina de amenazas híbridas, "
                    "la desinformación suele preceder a ataques técnicos."
                ),
            ))

        # Si hay CIBER+INFO coordinados, predecir escalada física
        if (has_cross
                and ThreatDomainEnum.CYBER in attacked_domains
                and ThreatDomainEnum.INFO_COGNITIVE in attacked_domains
                and ThreatDomainEnum.PHYSICAL not in attacked_domains):
            predictions.append(Prediction(
                prediction_type=PredictionType.EXPECTED_ESCALATION,
                confidence=ConfidenceLevel.MEDIUM,
                description=(
                    "Ataque ciber+info coordinado detectado — "
                    "posible escalada al dominio físico"
                ),
                details={"current_phase": "CYBER_INFO_COORDINATED",
                         "expected_next": "PHYSICAL_ESCALATION"},
                reasoning=(
                    "Se han detectado ataques coordinados cross-dominio "
                    "CIBER↔INFO. En operaciones híbridas, este patrón "
                    "frecuentemente precede a acciones en el dominio físico."
                ),
            ))

        # Si la misión ya es CRITICAL, predecir intensificación
        if mission_impact.mission_status == MissionStatusEnum.CRITICAL:
            predictions.append(Prediction(
                prediction_type=PredictionType.EXPECTED_ESCALATION,
                confidence=ConfidenceLevel.HIGH,
                description=(
                    "Misión en estado CRITICAL — alta probabilidad de "
                    "intensificación de la ofensiva"
                ),
                details={"current_status": "CRITICAL",
                         "expected": "INTENSIFICATION"},
                reasoning=(
                    "La misión ha alcanzado estado CRITICAL con ataque "
                    "multidominio confirmado. La doctrina indica que el "
                    "adversario intentará explotar la ventana de confusión "
                    "con acciones adicionales."
                ),
            ))

        return predictions