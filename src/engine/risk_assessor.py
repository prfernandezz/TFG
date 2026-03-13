"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 5 — EVALUACIÓN DE RIESGO INDIVIDUAL (Bloque 3 de reglas)
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo asigna un nivel de riesgo a cada evento de forma AISLADA,
sin considerar coordinación con otros eventos (eso es Bloque 5).

El riesgo individual de un evento depende de dos factores:

1. SEVERIDAD BASE DEL TIPO DE ATAQUE:
   Cada tipo de evento tiene una severidad intrínseca que refleja su
   capacidad destructiva potencial independientemente del contexto.
   Ejemplo: un DDoS tiene severidad base menor que una intrusión,
   porque el DDoS afecta disponibilidad (temporal) mientras que la
   intrusión puede comprometer confidencialidad e integridad (permanente).

2. CRITICIDAD DEL ACTIVO ATACADO:
   El mismo ataque tiene impacto muy diferente según el activo:
   un DDoS contra una web informativa tiene menos impacto que un DDoS
   contra el sistema de comunicaciones principal de la misión.
   La criticidad del activo actúa como FACTOR MULTIPLICADOR.

FÓRMULA DE RIESGO INDIVIDUAL:
─────────────────────────────
  severity_score = base_severity × criticality_factor × (10/8)

  Donde:
  - base_severity ∈ [1.0, 8.0]: severidad intrínseca del tipo de evento
  - criticality_factor = max(criticality_score de activos atacados) / 5.0
    → Normalizado a [0.2, 1.0] para que criticality_score 1→0.2, 5→1.0
  - Factor (10/8) normaliza el resultado a escala [0, 10]

  Si el evento no tiene activos conocidos, criticality_factor = 0.6
  (valor medio, reflejando incertidumbre).

MAPEO SCORE → NIVEL:
─────────────────────
  [0.0, 3.0)  → LOW
  [3.0, 5.0)  → MEDIUM
  [5.0, 7.0)  → HIGH
  [7.0, 10.0] → CRITICAL

JUSTIFICACIÓN DE SEVERIDADES BASE:
───────────────────────────────────
Las severidades base se inspiran en CVSS v3.1 para eventos ciber y se
extienden al dominio INFO/COGNITIVO y FÍSICO con criterios propios:

• Dominio CIBER: impacto en la tríada CIA (Confidencialidad, Integridad,
  Disponibilidad).
• Dominio INFO/COGNITIVO: potencial de erosión de confianza, alcance de
  la audiencia y dificultad de refutación.
• Dominio FÍSICO: riesgo para la integridad física del personal y la
  infraestructura.

ALTERNATIVAS DESCARTADAS:
─────────────────────────
• CVSS puro: Solo cubre el dominio ciber.
• Score fijo por evento: No considera el contexto del activo atacado.
• Machine Learning: Requeriría datos históricos inexistentes en este dominio.

REFERENCIAS:
────────────
• CVSS v3.1 — Common Vulnerability Scoring System (FIRST.org)
• NIST SP 800-30 — Guide for Conducting Risk Assessments
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from src.models import (
    EventData,
    EventTypeEnum,
    ScenarioData,
    AssetData,
    RiskLevelEnum,
    ThreatDomainEnum,
)


# ════════════════════════════════════════════════════════════════
# SEVERIDADES BASE POR TIPO DE EVENTO
# ════════════════════════════════════════════════════════════════

BASE_SEVERITY: dict[EventTypeEnum, float] = {
    # ── CIBER ──────────────────────────────────────────────
    EventTypeEnum.DDOS: 5.0,
    # Impacto en disponibilidad (temporal, recuperable).
    # Severidad media-alta: en contexto de misión, la indisponibilidad
    # durante una conferencia oficial puede ser devastadora.

    EventTypeEnum.PHISHING: 5.5,
    # Puede comprometer credenciales de oficiales, abriendo la puerta
    # a intrusiones posteriores. Daño potencial permanente.

    EventTypeEnum.INTRUSION: 7.0,
    # Compromiso directo de un sistema. Afecta las tres dimensiones CIA.

    EventTypeEnum.MALWARE: 7.5,
    # Potencial destructivo máximo en dominio ciber (ransomware, wiper).

    # ── INFO/COGNITIVO ─────────────────────────────────────
    EventTypeEnum.DISINFORMATION_CAMPAIGN: 6.0,
    # Alto impacto estratégico a largo plazo. "Semilla" de la operación
    # híbrida. Erosión de confianza difícil de revertir.

    EventTypeEnum.FAKE_NEWS: 5.5,
    # Impacto táctico puntual, amplificado al sincronizarse con ciber.

    EventTypeEnum.DEEPFAKE: 7.0,
    # Produce "evidencia" fabricada difícil de refutar en tiempo real.
    # Impacto en credibilidad institucional potencialmente irreversible.

    EventTypeEnum.BOT_AMPLIFICATION: 4.0,
    # Impacto moderado por sí solo (amplificación sin contenido propio).
    # Peligroso como multiplicador de campañas y fake news.

    EventTypeEnum.INFLUENCER_AMPLIFICATION: 4.5,
    # Ligeramente más impactante que bots: simula engagement orgánico,
    # más difícil de detectar y contener.

    # ── FÍSICO ─────────────────────────────────────────────
    EventTypeEnum.SABOTAGE: 8.0,
    # Máxima severidad base. Riesgo directo para infraestructura y personal.

    EventTypeEnum.PHYSICAL_INTRUSION: 6.5,
    # Acceso no autorizado a instalaciones. Grave pero sin destrucción.

    EventTypeEnum.VIOLENT_PROTEST: 6.0,
    # Riesgo para personal y operaciones. Relevante como efecto
    # cross-dominio de desinformación (INFO → FÍSICO).
}


# ════════════════════════════════════════════════════════════════
# UMBRALES DE NIVEL DE RIESGO
# ════════════════════════════════════════════════════════════════

@dataclass
class RiskThresholds:
    """
    Umbrales para mapear severity_score numérico a RiskLevelEnum.

    Los valores por defecto dividen la escala [0, 10] en cuatro
    bandas que reflejan la práctica habitual en SOC/CSIRT.
    """
    low_max: float = 3.0        # [0, 3.0) → LOW
    medium_max: float = 5.0     # [3.0, 5.0) → MEDIUM
    high_max: float = 7.0       # [5.0, 7.0) → HIGH
    # [7.0, 10.0] → CRITICAL


# ════════════════════════════════════════════════════════════════
# RESULTADO DE EVALUACIÓN DE RIESGO
# ════════════════════════════════════════════════════════════════

@dataclass
class RiskAssessment:
    """
    Resultado de la evaluación de riesgo individual de un evento.

    Todos los campos se incluyen para garantizar la trazabilidad
    completa de la decisión del motor.
    """
    event_id: str
    event_name: str
    event_type: EventTypeEnum
    domain: ThreatDomainEnum
    base_severity: float
    criticality_factor: float
    severity_score: float
    risk_level: RiskLevelEnum
    targeted_assets: list[str]
    max_asset_criticality: int
    reasoning: str


# ════════════════════════════════════════════════════════════════
# EVALUADOR DE RIESGO INDIVIDUAL
# ════════════════════════════════════════════════════════════════

class RiskAssessor:
    """
    Evalúa el riesgo individual de cada evento considerando el tipo
    de ataque y la criticidad del activo atacado.
    """

    # Factor de criticidad cuando no se conoce el activo.
    # 0.6 = punto medio de [0.2, 1.0], reflejando incertidumbre.
    DEFAULT_CRITICALITY_FACTOR = 0.6

    def __init__(
        self,
        scenario: ScenarioData,
        thresholds: Optional[RiskThresholds] = None,
        base_severity_overrides: Optional[dict[EventTypeEnum, float]] = None,
    ):
        self.scenario = scenario
        self.thresholds = thresholds or RiskThresholds()

        self._severity_map = dict(BASE_SEVERITY)
        if base_severity_overrides:
            self._severity_map.update(base_severity_overrides)

        self._asset_map: dict[str, AssetData] = {
            a.asset_id: a for a in scenario.mission.assets
        }

    def assess(self, event: EventData) -> RiskAssessment:
        """
        Evalúa el riesgo individual de un evento.

        Returns
        -------
        RiskAssessment
            Evaluación completa con score, nivel y razonamiento.
        """
        # 1. Severidad base del tipo de evento
        base_sev = self._severity_map.get(event.event_type, 5.0)

        # 2. Factor de criticidad del activo
        crit_factor, max_crit = self._compute_criticality_factor(event)

        # 3. Score final normalizado a [0, 10]
        raw_score = base_sev * crit_factor
        severity_score = min(round(raw_score * (10.0 / 8.0), 2), 10.0)

        # 4. Nivel de riesgo categórico
        risk_level = self._score_to_level(severity_score)

        # 5. Cadena de razonamiento
        reasoning = self._build_reasoning(
            event, base_sev, crit_factor, max_crit, severity_score, risk_level
        )

        return RiskAssessment(
            event_id=event.event_id,
            event_name=event.name,
            event_type=event.event_type,
            domain=event.domain,
            base_severity=base_sev,
            criticality_factor=round(crit_factor, 2),
            severity_score=severity_score,
            risk_level=risk_level,
            targeted_assets=event.target_asset_ids,
            max_asset_criticality=max_crit,
            reasoning=reasoning,
        )

    def assess_all(self, events: list[EventData]) -> list[RiskAssessment]:
        """
        Evalúa el riesgo de todos los eventos.

        Returns
        -------
        list[RiskAssessment]
            Evaluaciones ordenadas por severity_score descendente.
        """
        assessments = [self.assess(event) for event in events]
        assessments.sort(key=lambda a: a.severity_score, reverse=True)
        return assessments

    def _compute_criticality_factor(
        self, event: EventData
    ) -> tuple[float, int]:
        """
        Calcula el factor de criticidad basado en los activos atacados.

        Se usa el MAX de los criticality_scores de todos los activos
        objetivo, normalizado a [0.2, 1.0].

        Justificación del MAX (vs media o suma):
        El impacto se mide por el activo MÁS crítico afectado. Un ataque
        que compromete un activo crítico (5) y uno menor (1) es tan grave
        como uno que solo compromete el crítico.
        """
        max_crit = 0
        for asset_id in event.target_asset_ids:
            asset = self._asset_map.get(asset_id)
            if asset:
                max_crit = max(max_crit, asset.criticality_score)

        if max_crit == 0:
            return self.DEFAULT_CRITICALITY_FACTOR, 0

        factor = max_crit / 5.0
        return factor, max_crit

    def _score_to_level(self, score: float) -> RiskLevelEnum:
        """Mapea un score numérico a un nivel de riesgo categórico."""
        if score < self.thresholds.low_max:
            return RiskLevelEnum.LOW
        elif score < self.thresholds.medium_max:
            return RiskLevelEnum.MEDIUM
        elif score < self.thresholds.high_max:
            return RiskLevelEnum.HIGH
        else:
            return RiskLevelEnum.CRITICAL

    def _build_reasoning(
        self,
        event: EventData,
        base_sev: float,
        crit_factor: float,
        max_crit: int,
        score: float,
        level: RiskLevelEnum,
    ) -> str:
        """
        Construye cadena de razonamiento explicable para trazabilidad.
        Se incluirá en el informe JSON para que el analista entienda
        exactamente por qué se asignó ese nivel de riesgo.
        """
        parts = [
            f"Evento: {event.name} ({event.event_type.value})",
            f"Dominio: {event.domain.value}",
            f"Severidad base del tipo: {base_sev}/8.0",
        ]

        if max_crit > 0:
            asset_names = []
            for aid in event.target_asset_ids:
                asset = self._asset_map.get(aid)
                if asset:
                    asset_names.append(
                        f"{asset.name} (criticidad={asset.criticality_score})"
                    )
            parts.append(f"Activos atacados: {', '.join(asset_names)}")
            parts.append(f"Max criticidad: {max_crit}/5")
            parts.append(f"Factor de criticidad: {crit_factor:.2f}")
        else:
            parts.append(
                f"Activos desconocidos -> factor por defecto: "
                f"{self.DEFAULT_CRITICALITY_FACTOR}"
            )

        parts.append(
            f"Score = {base_sev} x {crit_factor:.2f} x (10/8) = {score}"
        )
        parts.append(f"Nivel de riesgo: {level.value}")

        return " | ".join(parts)
