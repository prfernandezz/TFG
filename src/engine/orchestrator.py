"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 8 — ORQUESTADOR PRINCIPAL Y GENERACIÓN DE INFORMES
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo es el punto de entrada del sistema. Orquesta la ejecución
secuencial de los 7 bloques de reglas y genera el informe final.

PIPELINE DE EJECUCIÓN:
──────────────────────
                  ┌─────────────────────┐
                  │   JSON Escenario    │
                  └────────┬────────────┘
                           │
                  ┌────────▼────────────┐
                  │  Bloque 1: Ontología │ ← Módulo 1 (construcción)
                  │  + Carga de datos    │ ← Módulo 2 (modelos + loader)
                  └────────┬────────────┘
                           │
              ┌────────────┼────────────────┐
              │            │                │
     ┌────────▼──────┐ ┌──▼──────────┐ ┌───▼──────────┐
     │ Bloque 2:     │ │ Bloque 3:   │ │ Bloque 1b:   │
     │ Contexto      │ │ Riesgo      │ │ Relaciones   │
     │ compartido    │ │ individual  │ │ temporales   │
     │ (Módulo 4)    │ │ (Módulo 5)  │ │ (Módulo 3)   │
     └───────┬───────┘ └──┬──────────┘ └───┬──────────┘
             │            │                │
             └────────────┼────────────────┘
                          │
                 ┌────────▼────────────┐
                 │  Bloque 4:          │
                 │  Coordinación       │ ← Módulo 6
                 └────────┬────────────┘
                          │
                 ┌────────▼────────────┐
                 │  Bloque 5:          │
                 │  Escalado de riesgo │ ← Módulo 6
                 └────────┬────────────┘
                          │
                 ┌────────▼────────────┐
                 │  Bloque 6:          │
                 │  Impacto en misión  │ ← Módulo 7
                 └────────┬────────────┘
                          │
                 ┌────────▼────────────┐
                 │  Bloque 7:          │
                 │  Inteligencia       │ ← Módulo 7
                 │  anticipativa       │
                 └────────┬────────────┘
                          │
                 ┌────────▼────────────┐
                 │  INFORME FINAL      │ ← Este módulo
                 └─────────────────────┘

DECISIONES DE DISEÑO:
─────────────────────
• El orquestador es STATELESS: recibe un escenario y devuelve un
  resultado. No mantiene estado entre ejecuciones. Esto simplifica
  el testing y permite ejecución paralela de escenarios.
• Cada bloque recibe como entrada los resultados de los bloques
  anteriores, formando un pipeline funcional sin efectos laterales.
• El AnalysisResult final contiene TODOS los resultados intermedios,
  lo que permite al analista inspeccionar cualquier paso.
• La generación de informes es independiente del análisis: se puede
  generar un informe en texto, JSON o HTML a partir del mismo resultado.

REFERENCIAS:
────────────
• Patrón Pipeline (Enterprise Integration Patterns)
• Chain of Responsibility (GoF)
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional, Union

from src.models import (
    ScenarioData,
    EventData,
    MissionStatusEnum,
    RiskLevelEnum,
    ThreatDomainEnum,
)
from src.loaders.scenario_loader import load_scenario_from_json
from src.engine.temporal_engine import (
    TemporalEngine,
    TemporalConfig,
    TemporalRelationResult,
    SlidingWindowMatch,
    TemporalCluster,
)
from src.engine.context_detector import SharedContextDetector, SharedContextResult
from src.engine.risk_assessor import RiskAssessor, RiskAssessment
try:
    from src.engine.risk_assessor import RiskConfig
except ImportError:
    from dataclasses import dataclass as _dc

    @_dc
    class RiskConfig:  # type: ignore[no-redef]
        """Stub mínimo si el usuario no tiene RiskConfig."""
        pass
from src.engine.coordination_detector import (
    CoordinationDetector,
    CoordinationConfig,
    CoordinationResult,
    RiskEscalator,
    EscalatedRisk,
)
from src.engine.mission_impact import (
    MissionImpactAssessor,
    MissionImpactConfig,
    MissionImpactResult,
    PredictiveAnalyzer,
    Prediction,
)


# ════════════════════════════════════════════════════════════════
# RESULTADO COMPLETO DEL ANÁLISIS
# ════════════════════════════════════════════════════════════════

@dataclass
class AnalysisResult:
    """
    Resultado completo de la ejecución de toda la pipeline.

    Contiene los resultados de cada bloque para trazabilidad
    completa, más el resumen ejecutivo para el analista.

    Attributes
    ----------
    scenario_id : str
        ID del escenario analizado.
    timestamp : str
        Momento del análisis (ISO 8601).
    scenario : ScenarioData
        Escenario de entrada.

    # Bloque 1b: Relaciones temporales
    allen_relations : list[TemporalRelationResult]
    sliding_windows : list[SlidingWindowMatch]
    temporal_clusters : list[TemporalCluster]

    # Bloque 2: Contexto compartido
    shared_contexts : list[SharedContextResult]

    # Bloque 3: Riesgo individual
    risk_assessments : list[RiskAssessment]

    # Bloque 4: Coordinación
    coordinations : list[CoordinationResult]

    # Bloque 5: Riesgo escalado
    escalated_risks : list[EscalatedRisk]

    # Bloque 6: Impacto en misión
    mission_impact : MissionImpactResult

    # Bloque 7: Predicciones
    predictions : list[Prediction]
    """
    scenario_id: str
    timestamp: str
    scenario: ScenarioData

    # Bloque 1b
    allen_relations: list = field(default_factory=list)
    sliding_windows: list = field(default_factory=list)
    temporal_clusters: list = field(default_factory=list)

    # Bloque 2
    shared_contexts: list = field(default_factory=list)

    # Bloque 3
    risk_assessments: list = field(default_factory=list)

    # Bloque 4
    coordinations: list = field(default_factory=list)

    # Bloque 5
    escalated_risks: list = field(default_factory=list)

    # Bloque 6
    mission_impact: Optional[MissionImpactResult] = None

    # Bloque 7
    predictions: list = field(default_factory=list)


# ════════════════════════════════════════════════════════════════
# ORQUESTADOR PRINCIPAL
# ════════════════════════════════════════════════════════════════

class HybridThreatAnalyzer:
    """
    Orquestador principal del sistema de detección de amenazas híbridas.

    Ejecuta secuencialmente los 7 bloques de reglas y produce
    un AnalysisResult con todos los resultados intermedios.
    """

    def __init__(
        self,
        temporal_config: Optional[TemporalConfig] = None,
        risk_config: Optional[RiskConfig] = None,
        coordination_config: Optional[CoordinationConfig] = None,
        mission_config: Optional[MissionImpactConfig] = None,
    ):
        """
        Parameters
        ----------
        temporal_config : TemporalConfig, optional
            Config del motor temporal (Módulo 3).
        risk_config : RiskConfig, optional
            Config del evaluador de riesgo (Módulo 5).
        coordination_config : CoordinationConfig, optional
            Config del detector de coordinación (Módulo 6).
        mission_config : MissionImpactConfig, optional
            Config del evaluador de impacto (Módulo 7).
        """
        self.temporal_config = temporal_config or TemporalConfig()
        self.risk_config = risk_config
        self.coordination_config = coordination_config or CoordinationConfig()
        self.mission_config = mission_config or MissionImpactConfig()

    def analyze(
        self, source: Union[str, Path, dict, ScenarioData]
    ) -> AnalysisResult:
        """
        Ejecuta el análisis completo sobre un escenario.

        Parameters
        ----------
        source : str | Path | dict | ScenarioData
            Fuente del escenario: ruta JSON, diccionario, o ScenarioData.

        Returns
        -------
        AnalysisResult
            Resultado completo con todos los bloques.
        """
        # ── Carga de escenario ─────────────────────────────
        if isinstance(source, ScenarioData):
            scenario = source
        else:
            scenario = load_scenario_from_json(source)

        events = scenario.events

        result = AnalysisResult(
            scenario_id=scenario.scenario_id,
            timestamp=datetime.now().isoformat(),
            scenario=scenario,
        )

        if not events:
            # Sin eventos, todo queda en estado por defecto
            result.mission_impact = MissionImpactResult(
                mission_id=scenario.mission.mission_id,
                mission_status=MissionStatusEnum.NOMINAL,
                mission_threat_score=0.0,
                reasoning=["Sin eventos de amenaza detectados"],
            )
            return result

        # ── Bloque 1b: Relaciones temporales (Módulo 3) ───
        temporal_engine = TemporalEngine(self.temporal_config)
        temporal_results = temporal_engine.analyze(events)

        result.allen_relations = temporal_results["allen_relations"]
        result.sliding_windows = temporal_results["sliding_windows"]
        result.temporal_clusters = temporal_results["clusters"]

        # ── Bloque 2: Contexto compartido (Módulo 4) ──────
        context_detector = SharedContextDetector(scenario)
        result.shared_contexts = context_detector.analyze_all_pairs(events)

        # ── Bloque 3: Riesgo individual (Módulo 5) ────────
        risk_assessor = RiskAssessor(scenario, self.risk_config)
        result.risk_assessments = risk_assessor.assess_all(events)

        # ── Bloque 4: Coordinación (Módulo 6) ─────────────
        coord_detector = CoordinationDetector(self.coordination_config)
        result.coordinations = coord_detector.detect_coordination(
            events, result.allen_relations, result.shared_contexts
        )

        # ── Bloque 5: Escalado de riesgo (Módulo 6) ───────
        escalator = RiskEscalator()
        result.escalated_risks = escalator.escalate(
            result.risk_assessments, result.coordinations
        )

        # ── Bloque 6: Impacto en misión (Módulo 7) ────────
        impact_assessor = MissionImpactAssessor(self.mission_config)
        result.mission_impact = impact_assessor.assess(
            scenario, events, result.escalated_risks, result.coordinations
        )

        # ── Bloque 7: Inteligencia anticipativa (Módulo 7) ─
        predictor = PredictiveAnalyzer(self.mission_config)
        result.predictions = predictor.analyze(
            scenario, events, result.escalated_risks,
            result.coordinations, result.mission_impact
        )

        return result


# ════════════════════════════════════════════════════════════════
# GENERADOR DE INFORMES
# ════════════════════════════════════════════════════════════════

class ReportGenerator:
    """
    Genera informes legibles a partir de un AnalysisResult.

    Soporta formato texto (para consola/archivo) y JSON
    (para integración con otros sistemas).
    """

    @staticmethod
    def generate_text_report(result: AnalysisResult) -> str:
        """
        Genera informe en formato texto plano.

        Estructura:
        1. Resumen ejecutivo
        2. Estado de la misión
        3. Eventos por nivel de riesgo
        4. Coordinaciones detectadas
        5. Predicciones
        """
        lines = []
        sep = "═" * 72

        # ── Cabecera ───────────────────────────────────────
        lines.append(sep)
        lines.append("  INFORME DE ANÁLISIS DE AMENAZAS HÍBRIDAS")
        lines.append(sep)
        lines.append(f"  Escenario: {result.scenario_id}")
        lines.append(f"  Misión:    {result.scenario.mission.name}")
        lines.append(f"  Análisis:  {result.timestamp}")
        lines.append(f"  Eventos:   {len(result.scenario.events)}")
        lines.append(sep)

        # ── 1. Resumen ejecutivo ───────────────────────────
        lines.append("")
        lines.append("  1. RESUMEN EJECUTIVO")
        lines.append("  " + "─" * 40)

        impact = result.mission_impact
        status_emoji = {
            MissionStatusEnum.NOMINAL: "🟢",
            MissionStatusEnum.DEGRADED: "🟡",
            MissionStatusEnum.CRITICAL: "🔴",
        }
        emoji = status_emoji.get(impact.mission_status, "⚪")
        lines.append(
            f"  Estado de la misión: {emoji} {impact.mission_status.value}"
        )
        lines.append(
            f"  Threat score:        {impact.mission_threat_score:.2f}/1.00"
        )
        lines.append(
            f"  Ataque multidominio: {'SÍ' if impact.multi_domain_attack else 'NO'}"
        )

        n_coord = sum(1 for c in result.coordinations if c.is_coordinated)
        n_cross = sum(1 for c in result.coordinations
                      if c.is_coordinated and c.is_cross_domain)
        lines.append(f"  Pares coordinados:   {n_coord}")
        lines.append(f"  Pares cross-dominio: {n_cross}")

        if impact.compromised_domains:
            domains_str = ", ".join(d.value for d in impact.compromised_domains)
            lines.append(f"  Dominios comprometidos: {domains_str}")

        # ── 2. Estado de la misión (razonamiento) ──────────
        lines.append("")
        lines.append("  2. RAZONAMIENTO DEL ESTADO DE MISIÓN")
        lines.append("  " + "─" * 40)
        for reason in impact.reasoning:
            lines.append(f"  • {reason}")

        # ── 3. Eventos por riesgo escalado ─────────────────
        lines.append("")
        lines.append("  3. EVENTOS POR NIVEL DE RIESGO (ESCALADO)")
        lines.append("  " + "─" * 40)

        risk_map = {r.event_id: r for r in result.escalated_risks}
        event_map = {e.event_id: e for e in result.scenario.events}

        for level in [RiskLevelEnum.CRITICAL, RiskLevelEnum.HIGH,
                      RiskLevelEnum.MEDIUM, RiskLevelEnum.LOW]:
            level_events = [
                r for r in result.escalated_risks
                if r.escalated_risk == level
            ]
            if not level_events:
                continue

            level_emoji = {
                RiskLevelEnum.CRITICAL: "🔴",
                RiskLevelEnum.HIGH: "🟠",
                RiskLevelEnum.MEDIUM: "🟡",
                RiskLevelEnum.LOW: "🟢",
            }
            lines.append(
                f"\n  {level_emoji.get(level, '')} {level.value} "
                f"({len(level_events)} eventos):"
            )

            for esc in level_events:
                evt = event_map.get(esc.event_id)
                name = evt.name if evt else esc.event_id
                escalation = ""
                if esc.was_escalated:
                    escalation = (
                        f" [↑ escalado desde {esc.original_risk.value}]"
                    )
                coord_info = ""
                if esc.coordinated_with:
                    partners = ", ".join(esc.coordinated_with)
                    coord_info = f" (coordinado con: {partners})"

                lines.append(
                    f"    • {name} ({esc.event_id}){escalation}{coord_info}"
                )

        # ── 4. Coordinaciones detectadas ───────────────────
        lines.append("")
        lines.append("  4. COORDINACIONES DETECTADAS")
        lines.append("  " + "─" * 40)

        coordinated = [c for c in result.coordinations if c.is_coordinated]
        if not coordinated:
            lines.append("  No se detectaron coordinaciones.")
        else:
            for coord in coordinated:
                lines.append(f"  • {coord.description}")

        # ── 5. Clusters temporales ─────────────────────────
        lines.append("")
        lines.append("  5. CLUSTERS TEMPORALES (CADENAS DE ATAQUE)")
        lines.append("  " + "─" * 40)

        real_clusters = [c for c in result.temporal_clusters
                         if c.cluster_id >= 0]
        if not real_clusters:
            lines.append("  No se detectaron cadenas de ataque.")
        else:
            for cluster in real_clusters:
                lines.append(
                    f"  • Cluster {cluster.cluster_id}: "
                    f"{len(cluster.event_ids)} eventos, "
                    f"span={cluster.span_minutes:.0f} min "
                    f"({cluster.start_time} — {cluster.end_time})"
                )
                for eid in cluster.event_ids:
                    evt = event_map.get(eid)
                    name = evt.name if evt else eid
                    timestamp = evt.start_time if evt else "?"
                    lines.append(f"      - {name} ({eid}) [{timestamp}]")

        # ── 6. Predicciones ────────────────────────────────
        lines.append("")
        lines.append("  6. INTELIGENCIA ANTICIPATIVA")
        lines.append("  " + "─" * 40)

        if not result.predictions:
            lines.append("  Sin predicciones.")
        else:
            for pred in result.predictions:
                conf_marker = {
                    "HIGH": "⚠️ ",
                    "MEDIUM": "⚡ ",
                    "LOW": "ℹ️  ",
                }
                marker = conf_marker.get(pred.confidence.value, "")
                lines.append(
                    f"  {marker}[{pred.confidence.value}] {pred.description}"
                )
                lines.append(f"    Razón: {pred.reasoning}")

        # ── Cierre ─────────────────────────────────────────
        lines.append("")
        lines.append(sep)
        lines.append("  FIN DEL INFORME")
        lines.append(sep)

        return "\n".join(lines)

    @staticmethod
    def generate_json_summary(result: AnalysisResult) -> dict:
        """
        Genera un resumen JSON del análisis.

        Solo incluye los datos más relevantes (no todos los
        resultados intermedios) para facilitar la integración.
        """
        impact = result.mission_impact

        # Resumen de eventos por riesgo
        risk_summary = {}
        for esc in result.escalated_risks:
            level = esc.escalated_risk.value
            risk_summary[level] = risk_summary.get(level, 0) + 1

        # Resumen de coordinaciones
        coordinated = [c for c in result.coordinations if c.is_coordinated]

        return {
            "scenario_id": result.scenario_id,
            "timestamp": result.timestamp,
            "mission": {
                "id": impact.mission_id,
                "name": result.scenario.mission.name,
                "status": impact.mission_status.value,
                "threat_score": impact.mission_threat_score,
                "multi_domain_attack": impact.multi_domain_attack,
                "compromised_domains": [
                    d.value for d in impact.compromised_domains
                ],
                "compromised_assets": impact.compromised_assets,
            },
            "events": {
                "total": len(result.scenario.events),
                "by_risk_level": risk_summary,
            },
            "coordination": {
                "total_pairs": len(coordinated),
                "cross_domain_pairs": sum(
                    1 for c in coordinated if c.is_cross_domain
                ),
            },
            "temporal_clusters": len(
                [c for c in result.temporal_clusters if c.cluster_id >= 0]
            ),
            "predictions": [
                {
                    "type": p.prediction_type.value,
                    "confidence": p.confidence.value,
                    "description": p.description,
                }
                for p in result.predictions
            ],
            "reasoning": impact.reasoning,
        }

    @staticmethod
    def save_report(
        result: AnalysisResult,
        output_path: Union[str, Path],
        fmt: str = "text",
    ):
        """
        Guarda el informe en un fichero.

        Parameters
        ----------
        result : AnalysisResult
            Resultado del análisis.
        output_path : str | Path
            Ruta del fichero de salida.
        fmt : str
            Formato: "text" o "json".
        """
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        if fmt == "json":
            summary = ReportGenerator.generate_json_summary(result)
            with open(path, "w", encoding="utf-8") as f:
                json.dump(summary, f, indent=2, ensure_ascii=False)
        else:
            report = ReportGenerator.generate_text_report(result)
            with open(path, "w", encoding="utf-8") as f:
                f.write(report)
