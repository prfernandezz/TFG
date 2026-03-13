"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 8: Orquestador principal y generación de informes
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_orchestrator.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
import json
from pathlib import Path

from src.models import (
    ScenarioData, MissionData, AssetData, NarrativeData, EventData,
    EventTypeEnum, ThreatDomainEnum, RiskLevelEnum, MissionStatusEnum,
)
from src.engine.orchestrator import (
    HybridThreatAnalyzer,
    AnalysisResult,
    ReportGenerator,
)
from src.engine.temporal_engine import TemporalConfig
from src.engine.coordination_detector import CoordinationConfig
from src.engine.mission_impact import MissionImpactConfig


# ════════════════════════════════════════════════════════════════
# FIXTURES
# ════════════════════════════════════════════════════════════════

DAY = "2025-06-15T"


@pytest.fixture
def sample_scenario():
    """Escenario de test con eventos cross-dominio."""
    return ScenarioData(
        scenario_id="TEST-ORCH",
        description="Orchestrator test",
        mission=MissionData(
            mission_id="m1",
            name="Test Mission",
            assets=[
                AssetData("web", "Web", "InformationSystem",
                          ThreatDomainEnum.CYBER, True, 4, "m1"),
                AssetData("satellite", "Satélite", "CommunicationSystem",
                          ThreatDomainEnum.CYBER, True, 5, "m1"),
                AssetData("opinion", "Opinión", "PublicOpinion",
                          ThreatDomainEnum.INFO_COGNITIVE, True, 5, "m1"),
                AssetData("credibility", "Credibilidad", "InstitutionalCredibility",
                          ThreatDomainEnum.INFO_COGNITIVE, True, 4, "m1"),
            ],
            narratives=[
                NarrativeData("narr_01", "Narrativa de manipulación"),
            ],
        ),
        events=[
            EventData("evt_ddos", "DDoS contra web", EventTypeEnum.DDOS,
                      f"{DAY}09:50:00", f"{DAY}10:30:00",
                      target_asset_ids=["web"]),
            EventData("evt_phish", "Phishing a oficiales", EventTypeEnum.PHISHING,
                      f"{DAY}10:00:00", f"{DAY}10:00:00",
                      target_asset_ids=["satellite"]),
            EventData("evt_fn", "Noticia falsa", EventTypeEnum.FAKE_NEWS,
                      f"{DAY}10:10:00", f"{DAY}10:10:00",
                      target_asset_ids=["opinion"],
                      narrative_ids=["narr_01"]),
            EventData("evt_deep", "Deepfake portavoz", EventTypeEnum.DEEPFAKE,
                      f"{DAY}10:10:00", f"{DAY}10:10:00",
                      target_asset_ids=["credibility"],
                      narrative_ids=["narr_01"]),
        ],
    )


@pytest.fixture
def analyzer():
    return HybridThreatAnalyzer()


# ════════════════════════════════════════════════════════════════
# TESTS: PIPELINE COMPLETA
# ════════════════════════════════════════════════════════════════

class TestPipelineExecution:

    def test_analyze_returns_result(self, analyzer, sample_scenario):
        """analyze() debe devolver un AnalysisResult."""
        result = analyzer.analyze(sample_scenario)
        assert isinstance(result, AnalysisResult)
        assert result.scenario_id == "TEST-ORCH"

    def test_all_blocks_executed(self, analyzer, sample_scenario):
        """Todos los bloques deben producir resultados."""
        result = analyzer.analyze(sample_scenario)

        # Bloque 1b: temporales
        assert len(result.allen_relations) > 0
        assert isinstance(result.sliding_windows, list)
        assert isinstance(result.temporal_clusters, list)

        # Bloque 2: contexto
        assert isinstance(result.shared_contexts, list)

        # Bloque 3: riesgo individual
        assert len(result.risk_assessments) == 4

        # Bloque 4: coordinación
        assert isinstance(result.coordinations, list)

        # Bloque 5: escalado
        assert len(result.escalated_risks) == 4

        # Bloque 6: impacto
        assert result.mission_impact is not None
        assert result.mission_impact.mission_status in MissionStatusEnum

        # Bloque 7: predicciones
        assert isinstance(result.predictions, list)

    def test_allen_pairs_count(self, analyzer, sample_scenario):
        """4 eventos → 4*3/2 = 6 pares Allen."""
        result = analyzer.analyze(sample_scenario)
        assert len(result.allen_relations) == 6

    def test_timestamp_present(self, analyzer, sample_scenario):
        result = analyzer.analyze(sample_scenario)
        assert len(result.timestamp) > 0

    def test_cross_domain_detected(self, analyzer, sample_scenario):
        """DDoS(CYBER) + FakeNews(INFO) deben detectarse como cross-dominio."""
        result = analyzer.analyze(sample_scenario)
        cross = [c for c in result.coordinations
                 if c.is_coordinated and c.is_cross_domain]
        assert len(cross) >= 1

    def test_mission_at_least_degraded(self, analyzer, sample_scenario):
        """Con 4 eventos coordinados cross-dominio, al menos DEGRADED."""
        result = analyzer.analyze(sample_scenario)
        assert result.mission_impact.mission_status in (
            MissionStatusEnum.DEGRADED, MissionStatusEnum.CRITICAL
        )

    def test_predictions_generated(self, analyzer, sample_scenario):
        """Debe haber al menos 1 predicción."""
        result = analyzer.analyze(sample_scenario)
        assert len(result.predictions) >= 1


class TestPipelineWithJSON:

    def test_analyze_from_json_file(self, analyzer):
        """Debe funcionar directamente con un fichero JSON."""
        path = Path(__file__).parent.parent / "data" / "scenario_electoral.json"
        if not path.exists():
            pytest.skip("scenario_electoral.json no encontrado")
        result = analyzer.analyze(str(path))
        assert result.scenario_id == "SCEN-001"
        assert len(result.risk_assessments) == 8

    def test_analyze_from_dict(self, analyzer):
        """Debe funcionar con un diccionario."""
        data = {
            "scenario_id": "DICT-TEST",
            "description": "Test from dict",
            "mission": {
                "mission_id": "m1",
                "name": "M",
                "assets": [
                    {"asset_id": "web", "name": "Web", "asset_type": "InformationSystem",
                     "domain": "CYBER", "is_critical": True, "criticality_score": 4,
                     "mission_id": "m1"},
                ],
            },
            "events": [
                {"event_id": "e1", "name": "DDoS", "event_type": "DDoSAttack",
                 "start_time": "2025-06-15T10:00:00", "end_time": "2025-06-15T10:30:00",
                 "target_asset_ids": ["web"]},
            ],
        }
        result = analyzer.analyze(data)
        assert result.scenario_id == "DICT-TEST"
        assert len(result.risk_assessments) == 1


class TestEdgeCases:

    def test_empty_events(self, analyzer):
        """Escenario sin eventos debe ser NOMINAL."""
        scenario = ScenarioData(
            scenario_id="EMPTY",
            description="Empty",
            mission=MissionData("m1", "M"),
        )
        result = analyzer.analyze(scenario)
        assert result.mission_impact.mission_status == MissionStatusEnum.NOMINAL
        assert len(result.risk_assessments) == 0

    def test_single_event(self, analyzer):
        """Un solo evento debe procesarse sin errores."""
        scenario = ScenarioData(
            scenario_id="SINGLE",
            description="Single",
            mission=MissionData(
                "m1", "M",
                assets=[AssetData("web", "Web", "InformationSystem",
                                  ThreatDomainEnum.CYBER, True, 4, "m1")],
            ),
            events=[
                EventData("e1", "DDoS", EventTypeEnum.DDOS,
                          f"{DAY}10:00:00", f"{DAY}10:30:00",
                          target_asset_ids=["web"]),
            ],
        )
        result = analyzer.analyze(scenario)
        assert len(result.risk_assessments) == 1
        assert len(result.allen_relations) == 0  # Solo 1 evento, 0 pares

    def test_custom_configs(self, sample_scenario):
        """Debe aceptar configuraciones personalizadas."""
        analyzer = HybridThreatAnalyzer(
            temporal_config=TemporalConfig(sliding_window_minutes=30),
            coordination_config=CoordinationConfig(coordination_window_minutes=30),
            mission_config=MissionImpactConfig(critical_window_hours=2.0),
        )
        result = analyzer.analyze(sample_scenario)
        assert isinstance(result, AnalysisResult)


# ════════════════════════════════════════════════════════════════
# TESTS: GENERACIÓN DE INFORMES
# ════════════════════════════════════════════════════════════════

class TestReportGenerator:

    @pytest.fixture
    def result(self, analyzer, sample_scenario):
        return analyzer.analyze(sample_scenario)

    def test_text_report_not_empty(self, result):
        report = ReportGenerator.generate_text_report(result)
        assert len(report) > 100
        assert "INFORME" in report
        assert result.scenario_id in report

    def test_text_report_contains_mission_status(self, result):
        report = ReportGenerator.generate_text_report(result)
        assert result.mission_impact.mission_status.value in report

    def test_text_report_contains_sections(self, result):
        """El informe debe tener las 6 secciones principales."""
        report = ReportGenerator.generate_text_report(result)
        assert "RESUMEN EJECUTIVO" in report
        assert "RAZONAMIENTO" in report
        assert "EVENTOS POR NIVEL" in report
        assert "COORDINACIONES" in report
        assert "CLUSTERS" in report
        assert "ANTICIPATIVA" in report

    def test_json_summary_structure(self, result):
        summary = ReportGenerator.generate_json_summary(result)
        assert "scenario_id" in summary
        assert "mission" in summary
        assert "events" in summary
        assert "coordination" in summary
        assert "predictions" in summary

    def test_json_summary_mission_status(self, result):
        summary = ReportGenerator.generate_json_summary(result)
        assert summary["mission"]["status"] in [s.value for s in MissionStatusEnum]

    def test_json_is_serializable(self, result):
        """El JSON debe ser serializable (no contener objetos Python)."""
        summary = ReportGenerator.generate_json_summary(result)
        json_str = json.dumps(summary, ensure_ascii=False)
        assert len(json_str) > 0
        # Verificar que se puede parsear de vuelta
        parsed = json.loads(json_str)
        assert parsed["scenario_id"] == result.scenario_id

    def test_save_text_report(self, result, tmp_path):
        path = tmp_path / "report.txt"
        ReportGenerator.save_report(result, str(path), fmt="text")
        assert path.exists()
        content = path.read_text(encoding="utf-8")
        assert "INFORME" in content

    def test_save_json_report(self, result, tmp_path):
        path = tmp_path / "report.json"
        ReportGenerator.save_report(result, str(path), fmt="json")
        assert path.exists()
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["scenario_id"] == result.scenario_id


class TestFullElectoralScenario:
    """Test de integración completo con el escenario electoral."""

    def test_electoral_full_pipeline(self):
        path = Path(__file__).parent.parent / "data" / "scenario_electoral.json"
        if not path.exists():
            pytest.skip("scenario_electoral.json no encontrado")

        analyzer = HybridThreatAnalyzer()
        result = analyzer.analyze(str(path))

        # Verificaciones básicas
        assert result.scenario_id == "SCEN-001"
        assert len(result.scenario.events) == 8
        assert len(result.risk_assessments) == 8

        # Debe haber coordinación cross-dominio
        cross = [c for c in result.coordinations
                 if c.is_coordinated and c.is_cross_domain]
        assert len(cross) >= 1

        # La misión debe estar al menos DEGRADED
        assert result.mission_impact.mission_status in (
            MissionStatusEnum.DEGRADED, MissionStatusEnum.CRITICAL
        )

        # Debe haber predicciones
        assert len(result.predictions) >= 1

        # El informe debe generarse sin error
        report = ReportGenerator.generate_text_report(result)
        assert len(report) > 500
