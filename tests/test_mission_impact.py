"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 7: Evaluación de impacto en misión e inteligencia anticipativa
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_mission_impact.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
from src.models import (
    EventData, EventTypeEnum, ScenarioData, MissionData,
    AssetData, NarrativeData, ThreatDomainEnum, RiskLevelEnum,
    MissionStatusEnum,
)
from src.engine.coordination_detector import (
    CoordinationResult, CoordinationReason, EscalatedRisk,
)
from src.engine.mission_impact import (
    MissionImpactAssessor,
    MissionImpactConfig,
    MissionImpactResult,
    PredictiveAnalyzer,
    Prediction,
    PredictionType,
    ConfidenceLevel,
)


# ════════════════════════════════════════════════════════════════
# HELPERS
# ════════════════════════════════════════════════════════════════

DAY = "2025-06-15T"


def _evt(eid, etype, start, end=None, targets=None):
    return EventData(
        event_id=eid, name=eid,
        event_type=EventTypeEnum(etype),
        start_time=start, end_time=end or start,
        target_asset_ids=targets or [],
    )


def _esc_risk(event_id, level):
    """Crea un EscalatedRisk mínimo."""
    return EscalatedRisk(
        event_id=event_id,
        original_risk=level,
        escalated_risk=level,
    )


def _coord(a_id, b_id, is_cross=False, reasons=None):
    """Crea un CoordinationResult mínimo."""
    return CoordinationResult(
        event_a_id=a_id, event_b_id=b_id,
        is_coordinated=True,
        reasons=reasons or [CoordinationReason.TEMPORAL_PROXIMITY],
        coordination_score=0.8,
        is_cross_domain=is_cross,
    )


@pytest.fixture
def scenario():
    return ScenarioData(
        scenario_id="TEST",
        description="Test",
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
                NarrativeData("narr_01", "Narrativa test"),
            ],
        ),
    )


@pytest.fixture
def assessor():
    return MissionImpactAssessor(MissionImpactConfig())


@pytest.fixture
def predictor():
    return PredictiveAnalyzer(MissionImpactConfig())


# ════════════════════════════════════════════════════════════════
# TESTS: IMPACTO EN MISIÓN (Bloque 6)
# ════════════════════════════════════════════════════════════════

class TestMissionImpactCritical:

    def test_multi_domain_within_window_is_critical(self, scenario, assessor):
        """
        ≥2 dominios distintos con eventos CRITICAL dentro de 4h → CRITICAL.
        DDoS (CYBER, 09:50) + FakeNews (INFO, 10:10) = 20 min gap.
        """
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}09:50:00",
                 f"{DAY}10:30:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}10:10:00",
                 targets=["opinion"]),
        ]
        risks = [
            _esc_risk("ddos", RiskLevelEnum.CRITICAL),
            _esc_risk("fn", RiskLevelEnum.CRITICAL),
        ]
        coords = [_coord("ddos", "fn", is_cross=True)]

        result = assessor.assess(scenario, events, risks, coords)
        assert result.mission_status == MissionStatusEnum.CRITICAL
        assert result.multi_domain_attack is True
        assert ThreatDomainEnum.CYBER in result.compromised_domains
        assert ThreatDomainEnum.INFO_COGNITIVE in result.compromised_domains

    def test_multi_domain_outside_window_not_critical(self, scenario):
        """
        ≥2 dominios pero > 4h gap → no CRITICAL (puede ser DEGRADED).
        """
        config = MissionImpactConfig(critical_window_hours=4.0)
        assessor = MissionImpactAssessor(config)

        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}06:00:00",
                 f"{DAY}06:30:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}14:00:00",
                 targets=["opinion"]),
        ]
        risks = [
            _esc_risk("ddos", RiskLevelEnum.CRITICAL),
            _esc_risk("fn", RiskLevelEnum.CRITICAL),
        ]
        coords = [_coord("ddos", "fn", is_cross=True)]

        result = assessor.assess(scenario, events, risks, coords)
        assert result.multi_domain_attack is False
        assert result.mission_status != MissionStatusEnum.CRITICAL

    def test_single_domain_not_critical(self, scenario, assessor):
        """Un solo dominio comprometido → no CRITICAL."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("phish", "PhishingAttack", f"{DAY}10:05:00",
                 targets=["satellite"]),
        ]
        risks = [
            _esc_risk("ddos", RiskLevelEnum.CRITICAL),
            _esc_risk("phish", RiskLevelEnum.CRITICAL),
        ]
        coords = [_coord("ddos", "phish")]

        result = assessor.assess(scenario, events, risks, coords)
        # Ambos son CYBER → solo 1 dominio
        assert result.mission_status != MissionStatusEnum.CRITICAL
        assert result.multi_domain_attack is False


class TestMissionImpactDegraded:

    def test_multiple_high_events_degraded(self, scenario, assessor):
        """≥2 eventos HIGH → DEGRADED."""
        events = [
            _evt("e1", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("e2", "PhishingAttack", f"{DAY}10:05:00",
                 targets=["satellite"]),
        ]
        risks = [
            _esc_risk("e1", RiskLevelEnum.HIGH),
            _esc_risk("e2", RiskLevelEnum.HIGH),
        ]

        result = assessor.assess(scenario, events, risks, [])
        assert result.mission_status in (
            MissionStatusEnum.DEGRADED, MissionStatusEnum.CRITICAL
        )

    def test_cross_domain_coordination_degraded(self, scenario, assessor):
        """Coordinación cross-dominio → al menos DEGRADED."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}10:10:00", targets=["opinion"]),
        ]
        risks = [
            _esc_risk("ddos", RiskLevelEnum.HIGH),
            _esc_risk("fn", RiskLevelEnum.HIGH),
        ]
        coords = [_coord("ddos", "fn", is_cross=True)]

        result = assessor.assess(scenario, events, risks, coords)
        assert result.mission_status in (
            MissionStatusEnum.DEGRADED, MissionStatusEnum.CRITICAL
        )


class TestMissionImpactNominal:

    def test_low_risk_events_nominal(self, scenario, assessor):
        """Solo eventos LOW → NOMINAL."""
        events = [
            _evt("e1", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
        ]
        risks = [_esc_risk("e1", RiskLevelEnum.LOW)]

        result = assessor.assess(scenario, events, risks, [])
        assert result.mission_status == MissionStatusEnum.NOMINAL

    def test_no_events_nominal(self, scenario, assessor):
        """Sin eventos → NOMINAL."""
        result = assessor.assess(scenario, [], [], [])
        assert result.mission_status == MissionStatusEnum.NOMINAL

    def test_single_high_event_nominal(self, scenario, assessor):
        """Un solo HIGH sin coordinación → NOMINAL (threshold=2)."""
        events = [
            _evt("e1", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
        ]
        risks = [_esc_risk("e1", RiskLevelEnum.HIGH)]

        result = assessor.assess(scenario, events, risks, [])
        assert result.mission_status == MissionStatusEnum.NOMINAL


class TestMissionImpactDetails:

    def test_threat_score_range(self, scenario, assessor):
        """Threat score debe estar en [0.0, 1.0]."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}10:10:00", targets=["opinion"]),
        ]
        risks = [
            _esc_risk("ddos", RiskLevelEnum.CRITICAL),
            _esc_risk("fn", RiskLevelEnum.CRITICAL),
        ]
        coords = [_coord("ddos", "fn", is_cross=True)]

        result = assessor.assess(scenario, events, risks, coords)
        assert 0.0 <= result.mission_threat_score <= 1.0

    def test_compromised_assets_tracked(self, scenario, assessor):
        """Los activos críticos atacados deben registrarse."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
        ]
        risks = [_esc_risk("ddos", RiskLevelEnum.CRITICAL)]

        result = assessor.assess(scenario, events, risks, [])
        assert "web" in result.compromised_assets

    def test_reasoning_not_empty(self, scenario, assessor):
        """El razonamiento debe tener al menos una entrada."""
        events = [_evt("e1", "DDoSAttack", f"{DAY}10:00:00")]
        risks = [_esc_risk("e1", RiskLevelEnum.HIGH)]

        result = assessor.assess(scenario, events, risks, [])
        assert len(result.reasoning) > 0

    def test_critical_events_listed(self, scenario, assessor):
        """Los eventos que causan el estado deben listarse."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}10:10:00", targets=["opinion"]),
        ]
        risks = [
            _esc_risk("ddos", RiskLevelEnum.CRITICAL),
            _esc_risk("fn", RiskLevelEnum.CRITICAL),
        ]

        result = assessor.assess(scenario, events, risks, [])
        assert "ddos" in result.critical_events
        assert "fn" in result.critical_events


# ════════════════════════════════════════════════════════════════
# TESTS: INTELIGENCIA ANTICIPATIVA (Bloque 7)
# ════════════════════════════════════════════════════════════════

class TestVulnerabilityWindowPrediction:

    def test_predicts_window_after_coordinated_events(
        self, scenario, predictor
    ):
        """Con ≥2 coordinaciones, debe predecir ventana de vulnerabilidad."""
        events = [
            _evt("e1", "DDoSAttack", f"{DAY}09:50:00", f"{DAY}10:30:00"),
            _evt("e2", "FakeNews", f"{DAY}10:10:00"),
            _evt("e3", "PhishingAttack", f"{DAY}10:15:00"),
        ]
        coords = [
            _coord("e1", "e2", is_cross=True),
            _coord("e1", "e3"),
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.DEGRADED,
            mission_threat_score=0.5,
        )

        preds = predictor.analyze(scenario, events, [], coords, impact)
        window_preds = [p for p in preds
                        if p.prediction_type == PredictionType.VULNERABILITY_WINDOW]
        assert len(window_preds) >= 1

    def test_no_window_without_coordination(self, scenario, predictor):
        """Sin coordinaciones, no se predice ventana."""
        events = [_evt("e1", "DDoSAttack", f"{DAY}10:00:00")]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.NOMINAL,
            mission_threat_score=0.1,
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        window_preds = [p for p in preds
                        if p.prediction_type == PredictionType.VULNERABILITY_WINDOW]
        assert len(window_preds) == 0


class TestDomainAtRiskPrediction:

    def test_predicts_unattacked_domain(self, scenario, predictor):
        """Con 2 dominios atacados, debe predecir el tercero."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00"),  # CYBER
            _evt("fn", "FakeNews", f"{DAY}10:10:00"),        # INFO
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.DEGRADED,
            mission_threat_score=0.5,
            compromised_domains={ThreatDomainEnum.CYBER,
                                 ThreatDomainEnum.INFO_COGNITIVE},
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        domain_preds = [p for p in preds
                        if p.prediction_type == PredictionType.DOMAIN_AT_RISK]
        assert len(domain_preds) >= 1
        assert any("PHYSICAL" in p.description for p in domain_preds)

    def test_no_prediction_if_all_domains_attacked(self, scenario, predictor):
        """Con los 3 dominios atacados, no hay predicción de dominio."""
        events = [
            _evt("e1", "DDoSAttack", f"{DAY}10:00:00"),
            _evt("e2", "FakeNews", f"{DAY}10:10:00"),
            _evt("e3", "Sabotage", f"{DAY}10:20:00"),
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.CRITICAL,
            mission_threat_score=0.9,
            compromised_domains={ThreatDomainEnum.CYBER,
                                 ThreatDomainEnum.INFO_COGNITIVE,
                                 ThreatDomainEnum.PHYSICAL},
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        domain_preds = [p for p in preds
                        if p.prediction_type == PredictionType.DOMAIN_AT_RISK]
        assert len(domain_preds) == 0


class TestAssetAtRiskPrediction:

    def test_predicts_unattacked_critical_assets(self, scenario, predictor):
        """Activos críticos no atacados deben aparecer como en riesgo."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.NOMINAL,
            mission_threat_score=0.2,
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        asset_preds = [p for p in preds
                       if p.prediction_type == PredictionType.ASSET_AT_RISK]
        # satellite, opinion, credibility no atacados → 3 predicciones
        assert len(asset_preds) >= 2
        predicted_assets = [p.details["asset_id"] for p in asset_preds]
        assert "satellite" in predicted_assets

    def test_no_prediction_if_all_attacked(self, scenario, predictor):
        """Si todos los activos están atacados, sin predicciones de activo."""
        events = [
            _evt("e1", "DDoSAttack", f"{DAY}10:00:00",
                 targets=["web", "satellite"]),
            _evt("e2", "FakeNews", f"{DAY}10:10:00",
                 targets=["opinion", "credibility"]),
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.DEGRADED,
            mission_threat_score=0.5,
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        asset_preds = [p for p in preds
                       if p.prediction_type == PredictionType.ASSET_AT_RISK]
        assert len(asset_preds) == 0


class TestEscalationPrediction:

    def test_info_only_predicts_cyber(self, scenario, predictor):
        """Solo eventos INFO → predice ataque ciber."""
        events = [
            _evt("e1", "DisinformationCampaign", "2025-06-12T00:00:00",
                 "2025-06-12T12:00:00"),
            _evt("e2", "BotAmplification", "2025-06-12T08:00:00",
                 "2025-06-12T12:00:00"),
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.NOMINAL,
            mission_threat_score=0.2,
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        esc_preds = [p for p in preds
                     if p.prediction_type == PredictionType.EXPECTED_ESCALATION]
        assert any("ciber" in p.description.lower() for p in esc_preds)

    def test_cyber_info_cross_predicts_physical(self, scenario, predictor):
        """CIBER+INFO coordinados → predice escalada física."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00"),
            _evt("fn", "FakeNews", f"{DAY}10:10:00"),
        ]
        coords = [_coord("ddos", "fn", is_cross=True)]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.DEGRADED,
            mission_threat_score=0.6,
            compromised_domains={ThreatDomainEnum.CYBER,
                                 ThreatDomainEnum.INFO_COGNITIVE},
        )

        preds = predictor.analyze(scenario, events, [], coords, impact)
        esc_preds = [p for p in preds
                     if p.prediction_type == PredictionType.EXPECTED_ESCALATION]
        assert any("físico" in p.description.lower() for p in esc_preds)

    def test_critical_mission_predicts_intensification(
        self, scenario, predictor
    ):
        """Misión CRITICAL → predice intensificación."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00"),
            _evt("fn", "FakeNews", f"{DAY}10:10:00"),
        ]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.CRITICAL,
            mission_threat_score=0.9,
            multi_domain_attack=True,
        )

        preds = predictor.analyze(scenario, events, [], [], impact)
        esc_preds = [p for p in preds
                     if p.prediction_type == PredictionType.EXPECTED_ESCALATION]
        assert any("intensificación" in p.description.lower()
                    for p in esc_preds)


class TestPredictionDetails:

    def test_predictions_sorted_by_confidence(self, scenario, predictor):
        """Las predicciones deben estar ordenadas por confianza."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}10:10:00", targets=["opinion"]),
        ]
        coords = [_coord("ddos", "fn", is_cross=True), _coord("ddos", "fn")]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.CRITICAL,
            mission_threat_score=0.9,
            compromised_domains={ThreatDomainEnum.CYBER,
                                 ThreatDomainEnum.INFO_COGNITIVE},
            multi_domain_attack=True,
        )

        preds = predictor.analyze(scenario, events, [], coords, impact)
        conf_values = {
            ConfidenceLevel.HIGH: 3,
            ConfidenceLevel.MEDIUM: 2,
            ConfidenceLevel.LOW: 1,
        }
        conf_list = [conf_values[p.confidence] for p in preds]
        assert conf_list == sorted(conf_list, reverse=True)

    def test_prediction_has_reasoning(self, scenario, predictor):
        """Cada predicción debe tener razonamiento."""
        events = [
            _evt("ddos", "DDoSAttack", f"{DAY}10:00:00", targets=["web"]),
            _evt("fn", "FakeNews", f"{DAY}10:10:00", targets=["opinion"]),
        ]
        coords = [_coord("ddos", "fn", is_cross=True), _coord("ddos", "fn")]
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.DEGRADED,
            mission_threat_score=0.5,
            compromised_domains={ThreatDomainEnum.CYBER,
                                 ThreatDomainEnum.INFO_COGNITIVE},
        )

        preds = predictor.analyze(scenario, events, [], coords, impact)
        for p in preds:
            assert len(p.reasoning) > 0

    def test_empty_scenario_no_crash(self, scenario, predictor):
        """Escenario vacío no debe fallar."""
        impact = MissionImpactResult(
            mission_id="m1",
            mission_status=MissionStatusEnum.NOMINAL,
            mission_threat_score=0.0,
        )
        preds = predictor.analyze(scenario, [], [], [], impact)
        assert isinstance(preds, list)
