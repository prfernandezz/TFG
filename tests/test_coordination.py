"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 6: Detector de coordinación y escalado de riesgo
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_coordination.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
from src.models import (
    EventData, EventTypeEnum, ScenarioData, MissionData,
    AssetData, NarrativeData, ThreatDomainEnum, RiskLevelEnum,
)
from src.engine.temporal_engine import (
    AllenRelation, AllenClassifier, TemporalConfig, TemporalRelationResult,
)
from src.engine.context_detector import (
    ContextType, SharedContextDetector,
)
from src.engine.risk_assessor import RiskAssessment, RiskAssessor
from src.engine.coordination_detector import (
    CoordinationReason,
    CoordinationResult,
    CoordinationDetector,
    CoordinationConfig,
    RiskEscalator,
    EscalatedRisk,
)


# ════════════════════════════════════════════════════════════════
# FIXTURES
# ════════════════════════════════════════════════════════════════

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
def classifier():
    return AllenClassifier(TemporalConfig())


@pytest.fixture
def detector():
    return CoordinationDetector(CoordinationConfig())


@pytest.fixture
def escalator():
    return RiskEscalator()


DAY = "2025-06-15T"


def _evt(eid, name, etype, start, end=None, targets=None,
         narratives=None, op_label=None):
    return EventData(
        event_id=eid, name=name,
        event_type=EventTypeEnum(etype),
        start_time=start,
        end_time=end or start,
        target_asset_ids=targets or [],
        narrative_ids=narratives or [],
        operation_label=op_label,
    )


def _make_risk(event_id, level):
    """
    Crea un RiskAssessment mínimo para tests de escalado.
    Campos adaptados al dataclass real del usuario.
    """
    return RiskAssessment(
        event_id=event_id,
        event_name=event_id,
        event_type=EventTypeEnum.DDOS,
        domain=ThreatDomainEnum.CYBER,
        base_severity=5.0,
        criticality_factor=1.0,
        severity_score=5.0,
        risk_level=level,
        targeted_assets=[],
        max_asset_criticality=3,
        reasoning="test",
    )


# ════════════════════════════════════════════════════════════════
# TESTS: DETECCIÓN DE COORDINACIÓN (Bloque 4)
# ════════════════════════════════════════════════════════════════

class TestCoordinationDetection:

    def test_temporal_proximity_with_shared_context(
        self, scenario, classifier, detector
    ):
        """
        Dos eventos < 1h con contexto compartido → coordinados.
        DDoS y FakeNews ambos afectan a la misma misión, a 20 min.
        """
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00", targets=["web"])
        fakenews = _evt("fn", "FakeNews", "FakeNews",
                        f"{DAY}10:10:00", targets=["opinion"],
                        narratives=["narr_01"])

        events = [ddos, fakenews]
        temporal = classifier.classify_all_pairs(events)
        ctx_detector = SharedContextDetector(scenario)
        context = ctx_detector.analyze_all_pairs(events)

        results = detector.detect_coordination(events, temporal, context)
        coordinated = [r for r in results if r.is_coordinated]
        assert len(coordinated) >= 1
        pair = coordinated[0]
        assert CoordinationReason.TEMPORAL_PROXIMITY in pair.reasons

    def test_no_coordination_without_context(self, classifier, detector):
        """
        Dos eventos ciber < 1h sin contexto compartido →
        no coordinados por proximidad temporal.
        """
        a = _evt("a", "Evt A", "DDoSAttack",
                  f"{DAY}10:00:00", targets=[])
        b = _evt("b", "Evt B", "PhishingAttack",
                  f"{DAY}10:05:00", targets=[])

        events = [a, b]
        temporal = classifier.classify_all_pairs(events)
        empty_ctx = []

        results = detector.detect_coordination(events, temporal, empty_ctx)
        proximity_reasons = [
            r for r in results
            if r.is_coordinated and
            CoordinationReason.TEMPORAL_PROXIMITY in r.reasons
        ]
        assert len(proximity_reasons) == 0

    def test_no_coordination_large_gap(
        self, scenario, classifier, detector
    ):
        """
        Dos eventos con contexto compartido pero > 1h gap →
        no coordinados por proximidad temporal.
        """
        a = _evt("a", "DDoS", "DDoSAttack",
                  f"{DAY}08:00:00", f"{DAY}08:10:00", targets=["web"])
        b = _evt("b", "Phishing", "PhishingAttack",
                  f"{DAY}12:00:00", targets=["web"])

        events = [a, b]
        temporal = classifier.classify_all_pairs(events)
        ctx = SharedContextDetector(scenario).analyze_all_pairs(events)

        results = detector.detect_coordination(events, temporal, ctx)
        proximity = [
            r for r in results
            if r.is_coordinated and
            CoordinationReason.TEMPORAL_PROXIMITY in r.reasons
        ]
        assert len(proximity) == 0

    def test_shared_operation_label(self, classifier, detector):
        """Etiqueta de operación compartida → coordinados."""
        a = _evt("a", "DDoS", "DDoSAttack",
                  f"{DAY}10:00:00", targets=[], op_label="OP_01")
        b = _evt("b", "FakeNews", "FakeNews",
                  f"{DAY}10:05:00", targets=[], op_label="OP_01")

        events = [a, b]
        temporal = classifier.classify_all_pairs(events)
        from src.engine.context_detector import SharedContextResult, ContextMatch
        ctx = [SharedContextResult(
            event_a_id="a", event_b_id="b",
            matches=[ContextMatch("a", "b", ContextType.SHARED_OPERATION,
                                  "OP_01", "shared op")]
        )]

        results = detector.detect_coordination(events, temporal, ctx)
        coordinated = [r for r in results if r.is_coordinated]
        assert len(coordinated) >= 1
        assert any(
            CoordinationReason.SHARED_OPERATION_LABEL in r.reasons
            for r in coordinated
        )


class TestCrossDomainPatterns:

    def test_info_before_cyber(self, classifier, detector):
        """
        Desinformación ANTES de ataque ciber → cross-domain INFO→CIBER.
        La campaña termina pocas horas antes del DDoS para estar dentro
        de la ventana cross-domain de 8h.
        """
        campaign = _evt("camp", "Campaña", "DisinformationCampaign",
                        f"{DAY}04:00:00", f"{DAY}06:00:00",
                        targets=["opinion"])
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00",
                     targets=["web"])

        events = [campaign, ddos]
        temporal = classifier.classify_all_pairs(events)

        results = detector.detect_coordination(events, temporal, [])
        cross = [r for r in results if r.is_coordinated and r.is_cross_domain]
        assert len(cross) >= 1
        assert any(
            CoordinationReason.CROSS_DOMAIN_INFO_BEFORE_CYBER in r.reasons
            for r in cross
        )

    def test_cyber_before_info(self, classifier, detector):
        """Ataque ciber ANTES de desinformación → CIBER→INFO."""
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00", targets=["web"])
        fakenews = _evt("fn", "FakeNews", "FakeNews",
                        f"{DAY}12:00:00", targets=["opinion"])

        events = [ddos, fakenews]
        temporal = classifier.classify_all_pairs(events)
        results = detector.detect_coordination(events, temporal, [])
        cross = [r for r in results if r.is_coordinated and r.is_cross_domain]
        assert len(cross) >= 1
        assert any(
            CoordinationReason.CROSS_DOMAIN_CYBER_BEFORE_INFO in r.reasons
            for r in cross
        )

    def test_simultaneous_cross_domain(self, classifier, detector):
        """Ciber e Info simultáneos → cross-domain simultáneo."""
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}10:00:00", f"{DAY}10:30:00", targets=["web"])
        fakenews = _evt("fn", "FakeNews", "FakeNews",
                        f"{DAY}10:10:00", targets=["opinion"])

        events = [ddos, fakenews]
        temporal = classifier.classify_all_pairs(events)
        results = detector.detect_coordination(events, temporal, [])
        cross = [r for r in results if r.is_coordinated]
        assert len(cross) >= 1
        assert any(
            CoordinationReason.CROSS_DOMAIN_SIMULTANEOUS in r.reasons
            for r in cross
        )

    def test_same_domain_no_cross_pattern(self, classifier, detector):
        """Dos eventos del mismo dominio → no cross-domain."""
        a = _evt("a", "DDoS 1", "DDoSAttack",
                  f"{DAY}10:00:00", targets=["web"])
        b = _evt("b", "DDoS 2", "PhishingAttack",
                  f"{DAY}10:05:00", targets=["satellite"])

        events = [a, b]
        temporal = classifier.classify_all_pairs(events)
        results = detector.detect_coordination(events, temporal, [])
        cross = [r for r in results if r.is_coordinated and r.is_cross_domain]
        assert len(cross) == 0

    def test_cross_domain_too_far(self, classifier):
        """Cross-dominio con gap > cross_domain_window → no coordinados."""
        det = CoordinationDetector(CoordinationConfig(
            cross_domain_window_minutes=60
        ))
        campaign = _evt("camp", "Campaña", "DisinformationCampaign",
                        "2025-06-10T00:00:00", "2025-06-10T01:00:00",
                        targets=["opinion"])
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00", targets=["web"])

        events = [campaign, ddos]
        temporal = AllenClassifier().classify_all_pairs(events)
        results = det.detect_coordination(events, temporal, [])
        cross = [r for r in results if r.is_coordinated]
        assert len(cross) == 0


class TestCoordinationScore:

    def test_score_range(self, scenario, classifier, detector):
        """Score debe estar en [0.0, 1.0]."""
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00", targets=["web"])
        fn = _evt("fn", "FakeNews", "FakeNews",
                  f"{DAY}10:10:00", targets=["opinion"])

        events = [ddos, fn]
        temporal = classifier.classify_all_pairs(events)
        ctx = SharedContextDetector(scenario).analyze_all_pairs(events)
        results = detector.detect_coordination(events, temporal, ctx)

        for r in results:
            assert 0.0 <= r.coordination_score <= 1.0

    def test_coordinated_events_have_positive_score(
        self, scenario, classifier, detector
    ):
        """Eventos coordinados deben tener score > 0."""
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00", targets=["web"])
        fn = _evt("fn", "FakeNews", "FakeNews",
                  f"{DAY}10:10:00", targets=["opinion"])

        events = [ddos, fn]
        temporal = classifier.classify_all_pairs(events)
        ctx = SharedContextDetector(scenario).analyze_all_pairs(events)
        results = detector.detect_coordination(events, temporal, ctx)

        for r in results:
            if r.is_coordinated:
                assert r.coordination_score > 0.0

    def test_description_not_empty(self, scenario, classifier, detector):
        """La descripción debe ser informativa."""
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     f"{DAY}09:50:00", f"{DAY}10:30:00", targets=["web"])
        fn = _evt("fn", "FakeNews", "FakeNews",
                  f"{DAY}10:10:00", targets=["opinion"])

        events = [ddos, fn]
        temporal = classifier.classify_all_pairs(events)
        ctx = SharedContextDetector(scenario).analyze_all_pairs(events)
        results = detector.detect_coordination(events, temporal, ctx)

        for r in results:
            if r.is_coordinated:
                assert len(r.description) > 0
                assert "COORDINACIÓN" in r.description


# ════════════════════════════════════════════════════════════════
# TESTS: ESCALADO DE RIESGO (Bloque 5)
# ════════════════════════════════════════════════════════════════

class TestRiskEscalation:

    def test_high_critical_escalation(self, escalator):
        """HIGH + CRITICAL coordinados → ambos CRITICAL."""
        risks = [
            _make_risk("a", RiskLevelEnum.HIGH),
            _make_risk("b", RiskLevelEnum.CRITICAL),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.TEMPORAL_PROXIMITY],
            coordination_score=0.8,
            is_cross_domain=False,
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        assert esc_a.escalated_risk == RiskLevelEnum.CRITICAL
        assert esc_a.was_escalated

    def test_medium_high_escalation(self, escalator):
        """MEDIUM + HIGH coordinados → MEDIUM sube a HIGH."""
        risks = [
            _make_risk("a", RiskLevelEnum.MEDIUM),
            _make_risk("b", RiskLevelEnum.HIGH),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.TEMPORAL_PROXIMITY],
            coordination_score=0.7,
            is_cross_domain=False,
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        assert esc_a.escalated_risk >= RiskLevelEnum.HIGH

    def test_both_high_escalate_to_critical(self, escalator):
        """HIGH + HIGH coordinados → ambos CRITICAL."""
        risks = [
            _make_risk("a", RiskLevelEnum.HIGH),
            _make_risk("b", RiskLevelEnum.HIGH),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.TEMPORAL_PROXIMITY],
            coordination_score=0.8,
            is_cross_domain=False,
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        esc_b = next(r for r in result if r.event_id == "b")
        assert esc_a.escalated_risk == RiskLevelEnum.CRITICAL
        assert esc_b.escalated_risk == RiskLevelEnum.CRITICAL

    def test_cross_domain_extra_escalation(self, escalator):
        """Cross-dominio aplica escalado adicional."""
        risks = [
            _make_risk("a", RiskLevelEnum.MEDIUM),
            _make_risk("b", RiskLevelEnum.MEDIUM),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.CROSS_DOMAIN_SIMULTANEOUS],
            coordination_score=0.9,
            is_cross_domain=True,
            domains_involved={ThreatDomainEnum.CYBER, ThreatDomainEnum.INFO_COGNITIVE},
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        # MEDIUM → HIGH (coordinación) → CRITICAL (cross-dominio)
        assert esc_a.escalated_risk == RiskLevelEnum.CRITICAL
        assert esc_a.was_escalated

    def test_no_coordination_no_escalation(self, escalator):
        """Sin coordinación, riesgo no cambia."""
        risks = [
            _make_risk("a", RiskLevelEnum.HIGH),
            _make_risk("b", RiskLevelEnum.MEDIUM),
        ]
        result = escalator.escalate(risks, [])
        esc_a = next(r for r in result if r.event_id == "a")
        esc_b = next(r for r in result if r.event_id == "b")
        assert esc_a.escalated_risk == RiskLevelEnum.HIGH
        assert esc_b.escalated_risk == RiskLevelEnum.MEDIUM
        assert not esc_a.was_escalated
        assert not esc_b.was_escalated

    def test_critical_stays_critical(self, escalator):
        """CRITICAL no puede subir más allá de CRITICAL."""
        risks = [
            _make_risk("a", RiskLevelEnum.CRITICAL),
            _make_risk("b", RiskLevelEnum.CRITICAL),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.TEMPORAL_PROXIMITY],
            coordination_score=1.0,
            is_cross_domain=True,
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        assert esc_a.escalated_risk == RiskLevelEnum.CRITICAL

    def test_coordinated_with_list(self, escalator):
        """Cada evento escalado debe listar con quién está coordinado."""
        risks = [
            _make_risk("a", RiskLevelEnum.HIGH),
            _make_risk("b", RiskLevelEnum.CRITICAL),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.TEMPORAL_PROXIMITY],
            coordination_score=0.8,
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        assert "b" in esc_a.coordinated_with

    def test_empty_inputs(self, escalator):
        assert escalator.escalate([], []) == []

    def test_escalation_reason_present(self, escalator):
        """El resultado debe incluir la razón del escalado."""
        risks = [
            _make_risk("a", RiskLevelEnum.HIGH),
            _make_risk("b", RiskLevelEnum.HIGH),
        ]
        coord = CoordinationResult(
            event_a_id="a", event_b_id="b",
            is_coordinated=True,
            reasons=[CoordinationReason.TEMPORAL_PROXIMITY],
            coordination_score=0.8,
        )
        result = escalator.escalate(risks, [coord])
        esc_a = next(r for r in result if r.event_id == "a")
        assert len(esc_a.escalation_reasons) > 0
