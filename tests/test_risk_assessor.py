"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 5: Evaluación de riesgo individual
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_risk_assessor.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
from src.models import (
    EventData, EventTypeEnum, ScenarioData, MissionData,
    AssetData, NarrativeData, ThreatDomainEnum, RiskLevelEnum,
)
from src.engine.risk_assessor import (
    BASE_SEVERITY,
    RiskThresholds,
    RiskAssessment,
    RiskAssessor,
)


# ════════════════════════════════════════════════════════════════
# FIXTURES
# ════════════════════════════════════════════════════════════════

@pytest.fixture
def scenario():
    """Escenario de test con activos de distinta criticidad."""
    return ScenarioData(
        scenario_id="TEST",
        description="Test scenario",
        mission=MissionData(
            mission_id="mission_01",
            name="Test Mission",
            assets=[
                AssetData("web", "Web Misión", "InformationSystem",
                          ThreatDomainEnum.CYBER, True, 4, "mission_01"),
                AssetData("satellite", "Satélite", "CommunicationSystem",
                          ThreatDomainEnum.CYBER, True, 5, "mission_01"),
                AssetData("opinion", "Opinión Pública", "PublicOpinion",
                          ThreatDomainEnum.INFO_COGNITIVE, True, 5, "mission_01"),
                AssetData("credibility", "Credibilidad", "InstitutionalCredibility",
                          ThreatDomainEnum.INFO_COGNITIVE, True, 4, "mission_01"),
                AssetData("minor_sys", "Sistema Menor", "InformationSystem",
                          ThreatDomainEnum.CYBER, False, 1, "mission_01"),
            ],
        ),
    )


@pytest.fixture
def assessor(scenario):
    return RiskAssessor(scenario)


def _evt(eid, etype, targets=None, name=""):
    """Fábrica de eventos para tests."""
    return EventData(
        event_id=eid, name=name or eid,
        event_type=EventTypeEnum(etype),
        start_time="2025-06-15T10:00:00",
        end_time="2025-06-15T10:00:00",
        target_asset_ids=targets or [],
    )


# ════════════════════════════════════════════════════════════════
# TESTS: SEVERIDADES BASE
# ════════════════════════════════════════════════════════════════

class TestBaseSeverity:

    def test_all_event_types_have_base_severity(self):
        """Cada tipo de evento debe tener una severidad base definida."""
        for evt_type in EventTypeEnum:
            assert evt_type in BASE_SEVERITY, (
                f"{evt_type} no tiene severidad base"
            )

    def test_severities_in_range(self):
        """Todas las severidades base deben estar en [1.0, 8.0]."""
        for evt_type, sev in BASE_SEVERITY.items():
            assert 1.0 <= sev <= 8.0, (
                f"{evt_type}: severidad {sev} fuera de rango [1, 8]"
            )

    def test_intrusion_higher_than_ddos(self):
        """Una intrusión debe ser más severa que un DDoS."""
        assert BASE_SEVERITY[EventTypeEnum.INTRUSION] > BASE_SEVERITY[EventTypeEnum.DDOS]

    def test_sabotage_is_highest(self):
        """El sabotaje debe tener la severidad base más alta."""
        max_sev = max(BASE_SEVERITY.values())
        assert BASE_SEVERITY[EventTypeEnum.SABOTAGE] == max_sev

    def test_deepfake_higher_than_bots(self):
        """Un deepfake debe ser más severo que bots."""
        assert BASE_SEVERITY[EventTypeEnum.DEEPFAKE] > BASE_SEVERITY[EventTypeEnum.BOT_AMPLIFICATION]


# ════════════════════════════════════════════════════════════════
# TESTS: FACTOR DE CRITICIDAD
# ════════════════════════════════════════════════════════════════

class TestCriticalityFactor:

    def test_max_criticality_asset(self, assessor):
        """Con activo de criticidad 5, factor = 5/5 = 1.0."""
        evt = _evt("e1", "DDoSAttack", targets=["satellite"])
        result = assessor.assess(evt)
        assert result.criticality_factor == 1.0
        assert result.max_asset_criticality == 5

    def test_medium_criticality_asset(self, assessor):
        """Con activo de criticidad 4, factor = 4/5 = 0.8."""
        evt = _evt("e1", "DDoSAttack", targets=["web"])
        result = assessor.assess(evt)
        assert result.criticality_factor == 0.8
        assert result.max_asset_criticality == 4

    def test_low_criticality_asset(self, assessor):
        """Con activo de criticidad 1, factor = 1/5 = 0.2."""
        evt = _evt("e1", "DDoSAttack", targets=["minor_sys"])
        result = assessor.assess(evt)
        assert result.criticality_factor == 0.2
        assert result.max_asset_criticality == 1

    def test_multiple_assets_uses_max(self, assessor):
        """Con múltiples activos, se usa el MAX de las criticidades."""
        evt = _evt("e1", "DDoSAttack", targets=["minor_sys", "satellite"])
        result = assessor.assess(evt)
        assert result.criticality_factor == 1.0
        assert result.max_asset_criticality == 5

    def test_unknown_asset_default_factor(self, assessor):
        """Activo no reconocido → factor por defecto 0.6."""
        evt = _evt("e1", "DDoSAttack", targets=["unknown_asset"])
        result = assessor.assess(evt)
        assert result.criticality_factor == 0.6
        assert result.max_asset_criticality == 0

    def test_no_targets_default_factor(self, assessor):
        """Sin activos objetivo → factor por defecto 0.6."""
        evt = _evt("e1", "DDoSAttack", targets=[])
        result = assessor.assess(evt)
        assert result.criticality_factor == 0.6


# ════════════════════════════════════════════════════════════════
# TESTS: CÁLCULO DE SCORE
# ════════════════════════════════════════════════════════════════

class TestScoreComputation:

    def test_score_in_range(self, assessor):
        """El score final siempre debe estar en [0, 10]."""
        for etype in EventTypeEnum:
            for target in [["satellite"], ["minor_sys"], []]:
                evt = _evt("e", etype.value, targets=target)
                result = assessor.assess(evt)
                assert 0 <= result.severity_score <= 10.0, (
                    f"{etype} con target {target}: score={result.severity_score}"
                )

    def test_high_severity_high_criticality(self, assessor):
        """Intrusion (base=7.0) + satellite (crit=5) → score 8.75."""
        evt = _evt("e1", "IntrusionAttempt", targets=["satellite"])
        result = assessor.assess(evt)
        # 7.0 * 1.0 * (10/8) = 8.75
        assert result.severity_score == 8.75

    def test_low_severity_low_criticality(self, assessor):
        """Bots (base=4.0) + minor_sys (crit=1) → score 1.0."""
        evt = _evt("e1", "BotAmplification", targets=["minor_sys"])
        result = assessor.assess(evt)
        # 4.0 * 0.2 * (10/8) = 1.0
        assert result.severity_score == 1.0

    def test_ddos_against_web(self, assessor):
        """DDoS (base=5.0) + web (crit=4) → score 5.0."""
        evt = _evt("e1", "DDoSAttack", targets=["web"])
        result = assessor.assess(evt)
        # 5.0 * 0.8 * (10/8) = 5.0
        assert result.severity_score == 5.0

    def test_deepfake_against_credibility(self, assessor):
        """Deepfake (base=7.0) + credibility (crit=4) → score 7.0."""
        evt = _evt("e1", "Deepfake", targets=["credibility"])
        result = assessor.assess(evt)
        # 7.0 * 0.8 * (10/8) = 7.0
        assert result.severity_score == 7.0


# ════════════════════════════════════════════════════════════════
# TESTS: MAPEO SCORE → NIVEL
# ════════════════════════════════════════════════════════════════

class TestRiskLevelMapping:

    def test_low_level(self, assessor):
        """Score < 3.0 → LOW."""
        evt = _evt("e1", "BotAmplification", targets=["minor_sys"])
        result = assessor.assess(evt)
        # 4.0 * 0.2 * 1.25 = 1.0 → LOW
        assert result.severity_score < 3.0
        assert result.risk_level == RiskLevelEnum.LOW

    def test_medium_level(self, assessor):
        """Score ∈ [3.0, 5.0) → MEDIUM."""
        evt = _evt("e1", "BotAmplification", targets=["web"])
        result = assessor.assess(evt)
        # 4.0 * 0.8 * 1.25 = 4.0 → MEDIUM
        assert result.risk_level == RiskLevelEnum.MEDIUM

    def test_high_level(self, assessor):
        """Score ∈ [5.0, 7.0) → HIGH."""
        evt = _evt("e1", "DDoSAttack", targets=["web"])
        result = assessor.assess(evt)
        # 5.0 * 0.8 * 1.25 = 5.0 → HIGH
        assert result.risk_level == RiskLevelEnum.HIGH

    def test_critical_level(self, assessor):
        """Score ≥ 7.0 → CRITICAL."""
        evt = _evt("e1", "IntrusionAttempt", targets=["satellite"])
        result = assessor.assess(evt)
        # 7.0 * 1.0 * 1.25 = 8.75 → CRITICAL
        assert result.risk_level == RiskLevelEnum.CRITICAL

    def test_custom_thresholds(self, scenario):
        """Umbrales personalizados deben cambiar el mapeo."""
        strict_thresholds = RiskThresholds(
            low_max=2.0, medium_max=4.0, high_max=6.0
        )
        strict_assessor = RiskAssessor(scenario, thresholds=strict_thresholds)
        evt = _evt("e1", "DDoSAttack", targets=["web"])
        result = strict_assessor.assess(evt)
        # Score = 5.0, con high_max=6.0: 5.0 >= 4.0 y < 6.0 → HIGH
        assert result.risk_level == RiskLevelEnum.HIGH


# ════════════════════════════════════════════════════════════════
# TESTS: OVERRIDE DE SEVERIDADES
# ════════════════════════════════════════════════════════════════

class TestSeverityOverrides:

    def test_override_changes_score(self, scenario):
        """Sobrescribir severidad base debe cambiar el score."""
        overrides = {EventTypeEnum.DDOS: 8.0}
        custom_assessor = RiskAssessor(scenario, base_severity_overrides=overrides)
        evt = _evt("e1", "DDoSAttack", targets=["satellite"])
        result = custom_assessor.assess(evt)
        # 8.0 * 1.0 * 1.25 = 10.0
        assert result.severity_score == 10.0
        assert result.risk_level == RiskLevelEnum.CRITICAL


# ════════════════════════════════════════════════════════════════
# TESTS: ASSESS_ALL Y RESULTADO
# ════════════════════════════════════════════════════════════════

class TestAssessAll:

    def test_assess_all_returns_sorted(self, assessor):
        """assess_all debe devolver resultados ordenados por score desc."""
        events = [
            _evt("e1", "BotAmplification", targets=["minor_sys"]),
            _evt("e2", "IntrusionAttempt", targets=["satellite"]),
            _evt("e3", "DDoSAttack", targets=["web"]),
        ]
        results = assessor.assess_all(events)
        scores = [r.severity_score for r in results]
        assert scores == sorted(scores, reverse=True)

    def test_assess_all_count(self, assessor):
        """Debe devolver una evaluación por evento."""
        events = [
            _evt("e1", "DDoSAttack", targets=["web"]),
            _evt("e2", "FakeNews", targets=["opinion"]),
        ]
        results = assessor.assess_all(events)
        assert len(results) == 2

    def test_result_has_all_fields(self, assessor):
        """Cada RiskAssessment debe tener todos los campos."""
        evt = _evt("e1", "DDoSAttack", targets=["web"], name="Test DDoS")
        result = assessor.assess(evt)
        assert result.event_id == "e1"
        assert result.event_name == "Test DDoS"
        assert result.event_type == EventTypeEnum.DDOS
        assert result.domain == ThreatDomainEnum.CYBER
        assert isinstance(result.base_severity, float)
        assert isinstance(result.criticality_factor, float)
        assert isinstance(result.severity_score, float)
        assert isinstance(result.risk_level, RiskLevelEnum)
        assert isinstance(result.reasoning, str)


# ════════════════════════════════════════════════════════════════
# TESTS: RAZONAMIENTO
# ════════════════════════════════════════════════════════════════

class TestReasoning:

    def test_reasoning_contains_event_name(self, assessor):
        evt = _evt("e1", "DDoSAttack", targets=["web"], name="DDoS Web")
        result = assessor.assess(evt)
        assert "DDoS Web" in result.reasoning

    def test_reasoning_contains_severity(self, assessor):
        evt = _evt("e1", "DDoSAttack", targets=["web"])
        result = assessor.assess(evt)
        assert "5.0" in result.reasoning

    def test_reasoning_contains_risk_level(self, assessor):
        evt = _evt("e1", "DDoSAttack", targets=["web"])
        result = assessor.assess(evt)
        assert result.risk_level.value in result.reasoning

    def test_reasoning_mentions_unknown_assets(self, assessor):
        """Si el activo es desconocido, el razonamiento debe indicarlo."""
        evt = _evt("e1", "DDoSAttack", targets=["unknown"])
        result = assessor.assess(evt)
        assert "defecto" in result.reasoning.lower() or "default" in result.reasoning.lower()


# ════════════════════════════════════════════════════════════════
# TEST DE INTEGRACIÓN: CASO DE USO ELECTORAL
# ════════════════════════════════════════════════════════════════

class TestElectoralScenarioRisk:

    @pytest.fixture
    def electoral_assessor(self):
        """Assessor con los activos del caso de uso real."""
        scenario = ScenarioData(
            scenario_id="SCEN-001",
            description="Electoral scenario",
            mission=MissionData(
                mission_id="mission_electoral",
                name="Supervisión Electoral",
                assets=[
                    AssetData("satellite_01", "Satélite", "CommunicationSystem",
                              ThreatDomainEnum.CYBER, True, 5, "mission_electoral"),
                    AssetData("web_mission", "Web Pública", "InformationSystem",
                              ThreatDomainEnum.CYBER, True, 4, "mission_electoral"),
                    AssetData("public_opinion_01", "Opinión Pública", "PublicOpinion",
                              ThreatDomainEnum.INFO_COGNITIVE, True, 5, "mission_electoral"),
                    AssetData("credibility_01", "Credibilidad", "InstitutionalCredibility",
                              ThreatDomainEnum.INFO_COGNITIVE, True, 4, "mission_electoral"),
                ],
            ),
        )
        return RiskAssessor(scenario)

    def test_intrusion_satellite_is_critical(self, electoral_assessor):
        """Intrusión (base=7) + satélite (crit=5) → 8.75 → CRITICAL."""
        evt = _evt("EVT-008", "IntrusionAttempt", targets=["satellite_01"],
                    name="Intrusión satélite")
        result = electoral_assessor.assess(evt)
        assert result.risk_level == RiskLevelEnum.CRITICAL

    def test_ddos_web_is_high(self, electoral_assessor):
        """DDoS (base=5) + web (crit=4) → 5.0 → HIGH."""
        evt = _evt("EVT-004", "DDoSAttack", targets=["web_mission"],
                    name="DDoS web misión")
        result = electoral_assessor.assess(evt)
        assert result.risk_level == RiskLevelEnum.HIGH

    def test_deepfake_credibility_is_critical(self, electoral_assessor):
        """Deepfake (base=7) + credibilidad (crit=4) → 7.0 → CRITICAL."""
        evt = _evt("EVT-007", "Deepfake", targets=["credibility_01"],
                    name="Deepfake portavoz")
        result = electoral_assessor.assess(evt)
        assert result.risk_level == RiskLevelEnum.CRITICAL

    def test_campaign_opinion_is_critical(self, electoral_assessor):
        """Campaña (base=6) + opinión (crit=5) → 7.5 → CRITICAL."""
        evt = _evt("EVT-001", "DisinformationCampaign",
                    targets=["public_opinion_01"], name="Campaña desinfo")
        result = electoral_assessor.assess(evt)
        # 6.0 * 1.0 * (10/8) = 7.5 → CRITICAL
        assert result.risk_level == RiskLevelEnum.CRITICAL

    def test_bots_opinion_is_high(self, electoral_assessor):
        """Bots (base=4) + opinión (crit=5) → 5.0 → HIGH."""
        evt = _evt("EVT-002", "BotAmplification",
                    targets=["public_opinion_01"], name="Bots")
        result = electoral_assessor.assess(evt)
        # 4.0 * 1.0 * (10/8) = 5.0 → HIGH
        assert result.risk_level == RiskLevelEnum.HIGH
