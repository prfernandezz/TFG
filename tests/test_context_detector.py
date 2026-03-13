"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 4: Detector de contexto compartido
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_context_detector.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
from src.models import (
    EventData, EventTypeEnum, ScenarioData, MissionData,
    AssetData, NarrativeData, ThreatDomainEnum,
)
from src.engine.context_detector import (
    ContextType,
    ContextMatch,
    SharedContextResult,
    SharedContextDetector,
)


# ════════════════════════════════════════════════════════════════
# FIXTURES
# ════════════════════════════════════════════════════════════════

@pytest.fixture
def scenario():
    """Escenario de test con 4 activos, 1 narrativa."""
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
            ],
            narratives=[
                NarrativeData("narr_01", "La misión manipula el proceso electoral"),
            ],
        ),
    )


@pytest.fixture
def detector(scenario):
    return SharedContextDetector(scenario)


def _evt(eid, name, etype, targets=None, narratives=None, op_label=None):
    """Fábrica de eventos para tests."""
    return EventData(
        event_id=eid, name=name,
        event_type=EventTypeEnum(etype),
        start_time="2025-06-15T10:00:00",
        end_time="2025-06-15T10:00:00",
        target_asset_ids=targets or [],
        narrative_ids=narratives or [],
        operation_label=op_label,
    )


# ════════════════════════════════════════════════════════════════
# TESTS: SHARED TARGET (Dimensión 1)
# ════════════════════════════════════════════════════════════════

class TestSharedTarget:

    def test_same_target(self, detector):
        """Dos eventos que atacan el mismo activo → SHARED_TARGET."""
        a = _evt("e1", "DDoS", "DDoSAttack", targets=["web"])
        b = _evt("e2", "FakeNews", "FakeNews", targets=["web"])
        result = detector.analyze_pair(a, b)
        types = result.context_types
        assert ContextType.SHARED_TARGET in types

    def test_different_targets(self, detector):
        """Dos eventos con distintos activos → no SHARED_TARGET."""
        a = _evt("e1", "DDoS", "DDoSAttack", targets=["web"])
        b = _evt("e2", "Intrusion", "IntrusionAttempt", targets=["satellite"])
        result = detector.analyze_pair(a, b)
        target_matches = [m for m in result.matches
                          if m.context_type == ContextType.SHARED_TARGET]
        assert len(target_matches) == 0

    def test_multiple_shared_targets(self, detector):
        """Dos eventos que comparten 2 activos → 2 SHARED_TARGET matches."""
        a = _evt("e1", "A", "DDoSAttack", targets=["web", "satellite"])
        b = _evt("e2", "B", "PhishingAttack", targets=["web", "satellite"])
        result = detector.analyze_pair(a, b)
        target_matches = [m for m in result.matches
                          if m.context_type == ContextType.SHARED_TARGET]
        assert len(target_matches) == 2

    def test_no_targets(self, detector):
        """Eventos sin targets no generan SHARED_TARGET."""
        a = _evt("e1", "A", "DDoSAttack", targets=[])
        b = _evt("e2", "B", "FakeNews", targets=[])
        result = detector.analyze_pair(a, b)
        assert not result.has_shared_context

    def test_shared_target_description(self, detector):
        """La descripción debe mencionar el nombre del activo."""
        a = _evt("e1", "DDoS", "DDoSAttack", targets=["web"])
        b = _evt("e2", "FakeNews", "FakeNews", targets=["web"])
        result = detector.analyze_pair(a, b)
        target_match = [m for m in result.matches
                        if m.context_type == ContextType.SHARED_TARGET][0]
        assert "Web Misión" in target_match.description


# ════════════════════════════════════════════════════════════════
# TESTS: SHARED MISSION (Dimensión 2)
# ════════════════════════════════════════════════════════════════

class TestSharedMission:

    def test_different_assets_same_mission(self, detector):
        """Distintos activos de la misma misión → SHARED_MISSION."""
        a = _evt("e1", "DDoS", "DDoSAttack", targets=["web"])
        b = _evt("e2", "Intrusion", "IntrusionAttempt", targets=["satellite"])
        result = detector.analyze_pair(a, b)
        types = result.context_types
        assert ContextType.SHARED_MISSION in types

    def test_same_asset_no_redundant_mission(self, detector):
        """
        Mismo activo → SHARED_TARGET pero NO SHARED_MISSION redundante
        (solo se genera SHARED_MISSION si los activos son diferentes).
        """
        a = _evt("e1", "DDoS", "DDoSAttack", targets=["web"])
        b = _evt("e2", "FakeNews", "FakeNews", targets=["web"])
        result = detector.analyze_pair(a, b)
        mission_matches = [m for m in result.matches
                           if m.context_type == ContextType.SHARED_MISSION]
        assert len(mission_matches) == 0

    def test_unknown_asset_no_mission(self, detector):
        """Activos desconocidos (no en el escenario) no generan coincidencia."""
        a = _evt("e1", "A", "DDoSAttack", targets=["unknown_asset"])
        b = _evt("e2", "B", "FakeNews", targets=["another_unknown"])
        result = detector.analyze_pair(a, b)
        mission_matches = [m for m in result.matches
                           if m.context_type == ContextType.SHARED_MISSION]
        assert len(mission_matches) == 0


# ════════════════════════════════════════════════════════════════
# TESTS: SHARED NARRATIVE (Dimensión 3)
# ════════════════════════════════════════════════════════════════

class TestSharedNarrative:

    def test_same_narrative(self, detector):
        """Eventos con la misma narrativa → SHARED_NARRATIVE."""
        a = _evt("e1", "Campaña", "DisinformationCampaign",
                 narratives=["narr_01"])
        b = _evt("e2", "Bots", "BotAmplification",
                 narratives=["narr_01"])
        result = detector.analyze_pair(a, b)
        types = result.context_types
        assert ContextType.SHARED_NARRATIVE in types

    def test_different_narratives(self, detector):
        """Distintas narrativas → no SHARED_NARRATIVE."""
        a = _evt("e1", "A", "DisinformationCampaign",
                 narratives=["narr_01"])
        b = _evt("e2", "B", "FakeNews",
                 narratives=["narr_other"])
        result = detector.analyze_pair(a, b)
        narr_matches = [m for m in result.matches
                        if m.context_type == ContextType.SHARED_NARRATIVE]
        assert len(narr_matches) == 0

    def test_no_narratives(self, detector):
        """Eventos sin narrativa no generan SHARED_NARRATIVE."""
        a = _evt("e1", "DDoS", "DDoSAttack")
        b = _evt("e2", "Phishing", "PhishingAttack")
        result = detector.analyze_pair(a, b)
        narr_matches = [m for m in result.matches
                        if m.context_type == ContextType.SHARED_NARRATIVE]
        assert len(narr_matches) == 0

    def test_narrative_description_includes_text(self, detector):
        """La descripción debe incluir el texto de la narrativa."""
        a = _evt("e1", "Campaña", "DisinformationCampaign",
                 narratives=["narr_01"])
        b = _evt("e2", "Bots", "BotAmplification",
                 narratives=["narr_01"])
        result = detector.analyze_pair(a, b)
        narr_match = [m for m in result.matches
                      if m.context_type == ContextType.SHARED_NARRATIVE][0]
        assert "manipula" in narr_match.description

    def test_one_event_multiple_narratives(self, detector):
        """Si solo coincide una de varias narrativas, se detecta."""
        a = _evt("e1", "A", "DisinformationCampaign",
                 narratives=["narr_01", "narr_other"])
        b = _evt("e2", "B", "FakeNews",
                 narratives=["narr_01"])
        result = detector.analyze_pair(a, b)
        narr_matches = [m for m in result.matches
                        if m.context_type == ContextType.SHARED_NARRATIVE]
        assert len(narr_matches) == 1


# ════════════════════════════════════════════════════════════════
# TESTS: SHARED OPERATION (Dimensión 4)
# ════════════════════════════════════════════════════════════════

class TestSharedOperation:

    def test_same_operation_label(self, detector):
        """Misma etiqueta de operación → SHARED_OPERATION."""
        a = _evt("e1", "DDoS", "DDoSAttack", op_label="OP_HYBRID_01")
        b = _evt("e2", "FakeNews", "FakeNews", op_label="OP_HYBRID_01")
        result = detector.analyze_pair(a, b)
        types = result.context_types
        assert ContextType.SHARED_OPERATION in types

    def test_different_operation_labels(self, detector):
        """Distintas etiquetas → no SHARED_OPERATION."""
        a = _evt("e1", "A", "DDoSAttack", op_label="OP_01")
        b = _evt("e2", "B", "FakeNews", op_label="OP_02")
        result = detector.analyze_pair(a, b)
        op_matches = [m for m in result.matches
                      if m.context_type == ContextType.SHARED_OPERATION]
        assert len(op_matches) == 0

    def test_one_missing_label(self, detector):
        """Un evento sin etiqueta y otro con etiqueta → no coincide."""
        a = _evt("e1", "A", "DDoSAttack", op_label="OP_01")
        b = _evt("e2", "B", "FakeNews", op_label=None)
        result = detector.analyze_pair(a, b)
        op_matches = [m for m in result.matches
                      if m.context_type == ContextType.SHARED_OPERATION]
        assert len(op_matches) == 0

    def test_both_missing_labels(self, detector):
        """Sin etiquetas → no SHARED_OPERATION."""
        a = _evt("e1", "A", "DDoSAttack")
        b = _evt("e2", "B", "FakeNews")
        result = detector.analyze_pair(a, b)
        op_matches = [m for m in result.matches
                      if m.context_type == ContextType.SHARED_OPERATION]
        assert len(op_matches) == 0


# ════════════════════════════════════════════════════════════════
# TESTS: RESULTADO INTEGRADO Y analyze_all_pairs
# ════════════════════════════════════════════════════════════════

class TestSharedContextIntegration:

    def test_context_strength_multiple_dimensions(self, detector):
        """Un par puede tener múltiples dimensiones de contexto."""
        a = _evt("e1", "Campaña", "DisinformationCampaign",
                 targets=["opinion"], narratives=["narr_01"],
                 op_label="OP_01")
        b = _evt("e2", "Bots", "BotAmplification",
                 targets=["opinion"], narratives=["narr_01"],
                 op_label="OP_01")
        result = detector.analyze_pair(a, b)
        # SHARED_TARGET + SHARED_NARRATIVE + SHARED_OPERATION = 3
        assert result.context_strength >= 3

    def test_context_strength_zero(self, detector):
        """Sin contexto compartido, strength debe ser 0."""
        a = _evt("e1", "A", "DDoSAttack", targets=["web"])
        b = _evt("e2", "B", "Sabotage", targets=[])
        result = detector.analyze_pair(a, b)
        assert result.context_strength == 0
        assert not result.has_shared_context

    def test_analyze_all_pairs_only_returns_matches(self, detector):
        """analyze_all_pairs solo devuelve pares con al menos 1 coincidencia."""
        events = [
            _evt("e1", "DDoS", "DDoSAttack", targets=["web"]),
            _evt("e2", "FakeNews", "FakeNews", targets=["web"]),
            _evt("e3", "Sabotage", "Sabotage", targets=[]),  # sin contexto
        ]
        results = detector.analyze_all_pairs(events)
        # Solo e1-e2 comparten target; e3 no comparte nada
        for r in results:
            assert r.has_shared_context

    def test_analyze_all_pairs_count(self, detector):
        """Con 3 eventos, máximo 3 pares posibles."""
        events = [
            _evt("e1", "DDoS", "DDoSAttack", targets=["web"]),
            _evt("e2", "FakeNews", "FakeNews", targets=["web"]),
            _evt("e3", "Phishing", "PhishingAttack", targets=["web"]),
        ]
        results = detector.analyze_all_pairs(events)
        # Los tres comparten target "web" → 3 pares con contexto
        assert len(results) == 3

    def test_electoral_scenario_context(self, detector):
        """
        Test de integración: eventos del caso de uso electoral.
        La campaña, bots y fake news comparten narrativa + target (opinion).
        El DDoS y fake news comparten misión (distintos activos, misma misión).
        """
        campaign = _evt("campaign", "Campaña", "DisinformationCampaign",
                        targets=["opinion"], narratives=["narr_01"])
        bots = _evt("bots", "Bots", "BotAmplification",
                     targets=["opinion"], narratives=["narr_01"])
        fakenews = _evt("fakenews", "FakeNews", "FakeNews",
                        targets=["opinion"], narratives=["narr_01"])
        ddos = _evt("ddos", "DDoS", "DDoSAttack",
                     targets=["web"])
        deepfake = _evt("deepfake", "Deepfake", "Deepfake",
                        targets=["credibility"], narratives=["narr_01"])

        events = [campaign, bots, fakenews, ddos, deepfake]
        results = detector.analyze_all_pairs(events)

        # Campaña-Bots: SHARED_TARGET(opinion) + SHARED_NARRATIVE(narr_01)
        camp_bots = [r for r in results
                     if {r.event_a_id, r.event_b_id} == {"campaign", "bots"}]
        assert len(camp_bots) == 1
        assert camp_bots[0].context_strength >= 2

        # DDoS-FakeNews: SHARED_MISSION (distintos activos, misma misión)
        ddos_fn = [r for r in results
                   if {r.event_a_id, r.event_b_id} == {"ddos", "fakenews"}]
        assert len(ddos_fn) == 1
        assert ContextType.SHARED_MISSION in ddos_fn[0].context_types

        # Deepfake-Campaña: SHARED_NARRATIVE
        deep_camp = [r for r in results
                     if {r.event_a_id, r.event_b_id} == {"deepfake", "campaign"}]
        assert len(deep_camp) == 1
        assert ContextType.SHARED_NARRATIVE in deep_camp[0].context_types

    def test_empty_events_list(self, detector):
        """Lista vacía no debe fallar."""
        results = detector.analyze_all_pairs([])
        assert results == []

    def test_single_event(self, detector):
        """Un solo evento no produce pares."""
        results = detector.analyze_all_pairs([
            _evt("e1", "A", "DDoSAttack", targets=["web"])
        ])
        assert results == []
