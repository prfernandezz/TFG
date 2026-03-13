"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 2: Modelos de datos, carga de escenarios y población OWL
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_models_and_loading.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
import json
import os
from pathlib import Path
from datetime import datetime

import owlready2

from src.models import (
    ThreatDomainEnum,
    RiskLevelEnum,
    MissionStatusEnum,
    EventTypeEnum,
    EVENT_TYPE_TO_DOMAIN,
    AssetData,
    NarrativeData,
    EventData,
    MissionData,
    ScenarioData,
)
from src.loaders.scenario_loader import load_scenario_from_json
from src.loaders.ontology_populator import populate_ontology


# ════════════════════════════════════════════════════════════════
# HELPERS
# ════════════════════════════════════════════════════════════════

def _build_onto_in_world():
    """Construye ontología en un World aislado para tests."""
    from src.ontology.ontology_builder import (
        ONTOLOGY_IRI,
        _create_domains, _create_asset_hierarchy,
        _create_event_hierarchy, _create_operational_contexts,
        _create_temporal_relations, _create_risk_levels,
        _create_object_properties, _create_data_properties,
        _create_disjunctions,
    )
    my_world = owlready2.World()
    onto = my_world.get_ontology(ONTOLOGY_IRI)
    with onto:
        _create_domains(onto)
        _create_asset_hierarchy(onto)
        _create_event_hierarchy(onto)
        _create_operational_contexts(onto)
        _create_temporal_relations(onto)
        _create_risk_levels(onto)
        _create_object_properties(onto)
        _create_data_properties(onto)
        _create_disjunctions(onto)
    return onto, my_world


SAMPLE_SCENARIO_DICT = {
    "scenario_id": "TEST-001",
    "description": "Test scenario",
    "mission": {
        "mission_id": "test_mission",
        "name": "Test Mission",
        "critical_window_hours": 4.0,
        "narratives": [
            {"narrative_id": "narr_01", "text": "Test narrative"}
        ],
        "assets": [
            {
                "asset_id": "asset_web",
                "name": "Test Web",
                "asset_type": "InformationSystem",
                "domain": "CYBER",
                "is_critical": True,
                "criticality_score": 4,
                "mission_id": "test_mission",
            },
            {
                "asset_id": "asset_opinion",
                "name": "Public Opinion",
                "asset_type": "PublicOpinion",
                "domain": "INFO_COGNITIVE",
                "is_critical": True,
                "criticality_score": 5,
                "mission_id": "test_mission",
            },
        ],
    },
    "events": [
        {
            "event_id": "evt_ddos",
            "name": "Test DDoS",
            "event_type": "DDoSAttack",
            "start_time": "2025-06-15T09:50:00",
            "end_time": "2025-06-15T10:30:00",
            "target_asset_ids": ["asset_web"],
        },
        {
            "event_id": "evt_fake",
            "name": "Test FakeNews",
            "event_type": "FakeNews",
            "start_time": "2025-06-15T10:10:00",
            "end_time": "2025-06-15T10:10:00",
            "target_asset_ids": ["asset_opinion"],
            "narrative_ids": ["narr_01"],
        },
    ],
}


# ════════════════════════════════════════════════════════════════
# TESTS DE ENUMS
# ════════════════════════════════════════════════════════════════

class TestEnums:
    """Verifica los enums del dominio."""

    def test_risk_level_ordering(self):
        """Los niveles de riesgo deben ser comparables ordinalmente."""
        assert RiskLevelEnum.LOW < RiskLevelEnum.MEDIUM
        assert RiskLevelEnum.MEDIUM < RiskLevelEnum.HIGH
        assert RiskLevelEnum.HIGH < RiskLevelEnum.CRITICAL
        assert RiskLevelEnum.LOW < RiskLevelEnum.CRITICAL

    def test_risk_level_equality(self):
        assert RiskLevelEnum.HIGH == RiskLevelEnum.HIGH
        assert not (RiskLevelEnum.HIGH < RiskLevelEnum.HIGH)

    def test_risk_level_ge_le(self):
        assert RiskLevelEnum.HIGH >= RiskLevelEnum.MEDIUM
        assert RiskLevelEnum.HIGH >= RiskLevelEnum.HIGH
        assert RiskLevelEnum.MEDIUM <= RiskLevelEnum.HIGH

    def test_domain_enum_values(self):
        assert ThreatDomainEnum.CYBER.value == "CYBER"
        assert ThreatDomainEnum.INFO_COGNITIVE.value == "INFO_COGNITIVE"
        assert ThreatDomainEnum.PHYSICAL.value == "PHYSICAL"

    def test_event_type_to_domain_complete(self):
        """Todos los tipos de evento deben tener un dominio asignado."""
        for evt_type in EventTypeEnum:
            assert evt_type in EVENT_TYPE_TO_DOMAIN, (
                f"{evt_type} no tiene dominio asignado"
            )

    def test_mission_status_values(self):
        assert MissionStatusEnum.NOMINAL.value == "NOMINAL"
        assert MissionStatusEnum.CRITICAL.value == "CRITICAL"


# ════════════════════════════════════════════════════════════════
# TESTS DE DATACLASSES
# ════════════════════════════════════════════════════════════════

class TestAssetData:

    def test_valid_asset(self):
        asset = AssetData(
            asset_id="sat_01", name="Satélite", asset_type="CommunicationSystem",
            domain=ThreatDomainEnum.CYBER, is_critical=True,
            criticality_score=5, mission_id="m1"
        )
        assert asset.asset_id == "sat_01"
        assert asset.domain == ThreatDomainEnum.CYBER

    def test_domain_from_string(self):
        """El dominio debe aceptarse como string y normalizarse."""
        asset = AssetData(
            asset_id="a1", name="A", asset_type="InformationSystem",
            domain="CYBER", is_critical=False,
            criticality_score=2, mission_id="m1"
        )
        assert asset.domain == ThreatDomainEnum.CYBER

    def test_invalid_criticality_score(self):
        """criticality_score fuera de [1,5] debe lanzar ValueError."""
        with pytest.raises(ValueError, match="criticality_score"):
            AssetData(
                asset_id="a1", name="A", asset_type="X",
                domain=ThreatDomainEnum.CYBER, is_critical=False,
                criticality_score=0, mission_id="m1"
            )
        with pytest.raises(ValueError, match="criticality_score"):
            AssetData(
                asset_id="a1", name="A", asset_type="X",
                domain=ThreatDomainEnum.CYBER, is_critical=False,
                criticality_score=6, mission_id="m1"
            )


class TestEventData:

    def test_valid_event(self):
        evt = EventData(
            event_id="e1", name="DDoS", event_type=EventTypeEnum.DDOS,
            start_time="2025-06-15T09:50:00", end_time="2025-06-15T10:30:00",
            target_asset_ids=["web"]
        )
        assert evt.event_id == "e1"
        assert evt.domain == ThreatDomainEnum.CYBER
        assert evt.duration_minutes == 40.0
        assert not evt.is_instantaneous

    def test_instantaneous_event(self):
        """Evento puntual: start == end, duración 0."""
        evt = EventData(
            event_id="e2", name="Phishing", event_type=EventTypeEnum.PHISHING,
            start_time="2025-06-15T10:00:00", end_time="2025-06-15T10:00:00"
        )
        assert evt.is_instantaneous
        assert evt.duration_minutes == 0.0

    def test_event_type_from_string(self):
        """event_type debe aceptarse como string OWL class name."""
        evt = EventData(
            event_id="e3", name="FN", event_type="FakeNews",
            start_time="2025-06-15T10:00:00", end_time="2025-06-15T10:00:00"
        )
        assert evt.event_type == EventTypeEnum.FAKE_NEWS
        assert evt.domain == ThreatDomainEnum.INFO_COGNITIVE

    def test_invalid_timestamp(self):
        """Timestamp malformado debe lanzar ValueError."""
        with pytest.raises(ValueError, match="Timestamp inválido"):
            EventData(
                event_id="e4", name="X", event_type=EventTypeEnum.DDOS,
                start_time="not-a-date", end_time="2025-06-15T10:00:00"
            )

    def test_end_before_start(self):
        """end_time anterior a start_time debe lanzar ValueError."""
        with pytest.raises(ValueError, match="no puede ser anterior"):
            EventData(
                event_id="e5", name="X", event_type=EventTypeEnum.DDOS,
                start_time="2025-06-15T10:00:00", end_time="2025-06-15T09:00:00"
            )

    def test_start_datetime_property(self):
        evt = EventData(
            event_id="e6", name="X", event_type=EventTypeEnum.DDOS,
            start_time="2025-06-15T09:50:00", end_time="2025-06-15T10:30:00"
        )
        assert isinstance(evt.start_datetime, datetime)
        assert evt.start_datetime.hour == 9
        assert evt.start_datetime.minute == 50


class TestMissionData:

    def test_critical_assets(self):
        assets = [
            AssetData("a1", "A", "InformationSystem", ThreatDomainEnum.CYBER,
                      True, 5, "m1"),
            AssetData("a2", "B", "PublicOpinion", ThreatDomainEnum.INFO_COGNITIVE,
                      False, 2, "m1"),
            AssetData("a3", "C", "CommunicationSystem", ThreatDomainEnum.CYBER,
                      True, 4, "m1"),
        ]
        mission = MissionData(mission_id="m1", name="M", assets=assets)
        assert len(mission.critical_assets) == 2
        assert {a.asset_id for a in mission.critical_assets} == {"a1", "a3"}

    def test_critical_asset_domains(self):
        assets = [
            AssetData("a1", "A", "InformationSystem", ThreatDomainEnum.CYBER,
                      True, 5, "m1"),
            AssetData("a2", "B", "PublicOpinion", ThreatDomainEnum.INFO_COGNITIVE,
                      True, 4, "m1"),
        ]
        mission = MissionData(mission_id="m1", name="M", assets=assets)
        domains = mission.critical_asset_domains
        assert ThreatDomainEnum.CYBER in domains
        assert ThreatDomainEnum.INFO_COGNITIVE in domains


class TestScenarioData:

    def test_events_sorted_chronologically(self):
        """Los eventos deben quedar ordenados por start_time."""
        events = [
            EventData("e2", "Later", EventTypeEnum.DDOS,
                      "2025-06-15T10:00:00", "2025-06-15T10:30:00"),
            EventData("e1", "Earlier", EventTypeEnum.PHISHING,
                      "2025-06-15T09:00:00", "2025-06-15T09:00:00"),
        ]
        scenario = ScenarioData(
            scenario_id="s1", description="test",
            mission=MissionData("m1", "M"), events=events
        )
        assert scenario.events[0].event_id == "e1"
        assert scenario.events[1].event_id == "e2"

    def test_get_asset_by_id(self):
        assets = [
            AssetData("a1", "A", "InformationSystem", ThreatDomainEnum.CYBER,
                      True, 4, "m1"),
        ]
        scenario = ScenarioData(
            scenario_id="s1", description="test",
            mission=MissionData("m1", "M", assets=assets)
        )
        assert scenario.get_asset_by_id("a1") is not None
        assert scenario.get_asset_by_id("nonexistent") is None

    def test_get_narrative_by_id(self):
        narrs = [NarrativeData("n1", "text")]
        scenario = ScenarioData(
            scenario_id="s1", description="test",
            mission=MissionData("m1", "M", narratives=narrs)
        )
        assert scenario.get_narrative_by_id("n1") is not None
        assert scenario.get_narrative_by_id("nonexistent") is None


# ════════════════════════════════════════════════════════════════
# TESTS DEL CARGADOR JSON
# ════════════════════════════════════════════════════════════════

class TestScenarioLoader:

    def test_load_from_dict(self):
        """Debe cargar correctamente desde un diccionario."""
        scenario = load_scenario_from_json(SAMPLE_SCENARIO_DICT)
        assert scenario.scenario_id == "TEST-001"
        assert len(scenario.events) == 2
        assert len(scenario.mission.assets) == 2
        assert len(scenario.mission.narratives) == 1

    def test_load_from_json_file(self, tmp_path):
        """Debe cargar correctamente desde un fichero .json."""
        json_path = tmp_path / "test.json"
        json_path.write_text(json.dumps(SAMPLE_SCENARIO_DICT), encoding="utf-8")
        scenario = load_scenario_from_json(str(json_path))
        assert scenario.scenario_id == "TEST-001"

    def test_load_real_scenario_file(self):
        """Debe cargar el escenario electoral de ejemplo."""
        path = Path(__file__).parent.parent / "data" / "scenario_electoral.json"
        if not path.exists():
            pytest.skip("Fichero scenario_electoral.json no encontrado")
        scenario = load_scenario_from_json(path)
        assert scenario.scenario_id == "SCEN-001"
        assert len(scenario.events) == 8
        assert len(scenario.mission.assets) == 4

    def test_events_sorted_after_load(self):
        """Los eventos deben quedar ordenados cronológicamente."""
        scenario = load_scenario_from_json(SAMPLE_SCENARIO_DICT)
        for i in range(len(scenario.events) - 1):
            assert scenario.events[i].start_time <= scenario.events[i + 1].start_time

    def test_missing_field_raises_error(self):
        """Campos obligatorios ausentes deben lanzar ValueError."""
        bad_data = {"scenario_id": "X"}  # Faltan description, mission, events
        with pytest.raises(ValueError, match="Campos obligatorios"):
            load_scenario_from_json(bad_data)

    def test_missing_event_field_raises_error(self):
        """Evento sin campos obligatorios debe fallar."""
        bad_data = {
            "scenario_id": "X", "description": "X",
            "mission": {
                "mission_id": "m1", "name": "M",
                "assets": [],
            },
            "events": [{"event_id": "e1"}],  # Falta name, event_type, etc.
        }
        with pytest.raises(ValueError):
            load_scenario_from_json(bad_data)

    def test_file_not_found(self):
        with pytest.raises(FileNotFoundError):
            load_scenario_from_json("/nonexistent/path.json")


# ════════════════════════════════════════════════════════════════
# TESTS DEL POBLADOR DE ONTOLOGÍA
# ════════════════════════════════════════════════════════════════

class TestOntologyPopulator:

    @pytest.fixture()
    def onto_and_scenario(self):
        """Fixture: ontología + escenario cargado."""
        onto, world = _build_onto_in_world()
        scenario = load_scenario_from_json(SAMPLE_SCENARIO_DICT)
        return onto, world, scenario

    def test_populate_creates_mission(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        assert registry["mission"] is not None
        assert registry["mission"].hasName == "Test Mission"

    def test_populate_creates_domains(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        assert len(registry["domains"]) == 3

    def test_populate_creates_assets(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        assert len(registry["assets"]) == 2
        assert "asset_web" in registry["assets"]
        assert "asset_opinion" in registry["assets"]

    def test_populate_creates_narratives(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        assert "narr_01" in registry["narratives"]

    def test_populate_creates_events(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        assert len(registry["events"]) == 2
        assert "evt_ddos" in registry["events"]
        assert "evt_fake" in registry["events"]

    def test_event_targets_asset_link(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        ddos_owl = registry["events"]["evt_ddos"]
        target_names = [a.name for a in ddos_owl.targetsAsset]
        assert "asset_web" in target_names

    def test_event_has_narrative_link(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        fake_owl = registry["events"]["evt_fake"]
        narr_names = [n.name for n in fake_owl.hasNarrative]
        assert "narr_01" in narr_names

    def test_event_has_domain_link(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        ddos_owl = registry["events"]["evt_ddos"]
        assert ddos_owl.hasDomain.name == "domain_cyber"

    def test_event_temporal_properties(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        ddos_owl = registry["events"]["evt_ddos"]
        assert ddos_owl.hasStartTime == "2025-06-15T09:50:00"
        assert ddos_owl.hasEndTime == "2025-06-15T10:30:00"
        assert ddos_owl.hasDurationMinutes == 40.0

    def test_asset_belongs_to_mission(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        web_owl = registry["assets"]["asset_web"]
        assert web_owl.belongsToMission.name == "test_mission"

    def test_mission_depends_on_assets(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        mission_owl = registry["mission"]
        assert len(mission_owl.dependsOnAsset) == 2

    def test_asset_criticality_properties(self, onto_and_scenario):
        onto, world, scenario = onto_and_scenario
        registry = populate_ontology(onto, scenario)
        web_owl = registry["assets"]["asset_web"]
        assert web_owl.isCritical == True
        assert web_owl.hasCriticalityScore == 4

    def test_populate_full_electoral_scenario(self):
        """Test de integración: cargar y poblar el escenario electoral completo."""
        path = Path(__file__).parent.parent / "data" / "scenario_electoral.json"
        if not path.exists():
            pytest.skip("Fichero scenario_electoral.json no encontrado")

        onto, world = _build_onto_in_world()
        scenario = load_scenario_from_json(path)
        registry = populate_ontology(onto, scenario)

        assert len(registry["events"]) == 8
        assert len(registry["assets"]) == 4
        assert len(registry["narratives"]) == 1
        # Verificar que el DDoS apunta a la web
        ddos = registry["events"]["EVT-004"]
        assert any(a.name == "web_mission" for a in ddos.targetsAsset)
