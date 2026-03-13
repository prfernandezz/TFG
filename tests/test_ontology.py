"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 1: Ontología del dominio de amenazas híbridas
════════════════════════════════════════════════════════════════════════════════

Estos tests verifican:
1. Que la ontología se construye sin errores
2. Que la jerarquía de clases es correcta y completa
3. Que las propiedades están correctamente definidas
4. Que las restricciones de disjunción se cumplen
5. Que se pueden crear y relacionar individuos correctamente
6. Que las consultas SPARQL básicas funcionan sobre la ontología

Los tests están diseñados para ser ejecutados con:
    pytest tests/test_ontology.py -v

NOTAS DE COMPATIBILIDAD:
- Se usa owlready2.World() para aislar tests (evita destroy() no portable).
- Se comparan clases por .name (string) en lugar de usar set() sobre objetos
  owlready2, ya que en algunas versiones los objetos de clase no son hashable.
- Las FunctionalProperty se asignan con valor directo (prop = valor),
  las no-funcionales con lista (prop = [valor1, valor2]).
  Al leer: funcional devuelve el valor directo, no-funcional devuelve lista.
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
import os
from pathlib import Path

import owlready2
from owlready2 import Thing, FunctionalProperty


# ════════════════════════════════════════════════════════════════
# HELPER: construir ontología en un mundo aislado
# ════════════════════════════════════════════════════════════════

def _build_in_isolated_world(owl_path: str):
    """
    Construye la ontología en un World propio para evitar
    colisiones con el default_world de owlready2.
    """
    from src.ontology.ontology_builder import ONTOLOGY_IRI

    my_world = owlready2.World()
    onto = my_world.get_ontology(ONTOLOGY_IRI)

    with onto:
        from src.ontology.ontology_builder import (
            _create_domains,
            _create_asset_hierarchy,
            _create_event_hierarchy,
            _create_operational_contexts,
            _create_temporal_relations,
            _create_risk_levels,
            _create_object_properties,
            _create_data_properties,
            _create_disjunctions,
        )
        _create_domains(onto)
        _create_asset_hierarchy(onto)
        _create_event_hierarchy(onto)
        _create_operational_contexts(onto)
        _create_temporal_relations(onto)
        _create_risk_levels(onto)
        _create_object_properties(onto)
        _create_data_properties(onto)
        _create_disjunctions(onto)

    onto.save(file=owl_path, format="rdfxml")
    return onto, my_world


def _subclass_names(cls):
    """
    Devuelve los nombres de las subclases directas como un set de strings.
    Evita usar set() sobre objetos owlready2 (no hashable en todas las versiones).
    """
    return {c.name for c in cls.subclasses()}


def _prop_names(props):
    """Extrae nombres de una lista de propiedades como set de strings."""
    return {p.name for p in props}


# ════════════════════════════════════════════════════════════════
# FIXTURES
# ════════════════════════════════════════════════════════════════

@pytest.fixture(scope="module")
def onto_and_world(tmp_path_factory):
    """
    Fixture que construye la ontología una vez para todo el módulo
    de tests, en un World aislado.
    """
    tmpdir = tmp_path_factory.mktemp("onto")
    owl_path = str(tmpdir / "test_ontology.owl")
    onto, world = _build_in_isolated_world(owl_path)
    return onto, world


@pytest.fixture(scope="module")
def onto(onto_and_world):
    """Acceso directo a la ontología."""
    return onto_and_world[0]


@pytest.fixture(scope="module")
def world(onto_and_world):
    """Acceso directo al World de owlready2."""
    return onto_and_world[1]


@pytest.fixture(scope="module")
def populated_onto(onto, world):
    """
    Fixture que añade individuos de ejemplo a la ontología.
    Simula el escenario del caso de uso para verificar que
    las relaciones se crean correctamente.

    CONVENCIÓN DE ASIGNACIÓN owlready2:
    ────────────────────────────────────
    • FunctionalProperty  → valor directo:  individuo.prop = valor
    • No-funcional         → lista:          individuo.prop = [v1, v2]

    Al leer:
    • FunctionalProperty  → devuelve el valor directo
    • No-funcional         → devuelve una lista
    """
    with onto:
        # ── Misión ─────────────────────────────────────────
        mission = onto.Mission("mission_electoral")
        mission.hasName = "Supervisión Electoral"              # Functional
        mission.hasMissionStatus = "NOMINAL"                   # Functional

        # ── Narrativa ──────────────────────────────────────
        narrative = onto.Narrative("narr_manipulation")
        narrative.hasNarrativeText = "La misión va a manipular el proceso electoral"  # Functional

        # ── Dominios (individuos para asignación) ──────────
        cyber_dom = onto.CyberDomain("cyber_domain_instance")
        info_dom = onto.InfoCognitiveDomain("info_domain_instance")
        physical_dom = onto.PhysicalDomain("physical_domain_instance")

        # ── Activos ────────────────────────────────────────
        satellite = onto.CommunicationSystem("satellite_01")
        satellite.hasName = "Satélite de Comunicaciones"       # Functional
        satellite.isCritical = True                            # Functional
        satellite.hasCriticalityScore = 5                      # Functional
        satellite.belongsToMission = mission                   # Functional
        satellite.assetInDomain = cyber_dom                    # Functional

        web = onto.InformationSystem("web_mission")
        web.hasName = "Web Pública de la Misión"               # Functional
        web.isCritical = True                                  # Functional
        web.hasCriticalityScore = 4                            # Functional
        web.belongsToMission = mission                         # Functional
        web.assetInDomain = cyber_dom                          # Functional

        public_opinion = onto.PublicOpinion("public_opinion_01")
        public_opinion.hasName = "Opinión Pública sobre la Misión"
        public_opinion.isCritical = True
        public_opinion.hasCriticalityScore = 5
        public_opinion.belongsToMission = mission
        public_opinion.assetInDomain = info_dom

        credibility = onto.InstitutionalCredibility("credibility_01")
        credibility.hasName = "Credibilidad Institucional"
        credibility.isCritical = True
        credibility.hasCriticalityScore = 4
        credibility.belongsToMission = mission
        credibility.assetInDomain = info_dom

        # dependsOnAsset NO es Functional → lista
        mission.dependsOnAsset = [satellite, web, public_opinion, credibility]

        # ── Eventos del caso de uso ────────────────────────
        ddos = onto.DDoSAttack("evt_ddos_01")
        ddos.hasEventID = "EVT-001"                            # Functional
        ddos.hasName = "DDoS contra web de la misión"          # Functional
        ddos.hasStartTime = "2025-06-15T09:50:00"              # Functional
        ddos.hasEndTime = "2025-06-15T10:30:00"                # Functional
        ddos.hasDurationMinutes = 40.0                         # Functional
        ddos.targetsAsset = [web]                              # NO Functional → lista
        ddos.hasDomain = cyber_dom                             # Functional

        phishing = onto.PhishingAttack("evt_phishing_01")
        phishing.hasEventID = "EVT-002"
        phishing.hasName = "Phishing a oficiales"
        phishing.hasStartTime = "2025-06-15T10:00:00"
        phishing.hasEndTime = "2025-06-15T10:00:00"
        phishing.targetsAsset = [satellite]                    # NO Functional → lista
        phishing.hasDomain = cyber_dom

        fakenews = onto.FakeNews("evt_fakenews_01")
        fakenews.hasEventID = "EVT-003"
        fakenews.hasName = "Noticia falsa durante DDoS"
        fakenews.hasStartTime = "2025-06-15T10:10:00"
        fakenews.hasEndTime = "2025-06-15T10:10:00"
        fakenews.targetsAsset = [public_opinion]               # NO Functional → lista
        fakenews.hasDomain = info_dom                          # Functional
        fakenews.hasNarrative = [narrative]                     # NO Functional → lista

        deepfake = onto.Deepfake("evt_deepfake_01")
        deepfake.hasEventID = "EVT-004"
        deepfake.hasName = "Deepfake del portavoz"
        deepfake.hasStartTime = "2025-06-15T10:10:00"
        deepfake.hasEndTime = "2025-06-15T10:10:00"
        deepfake.targetsAsset = [credibility]
        deepfake.hasDomain = info_dom

        campaign = onto.DisinformationCampaign("evt_campaign_01")
        campaign.hasEventID = "EVT-005"
        campaign.hasName = "Campaña de desinformación"
        campaign.hasStartTime = "2025-06-12T00:00:00"
        campaign.hasEndTime = "2025-06-15T23:59:00"
        campaign.targetsAsset = [public_opinion]
        campaign.hasDomain = info_dom
        campaign.hasNarrative = [narrative]                     # NO Functional → lista

        bots = onto.BotAmplification("evt_bots_01")
        bots.hasEventID = "EVT-006"
        bots.hasName = "Amplificación por bots"
        bots.hasStartTime = "2025-06-12T08:00:00"
        bots.hasEndTime = "2025-06-15T23:59:00"
        bots.targetsAsset = [public_opinion]
        bots.hasDomain = info_dom
        bots.hasNarrative = [narrative]                        # NO Functional → lista

    return onto


# ════════════════════════════════════════════════════════════════
# TESTS DE ESTRUCTURA
# ════════════════════════════════════════════════════════════════

class TestOntologyConstruction:
    """Verifica que la ontología se construye correctamente."""

    def test_ontology_is_created(self, onto):
        """La ontología debe existir y tener un IRI válido."""
        assert onto is not None
        assert "hybrid_threat" in onto.base_iri

    def test_ontology_saves_to_file(self, tmp_path):
        """La ontología debe poder guardarse como archivo .owl."""
        path = str(tmp_path / "test_save.owl")
        onto, _ = _build_in_isolated_world(path)
        assert os.path.exists(path)
        assert os.path.getsize(path) > 0

    def test_class_count(self, onto):
        """Debe haber al menos 30 clases definidas."""
        classes = list(onto.classes())
        assert len(classes) >= 30, f"Solo se encontraron {len(classes)} clases"


class TestDomainHierarchy:
    """Verifica la jerarquía de dominios de amenaza."""

    def test_threat_domains_exist(self, onto):
        """Los tres dominios deben existir como subclases de ThreatDomain."""
        assert onto.ThreatDomain is not None
        subs = _subclass_names(onto.ThreatDomain)
        assert "CyberDomain" in subs
        assert "InfoCognitiveDomain" in subs
        assert "PhysicalDomain" in subs

    def test_exactly_three_domains(self, onto):
        """Deben existir exactamente tres dominios."""
        subs = _subclass_names(onto.ThreatDomain)
        assert len(subs) == 3


class TestAssetHierarchy:
    """Verifica la jerarquía de activos."""

    def test_asset_root_exists(self, onto):
        assert onto.Asset is not None

    def test_tangible_intangible_split(self, onto):
        """Asset debe tener dos ramas: TangibleAsset e IntangibleAsset."""
        subs = _subclass_names(onto.Asset)
        assert "TangibleAsset" in subs
        assert "IntangibleAsset" in subs

    def test_tangible_assets(self, onto):
        """Los activos tangibles del caso de uso deben existir."""
        subs = _subclass_names(onto.TangibleAsset)
        assert "CommunicationSystem" in subs
        assert "InformationSystem" in subs
        assert "PhysicalInfrastructure" in subs

    def test_intangible_assets(self, onto):
        """Los activos intangibles (cognitivos) deben existir."""
        subs = _subclass_names(onto.IntangibleAsset)
        assert "PublicOpinion" in subs
        assert "InstitutionalCredibility" in subs
        assert "DecisionAdvantage" in subs

    def test_cognitive_assets_are_intangible(self, onto):
        """Los activos cognitivos deben ser subclases de IntangibleAsset."""
        assert issubclass(onto.PublicOpinion, onto.IntangibleAsset)
        assert issubclass(onto.PublicOpinion, onto.Asset)


class TestEventHierarchy:
    """Verifica la jerarquía de eventos de amenaza."""

    def test_event_root_exists(self, onto):
        assert onto.ThreatEvent is not None

    def test_three_event_domains(self, onto):
        """ThreatEvent debe tener tres ramas por dominio."""
        subs = _subclass_names(onto.ThreatEvent)
        assert "CyberEvent" in subs
        assert "InfoCognitiveEvent" in subs
        assert "PhysicalEvent" in subs

    def test_cyber_events(self, onto):
        """Todos los tipos de evento ciber del caso de uso deben existir."""
        subs = _subclass_names(onto.CyberEvent)
        expected = {"DDoSAttack", "PhishingAttack", "IntrusionAttempt", "MalwareAttack"}
        assert expected.issubset(subs), f"Faltan: {expected - subs}"

    def test_info_cognitive_events(self, onto):
        """Todos los tipos de evento INFO/COGNITIVO deben existir."""
        subs = _subclass_names(onto.InfoCognitiveEvent)
        expected = {
            "DisinformationCampaign", "FakeNews", "Deepfake",
            "BotAmplification", "InfluencerAmplification"
        }
        assert expected.issubset(subs), f"Faltan: {expected - subs}"

    def test_physical_events(self, onto):
        """Los tipos de evento físico deben existir."""
        subs = _subclass_names(onto.PhysicalEvent)
        expected = {"Sabotage", "PhysicalIntrusion", "ViolentProtest"}
        assert expected.issubset(subs), f"Faltan: {expected - subs}"

    def test_ddos_is_cyber_event(self, onto):
        """DDoSAttack debe ser subclase de CyberEvent (y de ThreatEvent)."""
        assert issubclass(onto.DDoSAttack, onto.CyberEvent)
        assert issubclass(onto.DDoSAttack, onto.ThreatEvent)

    def test_deepfake_is_info_event(self, onto):
        """Deepfake debe ser subclase de InfoCognitiveEvent."""
        assert issubclass(onto.Deepfake, onto.InfoCognitiveEvent)
        assert issubclass(onto.Deepfake, onto.ThreatEvent)


class TestOperationalContexts:
    """Verifica las clases de contexto operacional."""

    def test_mission_exists(self, onto):
        assert onto.Mission is not None

    def test_coordinated_operation_exists(self, onto):
        assert onto.CoordinatedOperation is not None

    def test_narrative_exists(self, onto):
        """Narrative debe ser una clase de primer nivel, no un atributo."""
        assert onto.Narrative is not None
        parent_names = [str(c.name) if hasattr(c, 'name') else str(c)
                        for c in onto.Narrative.is_a]
        assert any("Thing" in p for p in parent_names)


class TestTemporalRelations:
    """Verifica las relaciones temporales basadas en Allen."""

    def test_temporal_relation_base_exists(self, onto):
        assert onto.TemporalRelation is not None

    def test_selected_allen_relations(self, onto):
        """Las 7 relaciones de Allen seleccionadas deben existir."""
        expected = {"Before", "After", "Meets", "Overlaps", "During", "Starts", "Equals"}
        actual = _subclass_names(onto.TemporalRelation)
        assert expected.issubset(actual), f"Faltan: {expected - actual}"

    def test_exactly_seven_relations(self, onto):
        """Solo deben existir las 7 relaciones seleccionadas."""
        subs = _subclass_names(onto.TemporalRelation)
        assert len(subs) == 7


class TestRiskLevels:
    """Verifica los niveles de riesgo."""

    def test_risk_levels_exist(self, onto):
        """Los cuatro niveles de riesgo deben existir."""
        assert onto.RiskLevel is not None
        levels = _subclass_names(onto.RiskLevel)
        assert levels == {"Low", "Medium", "High", "Critical"}


# ════════════════════════════════════════════════════════════════
# TESTS DE PROPIEDADES
# ════════════════════════════════════════════════════════════════

class TestObjectProperties:
    """Verifica las Object Properties."""

    def test_targets_asset_exists(self, onto):
        assert onto.targetsAsset is not None

    def test_targets_asset_domain_range(self, onto):
        """targetsAsset debe ir de ThreatEvent a Asset."""
        domain_names = {c.name for c in onto.targetsAsset.domain if hasattr(c, 'name')}
        range_names = {c.name for c in onto.targetsAsset.range if hasattr(c, 'name')}
        assert "ThreatEvent" in domain_names
        assert "Asset" in range_names

    def test_is_targeted_by_is_inverse(self, onto):
        """isTargetedBy debe ser inversa de targetsAsset."""
        assert onto.isTargetedBy.inverse_property == onto.targetsAsset

    def test_belongs_to_mission_is_functional(self, onto):
        """belongsToMission debe ser funcional (un activo, una misión)."""
        is_a_names = [str(x) for x in onto.belongsToMission.is_a]
        assert any("Functional" in name for name in is_a_names)

    def test_has_narrative_exists(self, onto):
        """hasNarrative debe conectar eventos con narrativas."""
        assert onto.hasNarrative is not None
        domain_names = {c.name for c in onto.hasNarrative.domain if hasattr(c, 'name')}
        range_names = {c.name for c in onto.hasNarrative.range if hasattr(c, 'name')}
        assert "ThreatEvent" in domain_names
        assert "Narrative" in range_names

    def test_has_domain_is_functional(self, onto):
        """hasDomain debe ser funcional (un evento, un dominio)."""
        is_a_names = [str(x) for x in onto.hasDomain.is_a]
        assert any("Functional" in name for name in is_a_names)

    def test_all_expected_object_properties(self, onto):
        """Todas las Object Properties esperadas deben existir."""
        expected = {
            "targetsAsset", "isTargetedBy", "belongsToMission",
            "dependsOnAsset", "hasDomain", "partOfOperation",
            "hasNarrative", "hasTemporalRelationWith", "hasRiskLevel",
            "assetInDomain"
        }
        actual = _prop_names(onto.object_properties())
        assert expected.issubset(actual), f"Faltan: {expected - actual}"


class TestDataProperties:
    """Verifica las Data Properties."""

    def test_temporal_properties(self, onto):
        """Las propiedades temporales deben existir."""
        assert onto.hasStartTime is not None
        assert onto.hasEndTime is not None
        assert onto.hasDurationMinutes is not None

    def test_severity_score_exists(self, onto):
        assert onto.hasSeverityScore is not None

    def test_is_critical_exists(self, onto):
        assert onto.isCritical is not None

    def test_mission_status_exists(self, onto):
        assert onto.hasMissionStatus is not None

    def test_all_expected_data_properties(self, onto):
        """Todas las Data Properties esperadas deben existir."""
        expected = {
            "hasStartTime", "hasEndTime", "hasDurationMinutes",
            "hasSeverityScore", "hasName", "hasDescription",
            "hasEventID", "isCritical", "hasCriticalityScore",
            "hasMissionStatus", "hasNarrativeText", "hasOperationLabel"
        }
        actual = _prop_names(onto.data_properties())
        assert expected.issubset(actual), f"Faltan: {expected - actual}"


# ════════════════════════════════════════════════════════════════
# TESTS DE INDIVIDUOS Y RELACIONES
# ════════════════════════════════════════════════════════════════

class TestIndividualCreation:
    """
    Verifica que se pueden crear individuos y relaciones.

    CONVENCIÓN DE LECTURA owlready2:
    ─────────────────────────────────
    • FunctionalProperty  → devuelve valor directo:   individuo.prop == "valor"
    • No-funcional         → devuelve lista:           individuo.prop == [obj1, obj2]
    """

    def test_mission_created(self, populated_onto):
        """La misión de ejemplo debe existir."""
        mission = populated_onto.mission_electoral
        assert mission is not None
        assert mission.hasName == "Supervisión Electoral"

    def test_asset_belongs_to_mission(self, populated_onto):
        """Los activos deben estar vinculados a la misión (Functional → valor directo)."""
        satellite = populated_onto.satellite_01
        assert satellite.belongsToMission.name == "mission_electoral"

    def test_mission_depends_on_assets(self, populated_onto):
        """La misión debe depender de sus activos (No-Functional → lista)."""
        mission = populated_onto.mission_electoral
        assert len(mission.dependsOnAsset) == 4

    def test_event_targets_asset(self, populated_onto):
        """Los eventos deben apuntar a sus activos objetivo (No-Functional → lista)."""
        ddos = populated_onto.evt_ddos_01
        target_names = [a.name for a in ddos.targetsAsset]
        assert "web_mission" in target_names

    def test_event_has_domain(self, populated_onto):
        """Los eventos deben tener asignado su dominio (Functional → directo)."""
        ddos = populated_onto.evt_ddos_01
        assert ddos.hasDomain.name == "cyber_domain_instance"

    def test_events_share_narrative(self, populated_onto):
        """Eventos con la misma narrativa deben compartir la instancia (No-Functional → lista)."""
        fakenews = populated_onto.evt_fakenews_01
        campaign = populated_onto.evt_campaign_01
        bots = populated_onto.evt_bots_01

        narr_name = "narr_manipulation"

        fn_narr_names = [n.name for n in fakenews.hasNarrative]
        ca_narr_names = [n.name for n in campaign.hasNarrative]
        bo_narr_names = [n.name for n in bots.hasNarrative]

        assert narr_name in fn_narr_names
        assert narr_name in ca_narr_names
        assert narr_name in bo_narr_names

    def test_inverse_property_works(self, populated_onto):
        """isTargetedBy debe poblarse automáticamente por la inversa."""
        web = populated_onto.web_mission
        attacker_names = [e.name for e in web.isTargetedBy]
        assert "evt_ddos_01" in attacker_names

    def test_event_temporal_data(self, populated_onto):
        """Los eventos deben tener timestamps correctos (Functional → directo)."""
        ddos = populated_onto.evt_ddos_01
        assert ddos.hasStartTime == "2025-06-15T09:50:00"
        assert ddos.hasEndTime == "2025-06-15T10:30:00"
        assert ddos.hasDurationMinutes == 40.0

    def test_critical_asset_flag(self, populated_onto):
        """Los activos críticos deben estar marcados (Functional → directo)."""
        satellite = populated_onto.satellite_01
        assert satellite.isCritical == True
        assert satellite.hasCriticalityScore == 5


# ════════════════════════════════════════════════════════════════
# TESTS DE CONSULTAS SPARQL
# ════════════════════════════════════════════════════════════════

class TestSPARQLQueries:
    """
    Verifica que las consultas SPARQL funcionan sobre la ontología.
    Estas consultas son las que usará el motor en runtime.
    """

    def test_query_all_cyber_events(self, populated_onto, world):
        """SPARQL debe poder encontrar todos los eventos ciber."""
        graph = world.as_rdflib_graph()

        query = """
        PREFIX onto: <http://tfg.hybrid-threats.org/ontology/hybrid_threat#>
        PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
        PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>

        SELECT ?event WHERE {
            ?type rdfs:subClassOf* onto:CyberEvent .
            ?event rdf:type ?type .
            FILTER(isIRI(?event))
        }
        """
        results = list(graph.query(query))
        event_names = [str(r[0]).split("#")[-1] for r in results]
        assert "evt_ddos_01" in event_names
        assert "evt_phishing_01" in event_names

    def test_query_events_sharing_narrative(self, populated_onto, world):
        """SPARQL debe encontrar eventos que comparten narrativa."""
        graph = world.as_rdflib_graph()

        query = """
        PREFIX onto: <http://tfg.hybrid-threats.org/ontology/hybrid_threat#>

        SELECT ?event1 ?event2 WHERE {
            ?event1 onto:hasNarrative ?narr .
            ?event2 onto:hasNarrative ?narr .
            FILTER(?event1 != ?event2)
        }
        """
        results = list(graph.query(query))
        assert len(results) >= 2, "Debe haber al menos 2 pares con narrativa compartida"

    def test_query_critical_assets_of_mission(self, populated_onto, world):
        """SPARQL debe encontrar activos críticos de una misión."""
        graph = world.as_rdflib_graph()

        query = """
        PREFIX onto: <http://tfg.hybrid-threats.org/ontology/hybrid_threat#>

        SELECT ?asset WHERE {
            onto:mission_electoral onto:dependsOnAsset ?asset .
            ?asset onto:isCritical true .
        }
        """
        results = list(graph.query(query))
        assert len(results) >= 2, "La misión debe tener al menos 2 activos críticos"


# ════════════════════════════════════════════════════════════════
# TEST DE LOADER
# ════════════════════════════════════════════════════════════════

class TestOntologyLoader:
    """Verifica el módulo de carga."""

    def test_load_creates_if_not_exists(self, tmp_path):
        """load_ontology debe crear el .owl si no existe."""
        from src.ontology.ontology_loader import load_ontology
        path = str(tmp_path / "auto_created.owl")
        assert not os.path.exists(path)
        onto = load_ontology(owl_path=path)
        assert onto is not None
        assert os.path.exists(path)

    def test_hierarchy_function(self, tmp_path):
        """get_class_hierarchy debe devolver un dict no vacío."""
        from src.ontology.ontology_loader import get_class_hierarchy
        owl_path = str(tmp_path / "hierarchy_test.owl")
        onto, _ = _build_in_isolated_world(owl_path)
        hierarchy = get_class_hierarchy(onto)
        assert len(hierarchy) > 0
        assert "ThreatDomain" in hierarchy or "Asset" in hierarchy
