"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 2C — POBLADOR DE LA ONTOLOGÍA (Dataclasses → OWL)
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo implementa la segunda mitad del pipeline de ingesta:

  JSON → ScenarioData (dataclass) → Ontología OWL (este módulo)

Toma las estructuras de datos validadas (Módulo 2A) y crea los
individuos correspondientes en la ontología OWL (Módulo 1), estableciendo
todas las relaciones semánticas (Object Properties y Data Properties).

RESPONSABILIDADES:
──────────────────
1. Crear individuos OWL para cada activo, narrativa, evento y misión.
2. Crear las instancias singleton de dominio (CyberDomain, etc.)
3. Establecer todas las relaciones entre individuos.
4. Mapear EventTypeEnum a la clase OWL concreta correcta.

DECISIÓN DE DISEÑO:
───────────────────
• Los individuos de dominio (cyber_domain, info_domain, physical_domain)
  se crean como singletons — solo existe una instancia de cada uno.
  Esto es correcto porque los dominios son conceptos fijos del marco
  teórico, no entidades variables del escenario.

• El mapeo event_type→clase OWL se hace con getattr(onto, type_name),
  lo que requiere que los valores de EventTypeEnum coincidan exactamente
  con los nombres de las clases OWL. Esta convención evita mantener un
  diccionario de mapeo separado que podría desincronizarse.
════════════════════════════════════════════════════════════════════════════════
"""

from src.models import (
    ScenarioData,
    MissionData,
    AssetData,
    NarrativeData,
    EventData,
    ThreatDomainEnum,
)


# Mapeo dominio enum → nombre de clase OWL de dominio
_DOMAIN_OWL_CLASS = {
    ThreatDomainEnum.CYBER: "CyberDomain",
    ThreatDomainEnum.INFO_COGNITIVE: "InfoCognitiveDomain",
    ThreatDomainEnum.PHYSICAL: "PhysicalDomain",
}

# Nombres de los individuos singleton de dominio
_DOMAIN_INSTANCE_NAME = {
    ThreatDomainEnum.CYBER: "domain_cyber",
    ThreatDomainEnum.INFO_COGNITIVE: "domain_info_cognitive",
    ThreatDomainEnum.PHYSICAL: "domain_physical",
}


def populate_ontology(onto, scenario: ScenarioData) -> dict:
    """
    Puebla la ontología con los individuos del escenario.

    Parameters
    ----------
    onto : owlready2.Ontology
        Ontología construida por el Módulo 1.
    scenario : ScenarioData
        Escenario validado con misión, activos y eventos.

    Returns
    -------
    dict
        Registro de individuos creados, organizado por tipo.
        Claves: "domains", "mission", "assets", "narratives", "events".
        Útil para acceso rápido sin consultas SPARQL.
    """
    registry = {
        "domains": {},
        "mission": None,
        "assets": {},
        "narratives": {},
        "events": {},
    }

    with onto:
        # 1. Crear singletons de dominio
        _create_domain_instances(onto, registry)

        # 2. Crear narrativas (antes que eventos, porque los eventos las referencian)
        for narr_data in scenario.mission.narratives:
            _create_narrative(onto, narr_data, registry)

        # 3. Crear misión
        _create_mission(onto, scenario.mission, registry)

        # 4. Crear activos y vincularlos a la misión
        for asset_data in scenario.mission.assets:
            _create_asset(onto, asset_data, registry)

        # 5. Vincular misión → activos (dependsOnAsset)
        mission_owl = registry["mission"]
        mission_owl.dependsOnAsset = list(registry["assets"].values())

        # 6. Crear eventos y vincularlos
        for event_data in scenario.events:
            _create_event(onto, event_data, registry)

    return registry


def _create_domain_instances(onto, registry: dict):
    """
    Crea los tres individuos singleton de dominio.

    Se crean siempre los tres aunque el escenario no use todos,
    porque los dominios son parte del marco teórico fijo.
    """
    for domain_enum, owl_class_name in _DOMAIN_OWL_CLASS.items():
        owl_class = getattr(onto, owl_class_name)
        instance_name = _DOMAIN_INSTANCE_NAME[domain_enum]
        instance = owl_class(instance_name)
        registry["domains"][domain_enum] = instance


def _create_narrative(onto, narr_data: NarrativeData, registry: dict):
    """Crea un individuo OWL de tipo Narrative."""
    narr = onto.Narrative(narr_data.narrative_id)
    narr.hasNarrativeText = narr_data.text
    narr.hasName = narr_data.text[:80]  # Nombre truncado para display
    registry["narratives"][narr_data.narrative_id] = narr


def _create_mission(onto, mission_data: MissionData, registry: dict):
    """Crea un individuo OWL de tipo Mission."""
    mission = onto.Mission(mission_data.mission_id)
    mission.hasName = mission_data.name
    mission.hasMissionStatus = "NOMINAL"
    registry["mission"] = mission


def _create_asset(onto, asset_data: AssetData, registry: dict):
    """
    Crea un individuo OWL del tipo de activo correcto y establece
    todas sus propiedades y relaciones.

    El tipo concreto se resuelve dinámicamente con getattr(onto, asset_type),
    lo que requiere que asset_type coincida con un nombre de clase OWL.
    """
    # Resolver clase OWL dinámica
    owl_class = getattr(onto, asset_data.asset_type, None)
    if owl_class is None:
        raise ValueError(
            f"Tipo de activo '{asset_data.asset_type}' no encontrado "
            f"en la ontología. Tipos válidos: CommunicationSystem, "
            f"InformationSystem, PhysicalInfrastructure, PublicOpinion, "
            f"InstitutionalCredibility, DecisionAdvantage"
        )

    asset = owl_class(asset_data.asset_id)
    asset.hasName = asset_data.name
    asset.isCritical = asset_data.is_critical
    asset.hasCriticalityScore = asset_data.criticality_score
    asset.assetInDomain = registry["domains"][asset_data.domain]

    # Vincular al misión (Functional → directo)
    if registry["mission"] is not None:
        asset.belongsToMission = registry["mission"]

    registry["assets"][asset_data.asset_id] = asset


def _create_event(onto, event_data: EventData, registry: dict):
    """
    Crea un individuo OWL del tipo de evento correcto y establece
    todas sus propiedades y relaciones.

    El tipo se mapea desde EventTypeEnum.value (que contiene el
    nombre exacto de la clase OWL, e.g., "DDoSAttack").
    """
    # Resolver clase OWL por nombre del tipo de evento
    owl_class_name = event_data.event_type.value
    owl_class = getattr(onto, owl_class_name, None)
    if owl_class is None:
        raise ValueError(
            f"Tipo de evento '{owl_class_name}' no encontrado en la ontología"
        )

    event = owl_class(event_data.event_id)

    # Data Properties (Functional → directo)
    event.hasEventID = event_data.event_id
    event.hasName = event_data.name
    event.hasStartTime = event_data.start_time
    event.hasEndTime = event_data.end_time
    event.hasDurationMinutes = event_data.duration_minutes
    if event_data.description:
        event.hasDescription = event_data.description

    # Object Property: dominio (Functional → directo)
    event.hasDomain = registry["domains"][event_data.domain]

    # Object Property: activos objetivo (No-Functional → lista)
    target_assets = []
    for asset_id in event_data.target_asset_ids:
        if asset_id in registry["assets"]:
            target_assets.append(registry["assets"][asset_id])
    if target_assets:
        event.targetsAsset = target_assets

    # Object Property: narrativas (No-Functional → lista)
    narr_refs = []
    for narr_id in event_data.narrative_ids:
        if narr_id in registry["narratives"]:
            narr_refs.append(registry["narratives"][narr_id])
    if narr_refs:
        event.hasNarrative = narr_refs

    registry["events"][event_data.event_id] = event
