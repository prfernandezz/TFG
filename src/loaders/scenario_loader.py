"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 2B — CARGADOR DE ESCENARIOS (JSON → Dataclasses)
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo implementa la primera mitad del pipeline de ingesta:

  JSON → ScenarioData (dataclass validada) → Ontología OWL

La separación en dos pasos (JSON→dataclass y dataclass→OWL) sigue el
principio de responsabilidad única y permite:

1. Validar los datos de entrada ANTES de tocar la ontología
2. Reutilizar el cargador con fuentes que no sean JSON (APIs, CSV...)
3. Testear la validación independientemente de la ontología

FORMATO JSON ESPERADO:
──────────────────────
Ver data/scenario_electoral.json para un ejemplo completo.
La estructura es:
{
  "scenario_id": "...",
  "description": "...",
  "mission": {
    "mission_id": "...",
    "name": "...",
    "critical_window_hours": 4.0,
    "narratives": [ {"narrative_id": "...", "text": "..."} ],
    "assets": [ {"asset_id": "...", "name": "...", ...} ]
  },
  "events": [ {"event_id": "...", "event_type": "...", ...} ]
}
════════════════════════════════════════════════════════════════════════════════
"""

import json
from pathlib import Path
from typing import Union

from src.models import (
    ScenarioData,
    MissionData,
    AssetData,
    NarrativeData,
    EventData,
    ThreatDomainEnum,
    EventTypeEnum,
)


def load_scenario_from_json(source: Union[str, Path, dict]) -> ScenarioData:
    """
    Carga un escenario completo desde JSON.

    Acepta tres tipos de entrada:
    - str/Path: ruta a un fichero .json
    - dict: diccionario ya parseado (útil para tests)

    Cada entidad se valida al construir su dataclass correspondiente.
    Si algún campo es inválido, se lanza ValueError con mensaje
    descriptivo que incluye el ID de la entidad problemática.

    Parameters
    ----------
    source : str | Path | dict
        Fichero JSON, ruta, o diccionario.

    Returns
    -------
    ScenarioData
        Escenario completo validado y listo para el motor.

    Raises
    ------
    ValueError
        Si algún campo obligatorio falta o tiene un valor inválido.
    FileNotFoundError
        Si la ruta no existe.
    json.JSONDecodeError
        Si el fichero no es JSON válido.
    """
    if isinstance(source, dict):
        raw = source
    else:
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"Fichero no encontrado: {path}")
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)

    return _parse_scenario(raw)


def _parse_scenario(raw: dict) -> ScenarioData:
    """Parsea el diccionario raíz del escenario."""
    _require_fields(raw, ["scenario_id", "description", "mission", "events"],
                    context="scenario")

    mission = _parse_mission(raw["mission"])
    events = [_parse_event(e) for e in raw["events"]]

    return ScenarioData(
        scenario_id=raw["scenario_id"],
        description=raw["description"],
        mission=mission,
        events=events,
    )


def _parse_mission(raw: dict) -> MissionData:
    """Parsea la sección de misión."""
    _require_fields(raw, ["mission_id", "name", "assets"], context="mission")

    narratives = [
        _parse_narrative(n) for n in raw.get("narratives", [])
    ]
    assets = [_parse_asset(a) for a in raw["assets"]]

    return MissionData(
        mission_id=raw["mission_id"],
        name=raw["name"],
        assets=assets,
        narratives=narratives,
        critical_window_hours=raw.get("critical_window_hours", 4.0),
    )


def _parse_narrative(raw: dict) -> NarrativeData:
    """Parsea una narrativa."""
    _require_fields(raw, ["narrative_id", "text"], context="narrative")
    return NarrativeData(
        narrative_id=raw["narrative_id"],
        text=raw["text"],
    )


def _parse_asset(raw: dict) -> AssetData:
    """Parsea un activo."""
    _require_fields(
        raw,
        ["asset_id", "name", "asset_type", "domain",
         "is_critical", "criticality_score", "mission_id"],
        context=f"asset '{raw.get('asset_id', '?')}'"
    )
    return AssetData(
        asset_id=raw["asset_id"],
        name=raw["name"],
        asset_type=raw["asset_type"],
        domain=ThreatDomainEnum(raw["domain"]),
        is_critical=raw["is_critical"],
        criticality_score=raw["criticality_score"],
        mission_id=raw["mission_id"],
    )


def _parse_event(raw: dict) -> EventData:
    """Parsea un evento de amenaza."""
    _require_fields(
        raw,
        ["event_id", "name", "event_type", "start_time", "end_time"],
        context=f"event '{raw.get('event_id', '?')}'"
    )
    return EventData(
        event_id=raw["event_id"],
        name=raw["name"],
        event_type=EventTypeEnum(raw["event_type"]),
        start_time=raw["start_time"],
        end_time=raw["end_time"],
        target_asset_ids=raw.get("target_asset_ids", []),
        narrative_ids=raw.get("narrative_ids", []),
        description=raw.get("description", ""),
        operation_label=raw.get("operation_label"),
    )


def _require_fields(data: dict, fields: list[str], context: str = ""):
    """
    Valida que todos los campos obligatorios están presentes.

    Lanza ValueError con mensaje descriptivo si falta alguno,
    facilitando la depuración de ficheros JSON mal formados.
    """
    missing = [f for f in fields if f not in data]
    if missing:
        ctx = f" en {context}" if context else ""
        raise ValueError(
            f"Campos obligatorios ausentes{ctx}: {', '.join(missing)}"
        )
