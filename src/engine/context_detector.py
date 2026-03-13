"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 4 — DETECTOR DE CONTEXTO COMPARTIDO (Bloque 2 de reglas)
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
El contexto compartido es el segundo pilar (tras las relaciones temporales)
para detectar coordinación entre eventos de amenaza. Dos eventos que
comparten contexto tienen mayor probabilidad de pertenecer a la misma
operación adversaria, incluso si su relación temporal es débil.

El Bloque 2 del motor evalúa cuatro dimensiones de contexto compartido:

1. OBJETIVO COMPARTIDO (Shared Target):
   Dos eventos atacan el mismo activo, o activos que pertenecen al mismo
   propietario (misma misión). Ejemplo: "El DDoS y la FakeNews afectan
   ambos a activos de la misión electoral".

2. MISIÓN COMPARTIDA (Shared Mission):
   Dos eventos afectan a activos de la misma misión. Es una versión más
   amplia de "objetivo compartido" — no requiere el mismo activo exacto,
   solo que ambos activos pertenezcan a la misma misión.

3. NARRATIVA COMPARTIDA (Shared Narrative):
   Dos eventos están asociados a la misma narrativa de desinformación.
   Esto es especialmente relevante para el dominio INFO/COGNITIVO, donde
   una campaña, sus bots y las fake news comparten la misma narrativa
   aunque ataquen activos diferentes.
   Ejemplo: "La campaña y los bots tienen la misma narrativa".

4. OPERACIÓN COMPARTIDA (Shared Operation Label):
   Dos eventos llevan la misma etiqueta de operación asignada por
   inteligencia previa. Esta es la señal más fuerte de contexto
   compartido porque es una atribución explícita, no inferida.

IMPORTANCIA PARA LA COORDINACIÓN (Bloque 4):
─────────────────────────────────────────────
El contexto compartido NO implica coordinación por sí solo. Un DDoS
y una fake news pueden compartir misión pero ser ataques independientes.
La coordinación (Bloque 4) requiere ADEMÁS proximidad temporal.

Sin embargo, el contexto compartido es un requisito previo: dos eventos
que no comparten ningún contexto no se consideran coordinados aunque
sean simultáneos (podrían ser coincidencia o actores distintos).

DECISIONES DE DISEÑO:
─────────────────────
• Cada dimensión se evalúa independientemente y se almacena como una
  "razón de contexto" (ContextReason). El Bloque 4 puede luego ponderar
  la fuerza de la evidencia según cuántas dimensiones coinciden.
• Se trabaja sobre los dataclasses (EventData, ScenarioData) en lugar
  de consultar la ontología OWL, por rendimiento. La ontología se usa
  como fuente de verdad para verificación, no para cómputo en hot path.

REFERENCIAS:
────────────
• MITRE ATT&CK — Campaign and Group identification
• STIX 2.1 — Relationship objects for threat intelligence correlation
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from src.models import EventData, ScenarioData, AssetData


# ════════════════════════════════════════════════════════════════
# TIPOS DE CONTEXTO COMPARTIDO
# ════════════════════════════════════════════════════════════════

class ContextType(str, Enum):
    """
    Dimensiones de contexto compartido entre dos eventos.
    Cada tipo representa una razón distinta por la que dos eventos
    pueden estar relacionados operativamente.
    """
    SHARED_TARGET = "SHARED_TARGET"
    """Ambos eventos atacan exactamente el mismo activo."""

    SHARED_MISSION = "SHARED_MISSION"
    """Ambos eventos atacan activos de la misma misión (pero no necesariamente el mismo activo)."""

    SHARED_NARRATIVE = "SHARED_NARRATIVE"
    """Ambos eventos están asociados a la misma narrativa de desinformación."""

    SHARED_OPERATION = "SHARED_OPERATION"
    """Ambos eventos llevan la misma etiqueta de operación (atribución explícita)."""


# ════════════════════════════════════════════════════════════════
# RESULTADO DE CONTEXTO COMPARTIDO
# ════════════════════════════════════════════════════════════════

@dataclass
class ContextMatch:
    """
    Registro de una coincidencia de contexto entre dos eventos.

    Attributes
    ----------
    event_a_id : str
        ID del primer evento.
    event_b_id : str
        ID del segundo evento.
    context_type : ContextType
        Tipo de contexto compartido.
    detail : str
        Detalle específico de la coincidencia (e.g., nombre del activo
        compartido, texto de la narrativa).
    description : str
        Descripción legible para informes de analista.
    """
    event_a_id: str
    event_b_id: str
    context_type: ContextType
    detail: str
    description: str


@dataclass
class SharedContextResult:
    """
    Resultado completo del análisis de contexto compartido para un par.

    Attributes
    ----------
    event_a_id : str
        ID del primer evento.
    event_b_id : str
        ID del segundo evento.
    matches : list[ContextMatch]
        Lista de coincidencias encontradas (puede haber múltiples
        dimensiones de contexto compartido para el mismo par).
    context_strength : int
        Número de dimensiones de contexto compartido (0-4).
        A mayor valor, mayor evidencia de relación operativa.
    """
    event_a_id: str
    event_b_id: str
    matches: list[ContextMatch] = field(default_factory=list)

    @property
    def context_strength(self) -> int:
        """Número de dimensiones de contexto compartido."""
        return len(self.matches)

    @property
    def has_shared_context(self) -> bool:
        """True si hay al menos una dimensión de contexto compartido."""
        return len(self.matches) > 0

    @property
    def context_types(self) -> set[ContextType]:
        """Conjunto de tipos de contexto encontrados."""
        return {m.context_type for m in self.matches}


# ════════════════════════════════════════════════════════════════
# DETECTOR DE CONTEXTO COMPARTIDO
# ════════════════════════════════════════════════════════════════

class SharedContextDetector:
    """
    Analiza pares de eventos para detectar dimensiones de contexto
    compartido según las cuatro dimensiones definidas.

    El detector necesita acceso al ScenarioData para resolver
    referencias (asset_ids → AssetData, narrative_ids → NarrativeData).
    """

    def __init__(self, scenario: ScenarioData):
        """
        Parameters
        ----------
        scenario : ScenarioData
            Escenario completo con misión, activos y narrativas.
            Se usa para resolver IDs de activos y narrativas.
        """
        self.scenario = scenario

        # Pre-construir índices para búsqueda O(1)
        # Mapeo: asset_id → AssetData
        self._asset_map: dict[str, AssetData] = {
            a.asset_id: a for a in scenario.mission.assets
        }
        # Mapeo: asset_id → mission_id
        self._asset_to_mission: dict[str, str] = {
            a.asset_id: a.mission_id for a in scenario.mission.assets
        }

    def analyze_pair(
        self, event_a: EventData, event_b: EventData
    ) -> SharedContextResult:
        """
        Evalúa las cuatro dimensiones de contexto compartido
        para un par de eventos.

        Parameters
        ----------
        event_a, event_b : EventData
            Par de eventos a analizar.

        Returns
        -------
        SharedContextResult
            Resultado con todas las coincidencias encontradas.
        """
        matches = []

        # Dimensión 1: Objetivo compartido
        shared_targets = self._check_shared_targets(event_a, event_b)
        matches.extend(shared_targets)

        # Dimensión 2: Misión compartida
        shared_mission = self._check_shared_mission(event_a, event_b)
        matches.extend(shared_mission)

        # Dimensión 3: Narrativa compartida
        shared_narrative = self._check_shared_narrative(event_a, event_b)
        matches.extend(shared_narrative)

        # Dimensión 4: Operación compartida
        shared_operation = self._check_shared_operation(event_a, event_b)
        matches.extend(shared_operation)

        return SharedContextResult(
            event_a_id=event_a.event_id,
            event_b_id=event_b.event_id,
            matches=matches,
        )

    def analyze_all_pairs(
        self, events: list[EventData]
    ) -> list[SharedContextResult]:
        """
        Evalúa contexto compartido para todos los pares de eventos.

        Parameters
        ----------
        events : list[EventData]
            Lista de eventos.

        Returns
        -------
        list[SharedContextResult]
            Resultados para cada par (i, j) con i < j.
            Solo incluye pares con al menos una coincidencia.
        """
        results = []
        for i in range(len(events)):
            for j in range(i + 1, len(events)):
                result = self.analyze_pair(events[i], events[j])
                if result.has_shared_context:
                    results.append(result)
        return results

    # ────────────────────────────────────────────────────────
    # Dimensión 1: Objetivo compartido
    # ────────────────────────────────────────────────────────

    def _check_shared_targets(
        self, event_a: EventData, event_b: EventData
    ) -> list[ContextMatch]:
        """
        Verifica si dos eventos atacan al menos un activo en común.

        Compara los target_asset_ids de ambos eventos buscando
        intersección. Cada activo compartido genera un ContextMatch
        independiente (un par podría compartir múltiples targets).
        """
        matches = []
        common_ids = set(event_a.target_asset_ids) & set(event_b.target_asset_ids)

        for asset_id in common_ids:
            asset = self._asset_map.get(asset_id)
            asset_name = asset.name if asset else asset_id
            matches.append(ContextMatch(
                event_a_id=event_a.event_id,
                event_b_id=event_b.event_id,
                context_type=ContextType.SHARED_TARGET,
                detail=asset_id,
                description=(
                    f'"{event_a.name}" y "{event_b.name}" atacan ambos '
                    f'al mismo activo: "{asset_name}"'
                ),
            ))

        return matches

    # ────────────────────────────────────────────────────────
    # Dimensión 2: Misión compartida
    # ────────────────────────────────────────────────────────

    def _check_shared_mission(
        self, event_a: EventData, event_b: EventData
    ) -> list[ContextMatch]:
        """
        Verifica si dos eventos atacan activos de la misma misión.

        A diferencia de shared_target, aquí no se requiere el mismo
        activo exacto. Basta con que ambos activos pertenezcan a la
        misma misión.

        NOTA: No se genera si ya hay SHARED_TARGET, ya que shared_target
        implica shared_mission (evita redundancia en el informe).
        Sin embargo, se genera si los activos son DISTINTOS pero de
        la misma misión.
        """
        matches = []

        missions_a = {
            self._asset_to_mission.get(aid)
            for aid in event_a.target_asset_ids
            if self._asset_to_mission.get(aid) is not None
        }
        missions_b = {
            self._asset_to_mission.get(aid)
            for aid in event_b.target_asset_ids
            if self._asset_to_mission.get(aid) is not None
        }
        common_missions = missions_a & missions_b

        if not common_missions:
            return matches

        # Solo reportar si los activos son distintos
        # (si son iguales, ya se reportó como SHARED_TARGET)
        common_targets = set(event_a.target_asset_ids) & set(event_b.target_asset_ids)
        has_different_targets = (
            set(event_a.target_asset_ids) != set(event_b.target_asset_ids)
        )

        if has_different_targets:
            for mission_id in common_missions:
                matches.append(ContextMatch(
                    event_a_id=event_a.event_id,
                    event_b_id=event_b.event_id,
                    context_type=ContextType.SHARED_MISSION,
                    detail=mission_id,
                    description=(
                        f'"{event_a.name}" y "{event_b.name}" afectan '
                        f'a activos de la misma misión: "{mission_id}"'
                    ),
                ))

        return matches

    # ────────────────────────────────────────────────────────
    # Dimensión 3: Narrativa compartida
    # ────────────────────────────────────────────────────────

    def _check_shared_narrative(
        self, event_a: EventData, event_b: EventData
    ) -> list[ContextMatch]:
        """
        Verifica si dos eventos comparten al menos una narrativa
        de desinformación.

        Las narrativas se comparan por ID (referencia a la misma
        instancia semántica), no por texto. Esto es correcto porque
        en la ontología, la narrativa es un individuo con identidad
        propia — dos eventos con el mismo narrative_id apuntan a la
        misma entidad semántica.
        """
        matches = []
        common_narrs = set(event_a.narrative_ids) & set(event_b.narrative_ids)

        for narr_id in common_narrs:
            narr_data = self.scenario.get_narrative_by_id(narr_id)
            narr_text = narr_data.text if narr_data else narr_id
            # Truncar texto largo para el informe
            narr_display = narr_text[:60] + "..." if len(narr_text) > 60 else narr_text

            matches.append(ContextMatch(
                event_a_id=event_a.event_id,
                event_b_id=event_b.event_id,
                context_type=ContextType.SHARED_NARRATIVE,
                detail=narr_id,
                description=(
                    f'"{event_a.name}" y "{event_b.name}" comparten '
                    f'la narrativa: "{narr_display}"'
                ),
            ))

        return matches

    # ────────────────────────────────────────────────────────
    # Dimensión 4: Operación compartida
    # ────────────────────────────────────────────────────────

    def _check_shared_operation(
        self, event_a: EventData, event_b: EventData
    ) -> list[ContextMatch]:
        """
        Verifica si dos eventos llevan la misma etiqueta de operación.

        Esta es la señal más fuerte de contexto compartido porque es
        una atribución explícita por parte del analista o del feed de
        inteligencia, no una inferencia del motor.
        """
        matches = []

        if (event_a.operation_label
                and event_b.operation_label
                and event_a.operation_label == event_b.operation_label):
            matches.append(ContextMatch(
                event_a_id=event_a.event_id,
                event_b_id=event_b.event_id,
                context_type=ContextType.SHARED_OPERATION,
                detail=event_a.operation_label,
                description=(
                    f'"{event_a.name}" y "{event_b.name}" pertenecen '
                    f'a la misma operación: "{event_a.operation_label}"'
                ),
            ))

        return matches
