"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 2A — MODELOS DE DATOS DEL DOMINIO
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo define las estructuras de datos Python que actúan como capa
intermedia entre los datos de entrada (JSON/diccionarios) y la ontología
OWL 2 DL (Módulo 1).

¿POR QUÉ UNA CAPA INTERMEDIA?
──────────────────────────────
La ontología (owlready2) es la fuente de verdad semántica, pero trabajar
directamente con individuos OWL tiene limitaciones prácticas:

1. VALIDACIÓN: owlready2 no valida tipos ni campos obligatorios en tiempo
   de construcción. Un individuo OWL acepta cualquier propiedad sin error.
   Los dataclasses con type hints y __post_init__ proporcionan validación
   estricta en el momento de la creación del objeto.

2. RENDIMIENTO: Las consultas frecuentes del motor (acceder a timestamps,
   scores, dominios) son más rápidas sobre objetos Python nativos que
   sobre el grafo RDF subyacente.

3. SERIALIZACIÓN: Los dataclasses se convierten trivialmente a JSON
   (vía dataclasses.asdict), lo que facilita la generación de informes.

4. TESTING: Es más sencillo construir fixtures de test con dataclasses
   que con individuos OWL.

FLUJO DE DATOS:
  JSON de entrada → dataclass (validación) → ontología (semántica)
                                           → motor de reglas (cálculos)

DECISIONES DE DISEÑO:
─────────────────────
• Se usa @dataclass en lugar de Pydantic para minimizar dependencias
  externas (Pydantic es potente pero excesivo para este caso de uso).
• Los enums (ThreatDomainEnum, RiskLevelEnum) duplican intencionalmente
  las clases OWL — esto permite validación Python sin cargar la ontología.
• Los timestamps son strings ISO 8601 que se parsean a datetime cuando
  se necesitan cálculos temporales. Esto evita problemas de serialización
  JSON con objetos datetime.

REFERENCIAS:
────────────
• Python dataclasses: PEP 557
• ISO 8601 para timestamps
════════════════════════════════════════════════════════════════════════════════
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


# ════════════════════════════════════════════════════════════════
# ENUMERACIONES DEL DOMINIO
# ════════════════════════════════════════════════════════════════

class ThreatDomainEnum(str, Enum):
    """
    Dominios operativos de amenaza. Replica la taxonomía OWL pero
    en Python puro para validación sin necesidad de cargar la ontología.

    Hereda de str para que los valores sean directamente serializables
    a JSON y comparables con strings.
    """
    CYBER = "CYBER"
    INFO_COGNITIVE = "INFO_COGNITIVE"
    PHYSICAL = "PHYSICAL"


class RiskLevelEnum(str, Enum):
    """
    Niveles de riesgo. Ordenados de menor a mayor para permitir
    comparaciones directas (LOW < MEDIUM < HIGH < CRITICAL).

    El orden se implementa manualmente con el método severity_order()
    porque los Enum de Python no soportan comparación ordinal nativa.
    """
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    def severity_order(self) -> int:
        """
        Devuelve un entero que permite comparación ordinal.
        Usado por el motor de escalado para decidir si un riesgo
        sube de nivel (Bloque 5).
        """
        _order = {
            RiskLevelEnum.LOW: 0,
            RiskLevelEnum.MEDIUM: 1,
            RiskLevelEnum.HIGH: 2,
            RiskLevelEnum.CRITICAL: 3,
        }
        return _order[self]

    def __lt__(self, other):
        if not isinstance(other, RiskLevelEnum):
            return NotImplemented
        return self.severity_order() < other.severity_order()

    def __le__(self, other):
        if not isinstance(other, RiskLevelEnum):
            return NotImplemented
        return self.severity_order() <= other.severity_order()

    def __gt__(self, other):
        if not isinstance(other, RiskLevelEnum):
            return NotImplemented
        return self.severity_order() > other.severity_order()

    def __ge__(self, other):
        if not isinstance(other, RiskLevelEnum):
            return NotImplemented
        return self.severity_order() >= other.severity_order()


class MissionStatusEnum(str, Enum):
    """
    Estado operativo de la misión. Tres niveles según doctrina NATO:
    - NOMINAL: todos los sistemas operativos
    - DEGRADED: capacidad reducida pero misión viable
    - CRITICAL: misión comprometida, requiere acción inmediata
    """
    NOMINAL = "NOMINAL"
    DEGRADED = "DEGRADED"
    CRITICAL = "CRITICAL"


class EventTypeEnum(str, Enum):
    """
    Tipos de evento de amenaza. Cada valor mapea a una clase OWL
    específica de la ontología. El mapeo se usa en el loader
    para instanciar la clase OWL correcta.
    """
    # Dominio CIBER
    DDOS = "DDoSAttack"
    PHISHING = "PhishingAttack"
    INTRUSION = "IntrusionAttempt"
    MALWARE = "MalwareAttack"
    # Dominio INFO/COGNITIVO
    DISINFORMATION_CAMPAIGN = "DisinformationCampaign"
    FAKE_NEWS = "FakeNews"
    DEEPFAKE = "Deepfake"
    BOT_AMPLIFICATION = "BotAmplification"
    INFLUENCER_AMPLIFICATION = "InfluencerAmplification"
    # Dominio FÍSICO
    SABOTAGE = "Sabotage"
    PHYSICAL_INTRUSION = "PhysicalIntrusion"
    VIOLENT_PROTEST = "ViolentProtest"


# Mapeo tipo de evento → dominio (derivable de la ontología, pero
# tenerlo en Python evita consultas OWL en hot paths del motor)
EVENT_TYPE_TO_DOMAIN: dict[EventTypeEnum, ThreatDomainEnum] = {
    EventTypeEnum.DDOS: ThreatDomainEnum.CYBER,
    EventTypeEnum.PHISHING: ThreatDomainEnum.CYBER,
    EventTypeEnum.INTRUSION: ThreatDomainEnum.CYBER,
    EventTypeEnum.MALWARE: ThreatDomainEnum.CYBER,
    EventTypeEnum.DISINFORMATION_CAMPAIGN: ThreatDomainEnum.INFO_COGNITIVE,
    EventTypeEnum.FAKE_NEWS: ThreatDomainEnum.INFO_COGNITIVE,
    EventTypeEnum.DEEPFAKE: ThreatDomainEnum.INFO_COGNITIVE,
    EventTypeEnum.BOT_AMPLIFICATION: ThreatDomainEnum.INFO_COGNITIVE,
    EventTypeEnum.INFLUENCER_AMPLIFICATION: ThreatDomainEnum.INFO_COGNITIVE,
    EventTypeEnum.SABOTAGE: ThreatDomainEnum.PHYSICAL,
    EventTypeEnum.PHYSICAL_INTRUSION: ThreatDomainEnum.PHYSICAL,
    EventTypeEnum.VIOLENT_PROTEST: ThreatDomainEnum.PHYSICAL,
}


# ════════════════════════════════════════════════════════════════
# MODELOS DE DATOS
# ════════════════════════════════════════════════════════════════

@dataclass
class AssetData:
    """
    Modelo de datos de un activo protegido.

    Attributes
    ----------
    asset_id : str
        Identificador único (e.g., "satellite_01").
    name : str
        Nombre legible (e.g., "Satélite de Comunicaciones").
    asset_type : str
        Nombre de la clase OWL (e.g., "CommunicationSystem").
        Debe coincidir con una subclase de Asset en la ontología.
    domain : ThreatDomainEnum
        Dominio operativo al que pertenece el activo.
    is_critical : bool
        Si la pérdida del activo compromete la misión.
    criticality_score : int
        Importancia del activo [1-5]. Se usa como factor
        multiplicador en el cálculo de riesgo (Bloque 3).
    mission_id : str
        ID de la misión a la que pertenece.
    """
    asset_id: str
    name: str
    asset_type: str
    domain: ThreatDomainEnum
    is_critical: bool
    criticality_score: int
    mission_id: str

    def __post_init__(self):
        if not 1 <= self.criticality_score <= 5:
            raise ValueError(
                f"criticality_score debe estar entre 1 y 5, "
                f"recibido: {self.criticality_score}"
            )
        # Normalizar domain si viene como string
        if isinstance(self.domain, str):
            self.domain = ThreatDomainEnum(self.domain)


@dataclass
class NarrativeData:
    """
    Modelo de datos de una narrativa de desinformación.

    Attributes
    ----------
    narrative_id : str
        Identificador único (e.g., "narr_manipulation").
    text : str
        Texto descriptivo de la narrativa.
    """
    narrative_id: str
    text: str


@dataclass
class EventData:
    """
    Modelo de datos de un evento de amenaza.

    Este es el modelo central del sistema. Cada evento que el motor
    procesa pasa por esta estructura para validación y normalización
    antes de ser inyectado en la ontología y evaluado por las reglas.

    Attributes
    ----------
    event_id : str
        Identificador único del evento.
    name : str
        Nombre descriptivo legible.
    event_type : EventTypeEnum
        Tipo de evento (mapea a una clase OWL).
    start_time : str
        Timestamp de inicio en formato ISO 8601.
    end_time : str
        Timestamp de fin. Si el evento es puntual (sin duración
        conocida), debe ser igual a start_time.
    target_asset_ids : list[str]
        IDs de los activos que este evento ataca.
    narrative_ids : list[str]
        IDs de las narrativas asociadas (si es evento INFO).
    description : str
        Descripción textual para informes.
    operation_label : str, optional
        Etiqueta de operación (si se conoce a priori).
    """
    event_id: str
    name: str
    event_type: EventTypeEnum
    start_time: str
    end_time: str
    target_asset_ids: list[str] = field(default_factory=list)
    narrative_ids: list[str] = field(default_factory=list)
    description: str = ""
    operation_label: Optional[str] = None

    def __post_init__(self):
        # Normalizar event_type si viene como string
        if isinstance(self.event_type, str):
            self.event_type = EventTypeEnum(self.event_type)
        # Validar que los timestamps son parseables
        self._validate_timestamp(self.start_time, "start_time")
        self._validate_timestamp(self.end_time, "end_time")
        # Validar que end_time >= start_time
        if self.start_datetime > self.end_datetime:
            raise ValueError(
                f"end_time ({self.end_time}) no puede ser anterior "
                f"a start_time ({self.start_time})"
            )

    @staticmethod
    def _validate_timestamp(ts: str, field_name: str):
        """Valida que un timestamp es ISO 8601 parseable."""
        try:
            datetime.fromisoformat(ts)
        except (ValueError, TypeError) as e:
            raise ValueError(
                f"Timestamp inválido en {field_name}: '{ts}'. "
                f"Se espera formato ISO 8601. Error: {e}"
            )

    @property
    def domain(self) -> ThreatDomainEnum:
        """Dominio del evento, derivado automáticamente de su tipo."""
        return EVENT_TYPE_TO_DOMAIN[self.event_type]

    @property
    def start_datetime(self) -> datetime:
        """Timestamp de inicio como objeto datetime."""
        return datetime.fromisoformat(self.start_time)

    @property
    def end_datetime(self) -> datetime:
        """Timestamp de fin como objeto datetime."""
        return datetime.fromisoformat(self.end_time)

    @property
    def duration_minutes(self) -> float:
        """Duración del evento en minutos."""
        delta = self.end_datetime - self.start_datetime
        return delta.total_seconds() / 60.0

    @property
    def is_instantaneous(self) -> bool:
        """True si el evento es puntual (sin duración)."""
        return self.start_time == self.end_time


@dataclass
class MissionData:
    """
    Modelo de datos de una misión operativa.

    Attributes
    ----------
    mission_id : str
        Identificador único.
    name : str
        Nombre legible.
    assets : list[AssetData]
        Activos que la misión necesita proteger.
    narratives : list[NarrativeData]
        Narrativas de desinformación conocidas.
    critical_window_hours : float
        Ventana temporal (horas) para la regla de impacto
        en misión (Bloque 6): si en este tiempo se comprometen
        ≥2 vectores críticos de dominios distintos, la misión
        pasa a CRITICAL.
    """
    mission_id: str
    name: str
    assets: list[AssetData] = field(default_factory=list)
    narratives: list[NarrativeData] = field(default_factory=list)
    critical_window_hours: float = 4.0

    @property
    def critical_assets(self) -> list[AssetData]:
        """Activos marcados como críticos."""
        return [a for a in self.assets if a.is_critical]

    @property
    def critical_asset_domains(self) -> set[ThreatDomainEnum]:
        """Dominios cubiertos por los activos críticos."""
        return {a.domain for a in self.critical_assets}


@dataclass
class ScenarioData:
    """
    Modelo completo de un escenario de análisis.

    Agrupa misión + eventos en una estructura única que el
    orquestador principal carga y pasa al motor de reglas.

    Attributes
    ----------
    scenario_id : str
        Identificador del escenario.
    description : str
        Descripción para informes.
    mission : MissionData
        La misión que se analiza.
    events : list[EventData]
        Eventos de amenaza ordenados cronológicamente.
    """
    scenario_id: str
    description: str
    mission: MissionData
    events: list[EventData] = field(default_factory=list)

    def __post_init__(self):
        # Ordenar eventos cronológicamente por start_time
        self.events.sort(key=lambda e: e.start_time)

    def get_asset_by_id(self, asset_id: str) -> Optional[AssetData]:
        """Busca un activo por ID en la misión."""
        for asset in self.mission.assets:
            if asset.asset_id == asset_id:
                return asset
        return None

    def get_narrative_by_id(self, narrative_id: str) -> Optional[NarrativeData]:
        """Busca una narrativa por ID en la misión."""
        for narr in self.mission.narratives:
            if narr.narrative_id == narrative_id:
                return narr
        return None
