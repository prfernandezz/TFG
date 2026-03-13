"""
════════════════════════════════════════════════════════════════════════════════
MÓDULO 1 — ONTOLOGÍA DEL DOMINIO DE AMENAZAS HÍBRIDAS MULTIDOMINIO
════════════════════════════════════════════════════════════════════════════════

FUNDAMENTACIÓN TEÓRICA
──────────────────────
Este módulo implementa la ontología OWL 2 DL que constituye el modelo formal
de conocimiento del sistema. La ontología cumple tres funciones esenciales:

1. VOCABULARIO COMPARTIDO: Define los términos del dominio de forma
   inequívoca (qué es un "evento ciber", qué es un "activo crítico",
   qué significa "coordinación temporal").

2. RAZONAMIENTO SEMÁNTICO: Las restricciones OWL permiten al razonador
   inferir nuevo conocimiento (e.g., si un evento targets un Asset que
   belongsToMission M, el evento afecta indirectamente a M).

3. TRAZABILIDAD: Cada individuo (evento, activo, misión) y cada relación
   queda registrada en un grafo formal consultable vía SPARQL, lo que
   garantiza la explicabilidad de las decisiones del motor.

DECISIONES DE DISEÑO CLAVE
──────────────────────────
• Se usa OWL 2 DL (no OWL Full) para garantizar decidibilidad del razonamiento.
• La ontología se construye programáticamente con owlready2 en lugar de usar
  un editor gráfico (Protégé), lo que permite versionado en Git y generación
  reproducible.
• Las relaciones temporales se inspiran en el Álgebra de Intervalos de Allen
  (1983), pero se seleccionan solo las 7 relaciones relevantes para el dominio
  de amenazas híbridas (ver justificación en _create_temporal_relations).
• Los activos cognitivos (opinión pública, credibilidad institucional) se
  modelan como subclases de IntangibleAsset, reconociendo que en amenazas
  híbridas modernas el dominio informativo/cognitivo es tan relevante como
  el ciber o el físico.
• La noción de "Narrative" (narrativa de desinformación) se modela como
  concepto de primer nivel (clase propia con instancias), NO como un simple
  atributo de texto, para permitir que múltiples eventos compartan la misma
  narrativa de forma semánticamente explícita.

ALTERNATIVAS DESCARTADAS
────────────────────────
• SWRL para reglas temporales: descartada por limitaciones de rendimiento y
  depurabilidad. Las reglas complejas (ventanas deslizantes, DBSCAN) no son
  expresables en SWRL y mezclar dos paradigmas de reglas dificulta el testing.
• Ontología en Turtle/RDF puro: descartada porque owlready2 proporciona una
  API Pythónica que facilita la integración con el motor de reglas.
• Modelar Allen completo (13 relaciones + inversas): descartada porque muchas
  relaciones (e.g., "finishedBy") no aportan información operativa adicional
  al analista de amenazas y aumentan la complejidad sin beneficio.

REFERENCIAS
───────────
• Allen, J.F. (1983). "Maintaining knowledge about temporal intervals".
  Communications of the ACM, 26(11), 832-843.
• STIX 2.1 (Structured Threat Information Expression) — OASIS Standard.
• NATO AJP-3.10 — Allied Joint Doctrine for Information Operations.
════════════════════════════════════════════════════════════════════════════════
"""

import owlready2
import os
from pathlib import Path
from owlready2 import (
    get_ontology,
    Thing,
    ObjectProperty,
    DataProperty,
    FunctionalProperty,
    TransitiveProperty,
    SymmetricProperty,
    AllDisjoint,
)
from datetime import datetime


# ════════════════════════════════════════════════════════════════
# CONSTANTES
# ════════════════════════════════════════════════════════════════

# IRI base de la ontología — identifica de forma única este modelo formal
ONTOLOGY_IRI = "http://tfg.hybrid-threats.org/ontology/hybrid_threat"

# Ruta por defecto donde se persiste la ontología serializada
DEFAULT_OWL_PATH = Path(__file__).resolve().parent.parent.parent / "ontologies" / "hybrid_threat.owl"


def build_ontology(save_path: str = None) -> "owlready2.namespace.Ontology":
    """
    Construye la ontología OWL 2 DL completa del dominio de amenazas híbridas.

    La construcción sigue un orden deliberado:
    1. Dominios de amenaza (taxonomía de alto nivel)
    2. Jerarquía de activos (qué se protege)
    3. Jerarquía de eventos de amenaza (qué ocurre)
    4. Contextos operacionales (misiones, operaciones, narrativas)
    5. Relaciones temporales (cuándo ocurre respecto a qué)
    6. Object Properties (relaciones entre individuos)
    7. Data Properties (atributos escalares)
    8. Restricciones de disjunción (coherencia lógica)

    Parameters
    ----------
    save_path : str, optional
        Ruta del fichero .owl de salida. Si es None, usa DEFAULT_OWL_PATH.

    Returns
    -------
    owlready2.namespace.Ontology
        La ontología construida y persistida.
    """
    if save_path is None:
        save_path = str(DEFAULT_OWL_PATH)

    # Asegurar que el directorio de salida existe
    os.makedirs(os.path.dirname(save_path), exist_ok=True)

    onto = get_ontology(ONTOLOGY_IRI)

    with onto:
        # ════════════════════════════════════════════════════════
        # 1. DOMINIOS DE AMENAZA
        # ════════════════════════════════════════════════════════
        # Los tres dominios operativos que define la doctrina de
        # amenazas híbridas (NATO AJP-3.10). Modelarlos como
        # clases permite asignar domain membership a eventos y
        # activos, y verificar diversidad de dominios en reglas
        # de escalado (Bloque 6: "dominios distintos").
        _create_domains(onto)

        # ════════════════════════════════════════════════════════
        # 2. JERARQUÍA DE ACTIVOS
        # ════════════════════════════════════════════════════════
        _create_asset_hierarchy(onto)

        # ════════════════════════════════════════════════════════
        # 3. JERARQUÍA DE EVENTOS DE AMENAZA
        # ════════════════════════════════════════════════════════
        _create_event_hierarchy(onto)

        # ════════════════════════════════════════════════════════
        # 4. CONTEXTOS OPERACIONALES
        # ════════════════════════════════════════════════════════
        _create_operational_contexts(onto)

        # ════════════════════════════════════════════════════════
        # 5. RELACIONES TEMPORALES (Allen)
        # ════════════════════════════════════════════════════════
        _create_temporal_relations(onto)

        # ════════════════════════════════════════════════════════
        # 6. NIVELES DE RIESGO
        # ════════════════════════════════════════════════════════
        _create_risk_levels(onto)

        # ════════════════════════════════════════════════════════
        # 7. OBJECT PROPERTIES
        # ════════════════════════════════════════════════════════
        _create_object_properties(onto)

        # ════════════════════════════════════════════════════════
        # 8. DATA PROPERTIES
        # ════════════════════════════════════════════════════════
        _create_data_properties(onto)

        # ════════════════════════════════════════════════════════
        # 9. RESTRICCIONES DE DISJUNCIÓN
        # ════════════════════════════════════════════════════════
        _create_disjunctions(onto)

    # Persistir la ontología en formato OWL/XML
    onto.save(file=save_path, format="rdfxml")
    return onto


# ════════════════════════════════════════════════════════════════════════════════
# FUNCIONES INTERNAS DE CONSTRUCCIÓN
# ════════════════════════════════════════════════════════════════════════════════

def _create_domains(onto):
    """
    Dominios operativos de amenaza.

    La doctrina NATO distingue entre dominio físico, informativo y ciber.
    En el contexto de amenazas híbridas, el dominio informativo/cognitivo
    adquiere especial relevancia porque los ataques de desinformación
    buscan degradar activos intangibles (confianza, legitimidad) que no
    tienen equivalente en el dominio ciber o físico.

    Se modelan como clases (no como individuos) para permitir que el
    razonador clasifique entidades por dominio mediante subsunción.
    """

    class ThreatDomain(Thing):
        """Dominio operativo donde se manifiesta una amenaza."""
        namespace = onto

    class CyberDomain(ThreatDomain):
        """
        Dominio ciber: ataques contra sistemas de información,
        redes y servicios digitales. Incluye DDoS, phishing,
        intrusiones, malware, etc.
        """
        namespace = onto

    class InfoCognitiveDomain(ThreatDomain):
        """
        Dominio informativo/cognitivo: ataques dirigidos a
        manipular la percepción, la opinión pública y la
        credibilidad institucional. Incluye campañas de
        desinformación, fake news, deepfakes y amplificación
        coordinada (bots, influencers).
        """
        namespace = onto

    class PhysicalDomain(ThreatDomain):
        """
        Dominio físico: acciones cinéticas o presenciales que
        afectan a infraestructuras, personal o territorio.
        Incluye sabotajes, intrusiones físicas y protestas
        violentas motivadas por desinformación.
        """
        namespace = onto


def _create_asset_hierarchy(onto):
    """
    Jerarquía de activos protegidos.

    DECISIÓN CLAVE: Distinguir activos tangibles e intangibles.

    En modelos tradicionales de ciberseguridad (ISO 27001, NIST CSF)
    los activos son mayoritariamente tangibles: servidores, redes, datos.
    Sin embargo, en amenazas híbridas, los activos cognitivos son
    igualmente o más importantes:

    - La OPINIÓN PÚBLICA determina el apoyo a una misión.
    - La CREDIBILIDAD INSTITUCIONAL determina la legitimidad percibida.
    - La VENTAJA EN DECISIONES determina la capacidad de respuesta.

    Si un atacante degrada estos activos intangibles (mediante desinformación)
    al mismo tiempo que ataca activos tangibles (mediante ciber), el efecto
    es multiplicador — este es el fundamento de la amenaza híbrida.

    Cada activo tiene una propiedad "isCritical" que permite marcar
    activos cuya pérdida compromete la misión (concepto de "vector crítico"
    en las reglas de evaluación de impacto, Bloque 6).
    """

    class Asset(Thing):
        """Cualquier recurso que la misión necesita proteger."""
        namespace = onto

    # ── Activos tangibles ──────────────────────────────────
    class TangibleAsset(Asset):
        """Activo con existencia física o digital identificable."""
        namespace = onto

    class CommunicationSystem(TangibleAsset):
        """
        Sistemas de comunicaciones: satélites, redes de radio,
        enlaces de datos. Son activos del dominio CIBER que
        habilitan la coordinación de la misión.
        Ejemplo del caso de uso: satélite de comunicaciones.
        """
        namespace = onto

    class InformationSystem(TangibleAsset):
        """
        Sistemas de información: webs públicas, servidores,
        bases de datos, portales institucionales.
        Ejemplo del caso de uso: web pública de la misión.
        """
        namespace = onto

    class PhysicalInfrastructure(TangibleAsset):
        """
        Infraestructura física: cuarteles generales, centros
        de mando, instalaciones de la misión.
        """
        namespace = onto

    # ── Activos intangibles ────────────────────────────────
    class IntangibleAsset(Asset):
        """
        Activo sin existencia física directa pero con valor
        estratégico para la misión. La degradación de activos
        intangibles es el objetivo principal de las operaciones
        de influencia y desinformación.
        """
        namespace = onto

    class PublicOpinion(IntangibleAsset):
        """
        Opinión pública sobre la misión. Su degradación puede
        llevar a pérdida de apoyo político, protestas y
        eventualmente la retirada de la misión.
        Dominio: INFO/COGNITIVO.
        """
        namespace = onto

    class InstitutionalCredibility(IntangibleAsset):
        """
        Credibilidad de la institución que ejecuta la misión.
        Un deepfake del portavoz o una filtración fabricada
        ataca directamente este activo.
        Dominio: INFO/COGNITIVO.
        """
        namespace = onto

    class DecisionAdvantage(IntangibleAsset):
        """
        Ventaja en la toma de decisiones: capacidad del mando
        para disponer de información veraz y oportuna. Si las
        comunicaciones se degradan (ciber) mientras se inyecta
        desinformación (info), este activo se ve comprometido
        por ambos dominios simultáneamente.
        Dominio: TRANSVERSAL (CIBER + INFO).
        """
        namespace = onto


def _create_event_hierarchy(onto):
    """
    Jerarquía de eventos de amenaza organizados por dominio.

    DECISIÓN CLAVE: Los eventos se organizan en tres ramas correspondientes
    a los tres dominios, lo que permite verificar diversidad de dominios
    en las reglas de coordinación con una simple comprobación de clase.

    Cada tipo de evento es suficientemente específico para que el motor
    pueda asignar severidades diferenciadas (un DDoS no tiene la misma
    severidad base que un phishing), pero suficientemente genérico para
    no acoplar la ontología a un escenario particular.

    ALTERNATIVA DESCARTADA: Modelar eventos con una única clase "ThreatEvent"
    y un atributo "eventType" de tipo string. Esto impediría al razonador
    OWL inferir propiedades por subsunción y obligaría a duplicar la
    lógica de tipos en Python.
    """

    class ThreatEvent(Thing):
        """
        Evento de amenaza detectado por sensores, analistas o
        feeds de inteligencia. Clase raíz de toda la taxonomía
        de eventos.
        """
        namespace = onto

    # ── Dominio CIBER ──────────────────────────────────────
    class CyberEvent(ThreatEvent):
        """Evento de amenaza en el dominio cibernético."""
        namespace = onto

    class DDoSAttack(CyberEvent):
        """
        Ataque de Denegación de Servicio Distribuido.
        Impacto: disponibilidad del servicio atacado.
        Caso de uso: DDoS contra la web de la misión a las 09:50.
        """
        namespace = onto

    class PhishingAttack(CyberEvent):
        """
        Ataque de phishing/spear-phishing por email.
        Impacto: compromiso de credenciales o instalación de malware.
        Caso de uso: email malicioso a tres oficiales a las 10:00.
        """
        namespace = onto

    class IntrusionAttempt(CyberEvent):
        """
        Intento de intrusión en un sistema (acceso no autorizado).
        Impacto: compromiso de confidencialidad/integridad del sistema.
        Caso de uso: intento de intrusión al satélite en D+1.
        """
        namespace = onto

    class MalwareAttack(CyberEvent):
        """
        Despliegue de software malicioso (ransomware, RAT, wiper...).
        Impacto: compromiso de integridad y/o disponibilidad.
        """
        namespace = onto

    # ── Dominio INFO/COGNITIVO ─────────────────────────────
    class InfoCognitiveEvent(ThreatEvent):
        """Evento de amenaza en el dominio informativo/cognitivo."""
        namespace = onto

    class DisinformationCampaign(InfoCognitiveEvent):
        """
        Campaña de desinformación coordinada con narrativa definida.
        Es el evento "semilla" que típicamente precede y enmarca
        el resto de operaciones de influencia.
        Caso de uso: campaña "la misión va a manipular el proceso electoral".
        """
        namespace = onto

    class FakeNews(InfoCognitiveEvent):
        """
        Publicación de noticias falsas en medios o redes.
        Suele aparecer sincronizada con eventos ciber para
        maximizar el impacto narrativo durante la confusión.
        Caso de uso: noticia falsa durante el DDoS.
        """
        namespace = onto

    class Deepfake(InfoCognitiveEvent):
        """
        Contenido audiovisual manipulado mediante IA generativa.
        Alto impacto en credibilidad institucional porque produce
        "evidencia" fabricada difícil de refutar en tiempo real.
        Caso de uso: deepfake del portavoz oficial.
        """
        namespace = onto

    class BotAmplification(InfoCognitiveEvent):
        """
        Amplificación automatizada mediante redes de bots.
        Función: escalar artificialmente el alcance de una narrativa.
        Caso de uso: bots 8h después de la campaña de desinformación.
        """
        namespace = onto

    class InfluencerAmplification(InfoCognitiveEvent):
        """
        Amplificación mediante influencers (pagados o cooptados).
        Más difícil de detectar que bots porque simula engagement
        orgánico. Suele activarse simultáneamente a los bots.
        Caso de uso: influencers amplifican simultáneamente a los bots.
        """
        namespace = onto

    # ── Dominio FÍSICO ─────────────────────────────────────
    class PhysicalEvent(ThreatEvent):
        """Evento de amenaza en el dominio físico."""
        namespace = onto

    class Sabotage(PhysicalEvent):
        """
        Acto de sabotaje contra infraestructura física.
        En contexto híbrido, puede ser motivado o legitimado
        por campañas de desinformación previas.
        """
        namespace = onto

    class PhysicalIntrusion(PhysicalEvent):
        """Intento de acceso físico no autorizado a instalaciones."""
        namespace = onto

    class ViolentProtest(PhysicalEvent):
        """
        Protesta violenta contra la misión o sus instalaciones.
        Relevante en el modelo híbrido porque puede ser el
        efecto físico de una campaña de desinformación exitosa
        (cadena causal cross-dominio: INFO → FÍSICO).
        """
        namespace = onto


def _create_operational_contexts(onto):
    """
    Contextos operacionales: misión, operación y narrativa.

    DECISIÓN CLAVE: "Narrative" como clase de primer nivel.

    En muchos sistemas de threat intelligence (STIX, MISP), las narrativas
    se modelan como strings libres dentro de los indicadores. Esto impide
    consultas semánticas como "¿qué eventos comparten la misma narrativa?"

    Al modelar Narrative como clase con instancias propias, podemos:
    1. Vincular múltiples eventos a la MISMA instancia de narrativa
    2. Consultar via SPARQL: SELECT ?event WHERE { ?event hasNarrative ?n }
    3. Detectar "narrativa compartida" como relación formal, no como
       comparación de strings (Bloque 2 de reglas)

    Similar razonamiento para "CoordinatedOperation": no es un atributo
    sino una entidad con existencia propia que agrupa eventos.
    """

    class Mission(Thing):
        """
        Misión operativa que el sistema protege. Entidad de nivel
        estratégico que depende de un conjunto de activos. El estado
        de la misión (NOMINAL, DEGRADED, CRITICAL) es el output
        principal del motor de evaluación de impacto (Bloque 6).
        """
        namespace = onto

    class CoordinatedOperation(Thing):
        """
        Operación coordinada del adversario. Agrupa eventos que
        forman parte de una misma campaña o plan de ataque.
        Cuando el motor detecta coordinación (Bloque 4), puede
        crear o asignar eventos a una CoordinatedOperation.
        """
        namespace = onto

    class Narrative(Thing):
        """
        Narrativa de desinformación. Concepto de primer nivel que
        representa el "mensaje" o "relato" que el adversario intenta
        implantar. Una narrativa puede ser compartida por múltiples
        eventos del dominio INFO/COGNITIVO.

        Ejemplo: "La misión va a manipular el proceso electoral"
        es una instancia de Narrative compartida por la campaña
        de desinformación, los bots y los influencers.
        """
        namespace = onto


def _create_temporal_relations(onto):
    """
    Relaciones temporales basadas en el Álgebra de Intervalos de Allen.

    FUNDAMENTACIÓN:
    Allen (1983) definió 13 relaciones posibles entre dos intervalos
    temporales. Sin embargo, para el dominio de amenazas híbridas,
    no todas son igualmente relevantes. Seleccionamos las 7 que un
    analista de inteligencia necesita distinguir:

    RELACIONES SELECCIONADAS:
    ─────────────────────────
    1. BEFORE (X antes que Y)
       → "La campaña de desinformación empezó ANTES del DDoS"
       → Relevante para detectar fases preparatorias

    2. AFTER (X después de Y)
       → Inversa de BEFORE. Necesaria para consultas bidireccionales.

    3. MEETS (X termina justo cuando Y empieza)
       → "El DDoS terminó y empezó inmediatamente la intrusión"
       → Indica relevo de fases en una cadena de ataque

    4. OVERLAPS (X empieza antes que Y pero se solapan)
       → "La campaña de bots se solapó con el ataque DDoS"
       → Indica actividad concurrente deliberada

    5. DURING (X ocurre completamente dentro de Y)
       → "La fake news apareció DURANTE el DDoS"
       → La relación más fuerte de sincronización táctica

    6. STARTS (X empieza al mismo tiempo que Y pero termina antes)
       → "El phishing empezó a la misma hora que el DDoS"
       → Indica lanzamiento coordinado simultáneo

    7. EQUALS (X e Y tienen el mismo intervalo temporal)
       → Dos eventos exactamente simultáneos

    RELACIONES DESCARTADAS:
    ───────────────────────
    - FINISHED_BY, STARTED_BY, CONTAINS, OVERLAPPED_BY, MET_BY:
      Son inversas o variantes que no aportan información operativa
      adicional al analista. El motor las infiere implícitamente
      al evaluar la relación desde ambas direcciones.

    NOTA SOBRE EVENTOS PUNTUALES:
    Los eventos sin duración conocida se modelan con start_time == end_time,
    lo que los convierte en "intervalos degenerados". El clasificador
    temporal (Módulo 3) maneja este caso con umbrales configurables.
    """

    class TemporalRelation(Thing):
        """Clase base para relaciones temporales de Allen."""
        namespace = onto

    class Before(TemporalRelation):
        """X termina antes de que Y empiece (con gap entre ambos)."""
        namespace = onto

    class After(TemporalRelation):
        """X empieza después de que Y termine (inversa de Before)."""
        namespace = onto

    class Meets(TemporalRelation):
        """X termina exactamente cuando Y empieza (sin gap)."""
        namespace = onto

    class Overlaps(TemporalRelation):
        """X empieza antes que Y, pero ambos comparten un intervalo."""
        namespace = onto

    class During(TemporalRelation):
        """X ocurre completamente dentro del intervalo de Y."""
        namespace = onto

    class Starts(TemporalRelation):
        """X e Y empiezan al mismo tiempo, pero X termina antes."""
        namespace = onto

    class Equals(TemporalRelation):
        """X e Y ocupan exactamente el mismo intervalo temporal."""
        namespace = onto


def _create_risk_levels(onto):
    """
    Niveles de riesgo como clases enumeradas.

    Se modelan como clases (no como un DataProperty de tipo string)
    para que el razonador pueda usar subsunción en las reglas de
    escalado: "si riesgo es HIGH o superior" se traduce en una
    consulta sobre la jerarquía de clases.

    Los cuatro niveles siguen la escala estándar de severidad
    utilizada en frameworks como CVSS y en la clasificación NATO
    de alertas.
    """

    class RiskLevel(Thing):
        """Nivel de riesgo asignado a un evento o conjunto de eventos."""
        namespace = onto

    class Low(RiskLevel):
        """Riesgo bajo: evento aislado con impacto limitado."""
        namespace = onto

    class Medium(RiskLevel):
        """Riesgo medio: evento con potencial de escalada."""
        namespace = onto

    class High(RiskLevel):
        """Riesgo alto: evento con impacto significativo confirmado."""
        namespace = onto

    class Critical(RiskLevel):
        """Riesgo crítico: compromiso severo de activos de la misión."""
        namespace = onto


def _create_object_properties(onto):
    """
    Object Properties: relaciones entre individuos de la ontología.

    Las Object Properties son el "pegamento semántico" que conecta
    eventos con activos, misiones, narrativas y entre sí.

    DECISIONES DE DISEÑO:
    ─────────────────────
    • targetsAsset: Funcional NO (un evento puede atacar múltiples activos)
    • belongsToMission: Funcional SÍ (un activo pertenece a una misión)
    • dependsOnAsset: Transitiva NO (la dependencia de misión es directa,
      no queremos cadenas de dependencia implícitas que compliquen el debug)
    • hasNarrative: Funcional NO (un evento puede estar asociado a
      múltiples narrativas en campañas complejas)
    • inverse properties: Se definen para Before/After y para
      targetsAsset/isTargetedBy, facilitando consultas SPARQL
      bidireccionales.
    """

    # ── Relación evento → activo ───────────────────────────
    class targetsAsset(ObjectProperty):
        """Un evento de amenaza ataca/afecta a un activo."""
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [onto.Asset]

    class isTargetedBy(ObjectProperty):
        """Un activo es atacado por un evento (inversa de targetsAsset)."""
        namespace = onto
        domain = [onto.Asset]
        range = [onto.ThreatEvent]
        inverse_property = targetsAsset

    # ── Relación activo → misión ───────────────────────────
    class belongsToMission(ObjectProperty, FunctionalProperty):
        """
        Un activo pertenece a una misión. Funcional porque cada
        activo tiene un único "dueño" operativo, aunque múltiples
        activos pueden pertenecer a la misma misión.
        """
        namespace = onto
        domain = [onto.Asset]
        range = [onto.Mission]

    # ── Relación misión → activo (dependencia) ─────────────
    class dependsOnAsset(ObjectProperty):
        """
        Una misión depende de un activo para su operación.
        Esta relación permite al motor identificar qué activos
        son "vectores críticos" para la misión.
        """
        namespace = onto
        domain = [onto.Mission]
        range = [onto.Asset]

    # ── Relación evento → dominio ──────────────────────────
    class hasDomain(ObjectProperty, FunctionalProperty):
        """
        Asigna un evento a su dominio operativo. Funcional
        porque cada evento pertenece a exactamente un dominio.
        Se usa en las verificaciones de diversidad de dominios
        (Bloque 6: vectores de "dominios distintos").
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [onto.ThreatDomain]

    # ── Relación evento → operación coordinada ─────────────
    class partOfOperation(ObjectProperty):
        """
        Vincula un evento a una operación coordinada detectada.
        Un evento puede no pertenecer a ninguna operación (ataque
        aislado) o pertenecer a una operación descubierta por
        el motor de coordinación (Bloque 4).
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [onto.CoordinatedOperation]

    # ── Relación evento → narrativa ────────────────────────
    class hasNarrative(ObjectProperty):
        """
        Asocia un evento (típicamente del dominio INFO/COGNITIVO)
        a una narrativa de desinformación. Permite detectar
        "contexto compartido" (Bloque 2) cuando dos eventos
        comparten la misma instancia de Narrative.
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [onto.Narrative]

    # ── Relación evento → evento (temporal) ────────────────
    class hasTemporalRelationWith(ObjectProperty):
        """
        Relación genérica entre dos eventos que el clasificador
        temporal (Módulo 3) especificará como Before, After,
        During, etc. Se usa como propiedad "puente" para
        consultas SPARQL que buscan pares de eventos relacionados.
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [onto.ThreatEvent]

    # ── Relación evento → nivel de riesgo ──────────────────
    class hasRiskLevel(ObjectProperty, FunctionalProperty):
        """
        Asigna un nivel de riesgo a un evento. Funcional porque
        un evento tiene un único nivel de riesgo en un momento
        dado (aunque puede escalar por coordinación).
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [onto.RiskLevel]

    # ── Relación activo → dominio de activo ────────────────
    class assetInDomain(ObjectProperty, FunctionalProperty):
        """
        Dominio operativo al que pertenece un activo.
        Permite verificar diversidad de dominios cuando se
        evalúan vectores críticos comprometidos.
        """
        namespace = onto
        domain = [onto.Asset]
        range = [onto.ThreatDomain]


def _create_data_properties(onto):
    """
    Data Properties: atributos escalares de los individuos.

    Estos atributos almacenan valores concretos (timestamps, scores,
    strings) que complementan las relaciones semánticas. Los cálculos
    complejos sobre estos valores se implementan en Python (no en SWRL)
    por razones de rendimiento y testabilidad.
    """

    # ── Propiedades temporales ─────────────────────────────
    class hasStartTime(DataProperty, FunctionalProperty):
        """
        Timestamp de inicio del evento (ISO 8601).
        Funcional: un evento tiene un único momento de inicio.
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [str]  # ISO 8601 string — se parsea en Python

    class hasEndTime(DataProperty, FunctionalProperty):
        """
        Timestamp de fin del evento. Para eventos puntuales
        (sin duración conocida), se establece igual a hasStartTime.
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [str]

    class hasDurationMinutes(DataProperty, FunctionalProperty):
        """Duración del evento en minutos (calculada o estimada)."""
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [float]

    # ── Propiedades de riesgo ──────────────────────────────
    class hasSeverityScore(DataProperty, FunctionalProperty):
        """
        Score numérico de severidad [0.0, 10.0] asignado al evento.
        Compatible con la escala CVSS para eventos ciber, extendida
        a eventos INFO y FÍSICO con criterios propios.
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [float]

    # ── Propiedades descriptivas ───────────────────────────
    class hasName(DataProperty, FunctionalProperty):
        """Nombre legible del individuo (evento, activo, misión)."""
        namespace = onto
        domain = [Thing]
        range = [str]

    class hasDescription(DataProperty, FunctionalProperty):
        """Descripción textual detallada."""
        namespace = onto
        domain = [Thing]
        range = [str]

    class hasEventID(DataProperty, FunctionalProperty):
        """
        Identificador único del evento (UUID o similar).
        Permite trazabilidad desde el informe JSON hasta
        el evento original en el feed de inteligencia.
        """
        namespace = onto
        domain = [onto.ThreatEvent]
        range = [str]

    # ── Propiedades de activo ──────────────────────────────
    class isCritical(DataProperty, FunctionalProperty):
        """
        Indica si un activo es crítico para la misión.
        Un activo crítico comprometido cuenta como "vector
        crítico caído" en la evaluación de impacto (Bloque 6).
        """
        namespace = onto
        domain = [onto.Asset]
        range = [bool]

    class hasCriticalityScore(DataProperty, FunctionalProperty):
        """
        Score de criticidad del activo [1-5] para la misión.
        Se utiliza como factor multiplicador en el cálculo
        de riesgo individual (Bloque 3).
        """
        namespace = onto
        domain = [onto.Asset]
        range = [int]

    # ── Propiedades de misión ──────────────────────────────
    class hasMissionStatus(DataProperty, FunctionalProperty):
        """
        Estado operativo de la misión: NOMINAL, DEGRADED, CRITICAL.
        Se calcula dinámicamente por el motor de evaluación.
        """
        namespace = onto
        domain = [onto.Mission]
        range = [str]

    # ── Propiedades de narrativa ───────────────────────────
    class hasNarrativeText(DataProperty, FunctionalProperty):
        """
        Texto descriptivo de la narrativa de desinformación.
        No se usa para matching (eso se hace por instancia);
        sirve para presentación en informes.
        """
        namespace = onto
        domain = [onto.Narrative]
        range = [str]

    # ── Propiedades de operación ───────────────────────────
    class hasOperationLabel(DataProperty, FunctionalProperty):
        """
        Etiqueta de la operación coordinada (e.g., "OP_HYBRID_01").
        Permite matching explícito entre eventos que comparten
        etiqueta de operación (Bloque 4, regla de coordinación).
        """
        namespace = onto
        domain = [onto.CoordinatedOperation]
        range = [str]


def _create_disjunctions(onto):
    """
    Restricciones de disjunción: garantizan coherencia lógica.

    Las disjunciones aseguran que un individuo no pueda pertenecer
    simultáneamente a clases incompatibles. Son fundamentales para
    que las verificaciones de diversidad de dominios sean fiables.

    Ejemplo: si un evento es de tipo CyberEvent, no puede ser
    simultáneamente InfoCognitiveEvent. Esto previene errores
    de clasificación que falsearían las reglas de escalado
    cross-dominio.
    """

    # Los tres dominios son mutuamente excluyentes
    AllDisjoint([onto.CyberDomain, onto.InfoCognitiveDomain, onto.PhysicalDomain])

    # Los tres tipos de evento son mutuamente excluyentes
    AllDisjoint([onto.CyberEvent, onto.InfoCognitiveEvent, onto.PhysicalEvent])

    # Los activos tangibles e intangibles son mutuamente excluyentes
    AllDisjoint([onto.TangibleAsset, onto.IntangibleAsset])

    # Los niveles de riesgo son mutuamente excluyentes
    AllDisjoint([onto.Low, onto.Medium, onto.High, onto.Critical])


# ════════════════════════════════════════════════════════════════════════════════
# PUNTO DE ENTRADA
# ════════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("Construyendo ontología de amenazas híbridas multidominio...")
    ontology = build_ontology()
    print(f"Ontología guardada en: {DEFAULT_OWL_PATH}")
    print(f"Clases definidas: {len(list(ontology.classes()))}")
    print(f"Object Properties: {len(list(ontology.object_properties()))}")
    print(f"Data Properties: {len(list(ontology.data_properties()))}")
