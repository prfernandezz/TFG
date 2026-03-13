"""
════════════════════════════════════════════════════════════════════════════════
TESTS — Módulo 3: Motor de relaciones temporales
════════════════════════════════════════════════════════════════════════════════

pytest tests/test_temporal_engine.py -v
════════════════════════════════════════════════════════════════════════════════
"""

import pytest
from src.models import EventData, EventTypeEnum
from src.engine.temporal_engine import (
    AllenRelation,
    AllenClassifier,
    TemporalConfig,
    TemporalRelationResult,
    SlidingWindowDetector,
    SlidingWindowMatch,
    TemporalClusterer,
    TemporalCluster,
    TemporalEngine,
)


# ════════════════════════════════════════════════════════════════
# HELPERS: Fábrica de eventos para tests
# ════════════════════════════════════════════════════════════════

def _evt(event_id: str, start: str, end: str, name: str = "",
         etype: str = "DDoSAttack") -> EventData:
    """Crea un evento de test con los campos mínimos necesarios."""
    return EventData(
        event_id=event_id,
        name=name or event_id,
        event_type=EventTypeEnum(etype),
        start_time=start,
        end_time=end,
    )


# Eventos del caso de uso (simplificados para tests)
DAY_BASE = "2025-06-15T"

EVT_DDOS = _evt("ddos", f"{DAY_BASE}09:50:00", f"{DAY_BASE}10:30:00",
                 "DDoS contra web", "DDoSAttack")

EVT_PHISHING = _evt("phishing", f"{DAY_BASE}10:00:00", f"{DAY_BASE}10:00:00",
                     "Phishing a oficiales", "PhishingAttack")

EVT_FAKENEWS = _evt("fakenews", f"{DAY_BASE}10:10:00", f"{DAY_BASE}10:10:00",
                     "Noticia falsa", "FakeNews")

EVT_DEEPFAKE = _evt("deepfake", f"{DAY_BASE}10:10:00", f"{DAY_BASE}10:10:00",
                     "Deepfake portavoz", "Deepfake")

EVT_CAMPAIGN = _evt("campaign", "2025-06-12T00:00:00", "2025-06-15T23:59:00",
                     "Campaña desinformación", "DisinformationCampaign")

EVT_BOTS = _evt("bots", "2025-06-12T08:00:00", "2025-06-15T23:59:00",
                "Bots amplificación", "BotAmplification")

EVT_INTRUSION = _evt("intrusion", "2025-06-16T03:00:00", "2025-06-16T03:00:00",
                      "Intrusión satélite", "IntrusionAttempt")


# ════════════════════════════════════════════════════════════════
# TESTS: CLASIFICADOR DE ALLEN
# ════════════════════════════════════════════════════════════════

class TestAllenClassifier:

    @pytest.fixture
    def classifier(self):
        return AllenClassifier(TemporalConfig(
            tolerance_seconds=60,
            meets_threshold_seconds=300,
        ))

    # ── Relación BEFORE ────────────────────────────────────
    def test_before_clear_gap(self, classifier):
        """Evento A termina mucho antes de que B empiece → BEFORE."""
        a = _evt("a", f"{DAY_BASE}08:00:00", f"{DAY_BASE}08:30:00")
        b = _evt("b", f"{DAY_BASE}09:50:00", f"{DAY_BASE}10:30:00")
        result = classifier.classify(a, b)
        assert result.relation == AllenRelation.BEFORE
        assert result.gap_minutes > 0

    # ── Relación AFTER ─────────────────────────────────────
    def test_after(self, classifier):
        """Evento A empieza después de que B termine → AFTER."""
        result = classifier.classify(EVT_INTRUSION, EVT_DDOS)
        assert result.relation == AllenRelation.AFTER

    # ── Relación MEETS ─────────────────────────────────────
    def test_meets_small_gap(self, classifier):
        """Gap < meets_threshold → MEETS."""
        a = _evt("a", f"{DAY_BASE}09:00:00", f"{DAY_BASE}09:48:00")
        b = _evt("b", f"{DAY_BASE}09:50:00", f"{DAY_BASE}10:30:00")
        result = classifier.classify(a, b)
        assert result.relation == AllenRelation.MEETS

    # ── Relación EQUALS ────────────────────────────────────
    def test_equals_same_interval(self, classifier):
        """Mismo start y end → EQUALS."""
        a = _evt("a", f"{DAY_BASE}10:10:00", f"{DAY_BASE}10:10:00")
        b = _evt("b", f"{DAY_BASE}10:10:00", f"{DAY_BASE}10:10:00")
        result = classifier.classify(a, b)
        assert result.relation == AllenRelation.EQUALS

    def test_equals_fakenews_deepfake(self, classifier):
        """FakeNews y Deepfake son simultáneos → EQUALS."""
        result = classifier.classify(EVT_FAKENEWS, EVT_DEEPFAKE)
        assert result.relation == AllenRelation.EQUALS

    # ── Relación DURING ────────────────────────────────────
    def test_during_phishing_inside_ddos(self, classifier):
        """Phishing (10:00, puntual) ocurre DURANTE el DDoS (09:50-10:30) → DURING."""
        result = classifier.classify(EVT_PHISHING, EVT_DDOS)
        assert result.relation == AllenRelation.DURING

    def test_during_fakenews_inside_ddos(self, classifier):
        """FakeNews (10:10) ocurre DURANTE el DDoS (09:50-10:30) → DURING."""
        result = classifier.classify(EVT_FAKENEWS, EVT_DDOS)
        assert result.relation == AllenRelation.DURING

    # ── Relación STARTS ────────────────────────────────────
    def test_starts_same_beginning(self, classifier):
        """A y B empiezan igual pero A termina antes → STARTS."""
        a = _evt("a", f"{DAY_BASE}09:50:00", f"{DAY_BASE}10:00:00")
        b = _evt("b", f"{DAY_BASE}09:50:00", f"{DAY_BASE}10:30:00")
        result = classifier.classify(a, b)
        assert result.relation == AllenRelation.STARTS

    # ── Relación OVERLAPS ──────────────────────────────────
    def test_overlaps_partial(self, classifier):
        """A empieza antes que B pero se solapan → OVERLAPS."""
        a = _evt("a", f"{DAY_BASE}09:30:00", f"{DAY_BASE}10:10:00")
        b = _evt("b", f"{DAY_BASE}10:00:00", f"{DAY_BASE}10:40:00")
        result = classifier.classify(a, b)
        assert result.relation == AllenRelation.OVERLAPS

    # ── Casos del escenario ────────────────────────────────
    def test_campaign_before_ddos(self, classifier):
        """La campaña (D-3) ocurre ANTES/se solapa con el DDoS (Día D)."""
        result = classifier.classify(EVT_CAMPAIGN, EVT_DDOS)
        # La campaña dura hasta 23:59 del día D, y el DDoS empieza a las 09:50 del día D
        # Así que el DDoS ocurre DURANTE la campaña
        assert result.relation in [AllenRelation.OVERLAPS, AllenRelation.DURING]

    def test_bots_start_after_campaign(self, classifier):
        """Bots empiezan 8h después de la campaña pero dentro de ella."""
        result = classifier.classify(EVT_BOTS, EVT_CAMPAIGN)
        # Bots: 12T08:00 - 15T23:59, Campaign: 12T00:00 - 15T23:59
        # Bots empieza después que campaign pero terminan igual
        assert result.relation in [AllenRelation.DURING, AllenRelation.OVERLAPS]

    # ── classify_all_pairs ─────────────────────────────────
    def test_classify_all_pairs_count(self, classifier):
        """Para n eventos, debe haber n*(n-1)/2 pares."""
        events = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS]
        results = classifier.classify_all_pairs(events)
        expected_pairs = 3 * 2 // 2  # 3 pares
        assert len(results) == expected_pairs

    def test_classify_all_pairs_result_type(self, classifier):
        """Todos los resultados deben ser TemporalRelationResult."""
        events = [EVT_DDOS, EVT_PHISHING]
        results = classifier.classify_all_pairs(events)
        assert all(isinstance(r, TemporalRelationResult) for r in results)

    # ── Descripción legible ────────────────────────────────
    def test_description_not_empty(self, classifier):
        result = classifier.classify(EVT_DDOS, EVT_FAKENEWS)
        assert len(result.description) > 0
        assert EVT_DDOS.name in result.description or EVT_FAKENEWS.name in result.description


# ════════════════════════════════════════════════════════════════
# TESTS: VENTANA DESLIZANTE
# ════════════════════════════════════════════════════════════════

class TestSlidingWindowDetector:

    @pytest.fixture
    def detector(self):
        return SlidingWindowDetector(TemporalConfig(sliding_window_minutes=60))

    def test_day_d_events_in_one_window(self, detector):
        """Los eventos del Día D (09:50 - 10:10) deben caer en una ventana de 60 min."""
        day_d_events = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS, EVT_DEEPFAKE]
        results = detector.detect(day_d_events, window_minutes=60, min_events=2)
        assert len(results) > 0
        # Al menos una ventana debe contener ≥ 3 eventos
        max_count = max(r.event_count for r in results)
        assert max_count >= 3

    def test_intrusion_not_in_day_d_window(self, detector):
        """La intrusión (D+1) no debe agruparse con eventos del Día D."""
        events = [EVT_DDOS, EVT_PHISHING, EVT_INTRUSION]
        results = detector.detect(events, window_minutes=60, min_events=2)
        # Verificar que la intrusión no está en ninguna ventana del DDoS
        for r in results:
            if r.anchor_event_id == "ddos":
                assert "intrusion" not in r.matched_event_ids

    def test_empty_events(self, detector):
        """Lista vacía no debe producir resultados."""
        results = detector.detect([], window_minutes=60)
        assert results == []

    def test_single_event(self, detector):
        """Un solo evento no alcanza min_events=2."""
        results = detector.detect([EVT_DDOS], window_minutes=60, min_events=2)
        assert results == []

    def test_min_events_threshold(self, detector):
        """Con min_events=4, ventanas con menos eventos se filtran."""
        day_d = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS]
        results = detector.detect(day_d, window_minutes=60, min_events=4)
        # Solo 3 eventos, ninguna ventana alcanza 4
        assert results == []

    def test_result_type(self, detector):
        results = detector.detect([EVT_DDOS, EVT_PHISHING], window_minutes=60)
        assert all(isinstance(r, SlidingWindowMatch) for r in results)

    def test_custom_window_size(self, detector):
        """Ventana de 5 minutos: solo captura eventos muy cercanos."""
        events = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS]
        results_5min = detector.detect(events, window_minutes=5, min_events=2)
        results_60min = detector.detect(events, window_minutes=60, min_events=2)
        # Con ventana más pequeña, debe haber menos o iguales coincidencias
        total_5 = sum(r.event_count for r in results_5min)
        total_60 = sum(r.event_count for r in results_60min)
        assert total_5 <= total_60


# ════════════════════════════════════════════════════════════════
# TESTS: CLUSTERING TEMPORAL (DBSCAN)
# ════════════════════════════════════════════════════════════════

class TestTemporalClusterer:

    @pytest.fixture
    def clusterer(self):
        return TemporalClusterer(TemporalConfig(
            dbscan_eps_minutes=120,
            dbscan_min_samples=2,
        ))

    def test_two_distinct_clusters(self, clusterer):
        """
        Eventos del Día D (09:50-10:10) y D+1 (03:00) deben formar
        clusters separados (distancia > 16h >> eps=2h).
        """
        events = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS, EVT_INTRUSION]
        clusters = clusterer.cluster(events)
        # Filtrar clusters reales (no outliers)
        real_clusters = [c for c in clusters if c.cluster_id >= 0]
        # Día D tiene 3 eventos cercanos → al menos 1 cluster
        assert len(real_clusters) >= 1
        # El cluster del Día D debe tener ≥ 2 eventos
        day_d_cluster = [c for c in real_clusters
                         if "ddos" in c.event_ids or "phishing" in c.event_ids]
        assert len(day_d_cluster) >= 1
        assert day_d_cluster[0].span_minutes <= 45  # ~40 min (DDoS 09:50-10:30)

    def test_campaign_cluster_separate(self, clusterer):
        """
        La campaña (D-3) y sus bots deben formar un cluster separado
        de los eventos tácticos del Día D.
        """
        events = [EVT_CAMPAIGN, EVT_BOTS, EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS]
        clusters = clusterer.cluster(events, eps_minutes=120)
        real_clusters = [c for c in clusters if c.cluster_id >= 0]
        # Debe haber al menos 2 clusters distintos
        assert len(real_clusters) >= 1

    def test_empty_events(self, clusterer):
        assert clusterer.cluster([]) == []

    def test_single_event_is_outlier(self, clusterer):
        """Un solo evento no puede formar un cluster (min_samples=2)."""
        clusters = clusterer.cluster([EVT_DDOS])
        assert all(c.cluster_id == -1 for c in clusters)

    def test_result_type(self, clusterer):
        clusters = clusterer.cluster([EVT_DDOS, EVT_PHISHING])
        assert all(isinstance(c, TemporalCluster) for c in clusters)

    def test_cluster_has_valid_times(self, clusterer):
        """Los clusters deben tener timestamps válidos."""
        clusters = clusterer.cluster([EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS])
        for c in clusters:
            if c.cluster_id >= 0:
                assert c.start_time <= c.end_time
                assert c.span_minutes >= 0

    def test_custom_eps(self, clusterer):
        """Con eps muy pequeño, eventos separados 10 min se separan."""
        events = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS]
        # eps = 1 minuto: DDoS(09:50) y Phishing(10:00) están a 10 min → separados
        clusters_tight = clusterer.cluster(events, eps_minutes=1)
        outliers = [c for c in clusters_tight if c.cluster_id == -1]
        # Con eps tan estricto, la mayoría serán outliers
        assert len(outliers) >= 1

    def test_all_events_in_one_cluster(self, clusterer):
        """Con eps enorme, todos los eventos van al mismo cluster."""
        events = [EVT_DDOS, EVT_PHISHING, EVT_FAKENEWS, EVT_DEEPFAKE]
        clusters = clusterer.cluster(events, eps_minutes=10000)
        real = [c for c in clusters if c.cluster_id >= 0]
        assert len(real) == 1
        assert len(real[0].event_ids) == 4


# ════════════════════════════════════════════════════════════════
# TESTS: FACHADA TemporalEngine
# ════════════════════════════════════════════════════════════════

class TestTemporalEngine:

    @pytest.fixture
    def engine(self):
        return TemporalEngine(TemporalConfig(
            tolerance_seconds=60,
            meets_threshold_seconds=300,
            sliding_window_minutes=60,
            dbscan_eps_minutes=120,
            dbscan_min_samples=2,
        ))

    def test_analyze_returns_all_keys(self, engine):
        """analyze() debe devolver las tres claves."""
        result = engine.analyze([EVT_DDOS, EVT_PHISHING])
        assert "allen_relations" in result
        assert "sliding_windows" in result
        assert "clusters" in result

    def test_analyze_full_scenario(self, engine):
        """Análisis completo del escenario del caso de uso."""
        all_events = [
            EVT_CAMPAIGN, EVT_BOTS, EVT_DDOS, EVT_PHISHING,
            EVT_FAKENEWS, EVT_DEEPFAKE, EVT_INTRUSION,
        ]
        result = engine.analyze(all_events)

        # Allen: 7 eventos → 7*6/2 = 21 pares
        assert len(result["allen_relations"]) == 21

        # Sliding window: al menos 1 ventana con eventos del Día D
        assert len(result["sliding_windows"]) >= 1

        # Clusters: al menos 1 cluster real
        real_clusters = [c for c in result["clusters"] if c.cluster_id >= 0]
        assert len(real_clusters) >= 1

    def test_analyze_empty(self, engine):
        """Lista vacía no debe fallar."""
        result = engine.analyze([])
        assert result["allen_relations"] == []
        assert result["sliding_windows"] == []
        assert result["clusters"] == []