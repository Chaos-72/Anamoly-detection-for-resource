"""
config.py
---------
Single source of truth for every tuneable constant in the pipeline.

Why one file?
  Every rule, the scorer, the router, and the output builder share
  constants (severities, base confidences, thresholds). Scattering
  magic numbers across files makes tuning painful and inconsistent.
  Change a threshold here — it propagates everywhere automatically.

Sections
--------
  1. ANOMALY_META        — severity + base_confidence per anomaly type.
  2. Rule thresholds     — all numeric cut-offs used by rules/ functions,
                           grouped by category and named to match the
                           variable names already in the rule files.
  3. Scorer constants    — co-fire boost amounts and confidence bounds.
  4. Router constants    — LLM confidence floor, always-LLM severities.
  5. Pipeline constants  — batch size, logging level.

Import pattern
--------------
  from config import ANOMALY_META, RuleThresholds, ScorerConfig, RouterConfig
"""

from __future__ import annotations

from dataclasses import dataclass, field
from core.models import AnomalyType, Severity


# ═══════════════════════════════════════════════════════════════════════════════
# 1. ANOMALY_META
#    Consumed by _build_result() in every rule function and by pipeline.py
#    when it converts raw rule dicts → RuleResult objects.
# ═══════════════════════════════════════════════════════════════════════════════

ANOMALY_META: dict[str, dict] = {
    # ── Resource efficiency ───────────────────────────────────────────────────
    AnomalyType.OVER_PROVISIONED:       {"severity": Severity.MEDIUM,   "base_confidence": 0.50},
    AnomalyType.UNDER_PROVISIONED:      {"severity": Severity.HIGH,     "base_confidence": 0.50},
    AnomalyType.UNBALANCED_UTILIZATION: {"severity": Severity.MEDIUM,   "base_confidence": 0.50},

    # ── Performance ───────────────────────────────────────────────────────────
    AnomalyType.CPU_SPIKE_RISK:         {"severity": Severity.HIGH,     "base_confidence": 0.50},
    AnomalyType.MEMORY_PRESSURE:        {"severity": Severity.HIGH,     "base_confidence": 0.50},
    AnomalyType.NETWORK_SATURATION:     {"severity": Severity.MEDIUM,   "base_confidence": 0.50},

    # ── Security ──────────────────────────────────────────────────────────────
    AnomalyType.EXPOSED_WITH_IDENTITY:  {"severity": Severity.CRITICAL, "base_confidence": 0.70},
    AnomalyType.EXPOSED_NO_IDENTITY:    {"severity": Severity.HIGH,     "base_confidence": 0.60},
    AnomalyType.HIGH_NETWORK_EXPOSURE:  {"severity": Severity.HIGH,     "base_confidence": 0.60},

    # ── Behavioural ───────────────────────────────────────────────────────────
    AnomalyType.IDLE_BUT_EXPOSED:       {"severity": Severity.HIGH,     "base_confidence": 0.60},
    AnomalyType.CPU_MEMORY_MISMATCH:    {"severity": Severity.MEDIUM,   "base_confidence": 0.50},

    # ── Normal ────────────────────────────────────────────────────────────────
    AnomalyType.HEALTHY:                {"severity": Severity.NONE,     "base_confidence": 1.00},
}


# ═══════════════════════════════════════════════════════════════════════════════
# 2. RULE THRESHOLDS
#    All numeric cut-offs in one place.  Rule functions import the relevant
#    namespace object instead of defining magic numbers inline.
#    Variable names match the local names already used in the rule files
#    (CPU_AVG_THRESHOLD, MEM_THRESHOLD, etc.) so grep finds both sides.
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class _EfficiencyThresholds:
    """Thresholds for rules/efficiency.py"""
    # check_over_provisioned
    OVER_CPU_AVG_THRESHOLD:  float = 10.0
    OVER_CPU_P95_THRESHOLD:  float = 20.0
    OVER_MEM_THRESHOLD:      float = 40.0
    OVER_NET_THRESHOLD:      float = 20.0

    # check_under_provisioned
    UNDER_CPU_AVG_THRESHOLD: float = 85.0
    UNDER_CPU_P95_THRESHOLD: float = 95.0
    UNDER_MEM_THRESHOLD:     float = 85.0

    # check_unbalanced_utilization
    UNBAL_CPU_HIGH:          float = 75.0
    UNBAL_CPU_LOW:           float = 30.0
    UNBAL_MEM_HIGH:          float = 75.0
    UNBAL_MEM_LOW:           float = 30.0
    UNBAL_NET_HIGH:          float = 70.0


@dataclass(frozen=True)
class _PerformanceThresholds:
    """Thresholds for rules/performance.py"""
    # check_cpu_spike_risk
    SPIKE_CPU_P95_THRESHOLD: float = 90.0
    SPIKE_CPU_AVG_CEILING:   float = 70.0
    SPIKE_MIN_SPREAD:        float = 20.0

    # check_memory_pressure
    MEM_THRESHOLD:           float = 85.0
    MEM_CRITICAL:            float = 95.0
    MEM_CPU_CORROBORATE:     float = 60.0

    # check_network_saturation
    NET_THRESHOLD:           float = 80.0
    NET_CRITICAL:            float = 95.0
    NET_CPU_LOW:             float = 40.0


@dataclass(frozen=True)
class _SecurityThresholds:
    """Thresholds for rules/security.py"""
    # check_exposed_with_identity
    EWI_NET_ACTIVITY_THRESHOLD: float = 30.0
    EWI_CPU_ACTIVITY_THRESHOLD: float = 30.0

    # check_exposed_no_identity
    ENI_NET_HIGH_THRESHOLD:     float = 50.0
    ENI_NET_LOW_THRESHOLD:      float = 10.0

    # check_high_network_exposure
    HNE_NET_THRESHOLD:          float = 70.0
    HNE_NET_CRITICAL:           float = 90.0
    HNE_CPU_ACTIVE_THRESHOLD:   float = 40.0


@dataclass(frozen=True)
class _BehaviouralThresholds:
    """Thresholds for rules/behavioral.py"""
    # check_cpu_memory_mismatch
    CMM_HIGH_THRESHOLD:      float = 75.0
    CMM_LOW_THRESHOLD:       float = 30.0
    CMM_MIN_GAP:             float = 40.0

    # check_idle_but_exposed
    IBE_CPU_AVG_IDLE:        float = 10.0
    IBE_CPU_P95_IDLE:        float = 20.0
    IBE_MEM_IDLE:            float = 35.0
    IBE_NET_IDLE:            float = 15.0


# Public namespace objects — import these in rule files
class RuleThresholds:
    """
    Namespace for all rule thresholds.

    Usage in rule files:
        from config import RuleThresholds
        CPU_AVG_THRESHOLD = RuleThresholds.efficiency.OVER_CPU_AVG_THRESHOLD
    """
    efficiency:   _EfficiencyThresholds   = _EfficiencyThresholds()
    performance:  _PerformanceThresholds  = _PerformanceThresholds()
    security:     _SecurityThresholds     = _SecurityThresholds()
    behavioural:  _BehaviouralThresholds  = _BehaviouralThresholds()


# ═══════════════════════════════════════════════════════════════════════════════
# 3. SCORER CONFIG
#    Co-fire boost amounts consumed by ConfidenceScorer._apply_co_fire_boost.
#    Confidence computation bounds shared with _compute_confidence().
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class _ScorerConfig:
    # _compute_confidence output bounds
    CONFIDENCE_FLOOR:   float = 0.40   # never claim less than this
    CONFIDENCE_CEILING: float = 0.97   # never claim more than this
    CONFIDENCE_SCALE:   float = 0.57   # raw signal → confidence range width

    # Co-fire boosts: (type_a, type_b, boost_amount)
    # When both types fire for the same resource, the winner gets +boost
    CO_FIRE_BOOSTS: tuple = (
        (AnomalyType.EXPOSED_WITH_IDENTITY,  AnomalyType.HIGH_NETWORK_EXPOSURE, 0.05),
        (AnomalyType.EXPOSED_WITH_IDENTITY,  AnomalyType.UNDER_PROVISIONED,     0.03),
        (AnomalyType.EXPOSED_NO_IDENTITY,    AnomalyType.HIGH_NETWORK_EXPOSURE,  0.04),
        (AnomalyType.CPU_MEMORY_MISMATCH,    AnomalyType.MEMORY_PRESSURE,        0.03),
        (AnomalyType.IDLE_BUT_EXPOSED,       AnomalyType.EXPOSED_WITH_IDENTITY,  0.05),
    )

    # Hard cap applied after any boost
    CO_FIRE_BOOST_CAP: float = 0.97


ScorerConfig = _ScorerConfig()


# ═══════════════════════════════════════════════════════════════════════════════
# 4. ROUTER CONFIG
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class _RouterConfig:
    # Anomalies with confidence below this go to fast path (skip LLM)
    MIN_CONFIDENCE_FOR_LLM: float = 0.50

    # These severities always go to the LLM path regardless of confidence
    ALWAYS_LLM_SEVERITIES: frozenset = frozenset({Severity.CRITICAL})


RouterConfig = _RouterConfig()


# ═══════════════════════════════════════════════════════════════════════════════
# 5. PIPELINE CONFIG
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class _PipelineConfig:
    # Maximum resources processed in a single run() call.
    # Larger batches are chunked automatically by pipeline.py.
    MAX_BATCH_SIZE: int = 500

    # Print a [INFO] line per resource when True.
    VERBOSE_LOGGING: bool = False

    # When True, pipeline.run() continues after a per-resource error instead
    # of re-raising.  Always True in production; set False in tests for
    # clearer failure messages.
    CONTINUE_ON_ERROR: bool = True


PipelineConfig = _PipelineConfig()