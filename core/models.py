"""
core/models.py
--------------
Single source of truth for every data shape that flows through the pipeline.

Data flow:
  raw dict  →  Resource (validated input)
            →  RuleResult (one anomaly check output)
            →  ScoredResult (after confidence scorer)
            →  RoutingDecision (LLM path vs fast path)
            →  FinalOutput (structured JSON handed to caller)

Design principles:
  - All models are immutable (frozen=True) so pipeline stages cannot mutate
    data from a previous stage — they must produce a new object.
  - Optional fields always carry explicit defaults so callers never have to
    guard against KeyError / AttributeError.
  - Enums keep string literals from scattering across the codebase.
"""

from __future__ import annotations

from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, field_validator


# ─── Enums ──────────────────────────────────────────────────────────────────

class Severity(str, Enum):
    """
    Ordered severity levels.  str mixin lets them serialise as plain strings
    in JSON without extra .value calls.
    """
    NONE     = "none"       # healthy — no anomaly
    MEDIUM   = "medium"     # worth watching
    HIGH     = "high"       # needs attention soon
    CRITICAL = "critical"   # act immediately


class AnomalyType(str, Enum):
    """
    Canonical anomaly identifiers.
    Every rule function returns exactly one of these (or None).
    Must stay in sync with ANOMALY_META in config.py.
    """
    # Resource efficiency
    OVER_PROVISIONED       = "over_provisioned"
    UNDER_PROVISIONED      = "under_provisioned"
    UNBALANCED_UTILIZATION = "unbalanced_utilization"

    # Performance
    CPU_SPIKE_RISK         = "cpu_spike_risk"
    MEMORY_PRESSURE        = "memory_pressure"
    NETWORK_SATURATION     = "network_saturation"

    # Security
    EXPOSED_WITH_IDENTITY  = "exposed_with_identity"
    EXPOSED_NO_IDENTITY    = "exposed_no_identity"
    HIGH_NETWORK_EXPOSURE  = "high_network_exposure"

    # Behavioural
    CPU_MEMORY_MISMATCH    = "cpu_memory_mismatch"
    IDLE_BUT_EXPOSED       = "idle_but_exposed"

    # Normal
    HEALTHY                = "healthy"


class RoutePath(str, Enum):
    """Which downstream path the routing decision selects."""
    LLM_PATH   = "llm_path"    # anomalous → LLM generates explanation + action
    FAST_PATH  = "fast_path"   # healthy   → template reason, no LLM call


# ─── Stage 1: validated input ────────────────────────────────────────────────

class Resource(BaseModel, frozen=True):
    """
    Validated, sanitised resource record.
    Produced by DataPreprocessor after _fill_defaults + _validate_structure
    + _sanitize_values have all passed.

    All numeric fields are already clamped to [0.0, 100.0] by the
    preprocessor, so no range validation is duplicated here.
    """
    resource_id:      str
    cpu_avg:          float
    cpu_p95:          float
    memory_avg:       float
    network_pct:      float  = 0.0
    internet_facing:  bool   = False
    identity_attached: bool  = False

    @field_validator("resource_id")
    @classmethod
    def resource_id_not_empty(cls, v: str) -> str:
        if not v.strip():
            raise ValueError("resource_id must not be blank")
        return v


# ─── Stage 2: rule engine output ─────────────────────────────────────────────

class RuleResult(BaseModel, frozen=True):
    """
    Output of a single rule function (e.g. check_over_provisioned).

    Mirrors the dict that _build_result() returns, but typed.
    The rule runner in pipeline.py converts raw dicts → RuleResult objects
    so downstream stages work with typed data only.

    Fields
    ------
    anomaly_type : AnomalyType
        Which anomaly was detected.
    severity     : Severity
        Pulled from ANOMALY_META at rule evaluation time.
    confidence   : float
        Raw confidence in [0.40, 0.97] from _compute_confidence(),
        or 1.0 for the HEALTHY sentinel.
    reason       : str
        Human-readable description built inside the rule function.
        Used verbatim on the fast path; given to the LLM as context
        on the LLM path.
    """
    anomaly_type : AnomalyType
    severity     : Severity
    confidence   : float = Field(ge=0.0, le=1.0)
    reason       : str


# ─── Stage 3: confidence scorer output ───────────────────────────────────────

class ScoredResult(BaseModel, frozen=True):
    """
    Produced by the confidence scorer after it has:
      1. Selected the highest-priority RuleResult when multiple rules fire.
      2. Applied any cross-rule adjustments (e.g. security+performance co-fire).
      3. Determined is_anomalous.

    is_anomalous is False only when anomaly_type == AnomalyType.HEALTHY.
    """
    resource_id  : str
    is_anomalous : bool
    rule_result  : RuleResult               # winning rule after priority selection
    all_fired    : list[RuleResult] = Field(default_factory=list)
    # all_fired lets output_builder surface secondary anomalies if desired


# ─── Stage 4: routing decision ───────────────────────────────────────────────

class RoutingDecision(BaseModel, frozen=True):
    """
    Produced by the router.
    Carries the ScoredResult forward and tags it with which path to take.
    """
    scored_result : ScoredResult
    path          : RoutePath


# ─── Stage 5: final pipeline output ─────────────────────────────────────────

class FinalOutput(BaseModel, frozen=True):
    """
    The structured JSON object the pipeline returns to the caller.

    Matches the architecture diagram's final layer:
      is_anomalous · anomaly_type · reason · action · confidence · severity

    Fields
    ------
    resource_id   : str
    is_anomalous  : bool
    anomaly_type  : AnomalyType
    severity      : Severity
    confidence    : float        Rounded to 2 d.p.
    reason        : str          Rule-generated or LLM-generated explanation.
    action        : str          Recommended remediation step.
    path_taken    : RoutePath    Which branch produced this output.
    secondary_anomalies : list   Other anomaly types that also fired (informational).
    """
    resource_id          : str
    is_anomalous         : bool
    anomaly_type         : AnomalyType
    severity             : Severity
    confidence           : float = Field(ge=0.0, le=1.0)
    reason               : str
    action               : str
    path_taken           : RoutePath
    secondary_anomalies  : list[str] = Field(default_factory=list)


# ─── Preprocessing error shape ───────────────────────────────────────────────

class PreprocessingError(BaseModel, frozen=True):
    """
    Returned by DataPreprocessor when validation fails.
    Kept separate so callers can isinstance-check rather than inspect dicts.
    """
    resource_id  : str
    error        : str
    is_anomalous : None = None  # explicit None to match the early-exit shape