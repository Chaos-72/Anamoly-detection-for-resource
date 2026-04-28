"""
core/scorer.py
--------------
Two responsibilities:

  1. Signal-strength helpers (_signal_strength_below / _signal_strength_above)
     and _compute_confidence — used directly by every rule function in rules/.
     Defined here so rules/ imports from one place instead of duplicating.

  2. ConfidenceScorer — a class that takes ALL RuleResults that fired for a
     resource, selects the highest-priority winner, applies any cross-rule
     adjustments, and returns a ScoredResult ready for the router.

Priority order (descending):
  critical  >  high  >  medium  >  none

When two rules share the same severity, the one with the higher confidence
wins.  All fired results are preserved in ScoredResult.all_fired so the
output builder can surface secondary anomalies.
"""

from __future__ import annotations

from config import ANOMALY_META
from core.models import (
    AnomalyType,
    RuleResult,
    RoutePath,
    ScoredResult,
    Severity,
)


# ─── Severity priority map  (higher = wins tie-break) ───────────────────────

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.NONE:     0,
    Severity.MEDIUM:   1,
    Severity.HIGH:     2,
    Severity.CRITICAL: 3,
}


# ─── Signal-strength helpers ─────────────────────────────────────────────────
# These are module-level functions (not methods) so rule files can import them
# directly:  from core.scorer import _signal_strength_above


def _signal_strength_below(actual: float, threshold: float) -> float:
    """
    How strongly does 'actual' signal that it is below 'threshold'?

    actual=1,  threshold=10 → 0.90  (very far below → strong signal)
    actual=9,  threshold=10 → 0.10  (barely below   → weak signal)
    actual=10, threshold=10 → 0.0   (right at boundary)

    Returns a value in [0.0, 1.0].
    """
    if threshold == 0:
        return 0.0
    strength = (threshold - actual) / threshold
    return max(0.0, min(1.0, strength))


def _signal_strength_above(actual: float, threshold: float) -> float:
    """
    How strongly does 'actual' signal that it is above 'threshold'?

    actual=99, threshold=80 → 0.95  (very far above → strong signal)
    actual=82, threshold=80 → 0.10  (barely above   → weak signal)

    Returns a value in [0.0, 1.0].
    """
    if threshold >= 100:
        return 0.0
    strength = (actual - threshold) / (100 - threshold)
    return max(0.0, min(1.0, strength))


def _compute_confidence(signals: list[float], anomaly_type: str) -> float:
    """
    Average the signal strengths and map to a final confidence score.

    signals     : list of 0–1 floats, one per contributing metric.
    anomaly_type: passed through for future per-type calibration hooks.

    Why average?
      All signals must agree for high confidence.  If cpu is very low but
      memory is borderline, that dampens the score — which is the right
      behaviour (less certain = lower confidence).

    Output range: [0.40, 0.97]
      We never claim <40% (then why flag it?) or >97% (rules aren't perfect).
    """
    if not signals:
        return 0.0

    raw        = sum(signals) / len(signals)
    confidence = 0.40 + (raw * 0.57)
    return round(confidence, 2)


def _build_result(anomaly_type: str, confidence: float, reason: str, resource: dict) -> dict:
    """Build the standard raw rule result dict returned by every rule."""
    severity = ANOMALY_META[anomaly_type]["severity"]
    return {
        "anomaly_type": anomaly_type,
        "severity": severity.value,
        "confidence": round(float(confidence), 2),
        "reason": reason,
    }


# ─── ConfidenceScorer ────────────────────────────────────────────────────────

class ConfidenceScorer:
    """
    Receives all RuleResults that fired for a single resource and produces
    one ScoredResult.

    Usage (called by pipeline.py):
        scorer = ConfidenceScorer()
        scored = scorer.score(resource_id="i-1", fired_results=[r1, r2])
    """

    # Cross-rule confidence boost: when these two anomaly types co-fire,
    # the winner's confidence is nudged up because corroboration raises
    # certainty.  Boost is additive, capped at 0.97.
    _CO_FIRE_BOOSTS: list[tuple[AnomalyType, AnomalyType, float]] = [
        # Security + performance co-fire is the most dangerous combination
        (AnomalyType.EXPOSED_WITH_IDENTITY,  AnomalyType.HIGH_NETWORK_EXPOSURE, 0.05),
        (AnomalyType.EXPOSED_WITH_IDENTITY,  AnomalyType.UNDER_PROVISIONED,     0.03),
        (AnomalyType.EXPOSED_NO_IDENTITY,    AnomalyType.HIGH_NETWORK_EXPOSURE,  0.04),
        # Behavioural + performance co-fire adds certainty
        (AnomalyType.CPU_MEMORY_MISMATCH,    AnomalyType.MEMORY_PRESSURE,        0.03),
        (AnomalyType.IDLE_BUT_EXPOSED,       AnomalyType.EXPOSED_WITH_IDENTITY,  0.05),
    ]

    def score(
        self,
        resource_id: str,
        fired_results: list[RuleResult],
    ) -> ScoredResult:
        """
        Select the winning RuleResult and return a ScoredResult.

        Parameters
        ----------
        resource_id   : str
            Identifier for the resource being scored (passed through).
        fired_results : list[RuleResult]
            All non-None results returned by the rule runner.
            Empty list means every rule returned None → resource is healthy.
        """
        # ── No rules fired → healthy ─────────────────────────────────────
        if not fired_results:
            healthy = RuleResult(
                anomaly_type = AnomalyType.HEALTHY,
                severity     = Severity.NONE,
                confidence   = 1.0,
                reason       = "All metrics are within acceptable ranges.",
            )
            return ScoredResult(
                resource_id  = resource_id,
                is_anomalous = False,
                rule_result  = healthy,
                all_fired    = [],
            )

        # ── Select winner: highest severity, then highest confidence ─────
        winner = max(
            fired_results,
            key=lambda r: (_SEVERITY_RANK[r.severity], r.confidence),
        )

        # ── Apply cross-rule confidence boost ────────────────────────────
        winner = self._apply_co_fire_boost(winner, fired_results)

        # ── Build secondary list (all fired except winner) ───────────────
        secondary = [r for r in fired_results if r.anomaly_type != winner.anomaly_type]

        return ScoredResult(
            resource_id  = resource_id,
            is_anomalous = True,
            rule_result  = winner,
            all_fired    = fired_results,
        )

    # ── Private helpers ───────────────────────────────────────────────────────

    def _apply_co_fire_boost(
        self,
        winner: RuleResult,
        all_fired: list[RuleResult],
    ) -> RuleResult:
        """
        If the winner's anomaly_type appears in a co-fire pair AND the other
        member of that pair also fired, nudge the confidence up (capped at 0.97).

        Returns a new RuleResult (immutable model — cannot mutate in place).
        """
        fired_types = {r.anomaly_type for r in all_fired}
        boost = 0.0

        for type_a, type_b, amount in self._CO_FIRE_BOOSTS:
            if winner.anomaly_type in (type_a, type_b):
                other = type_b if winner.anomaly_type == type_a else type_a
                if other in fired_types:
                    boost += amount

        if boost == 0.0:
            return winner

        boosted_confidence = round(min(0.97, winner.confidence + boost), 2)

        # Pydantic frozen models require model_copy to produce a new instance
        return winner.model_copy(update={"confidence": boosted_confidence})