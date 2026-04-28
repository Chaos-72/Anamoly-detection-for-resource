"""
core/router.py
--------------
Routing decision gate — Layer 4 in the architecture diagram.

Reads a ScoredResult and decides which downstream path to take:

  ┌─────────────────────────────────────────────────────────┐
  │              Routing decision                           │
  │    is_anomalous?  →  LLM path  :  fast path            │
  └─────────────────────────────────────────────────────────┘

LLM path  : resource is anomalous.  LLM reasoning layer will generate
            a natural-language explanation and a suggested action.

Fast path : resource is healthy.  A lightweight template produces the
            reason string and a standard "no action needed" message.
            No LLM call is made — fast and cheap.

The router deliberately knows nothing about *how* the LLM path or fast
path work internally.  It only decides *which* path and wraps the decision
in a RoutingDecision so pipeline.py can dispatch accordingly.
"""

from __future__ import annotations

from core.models import (
    RoutePath,
    RoutingDecision,
    ScoredResult,
    Severity,
    AnomalyType,
)


# ─── Confidence threshold ────────────────────────────────────────────────────
# A rule that fired but produced very low confidence (below this floor) is
# treated as a weak signal and routed to the fast path instead of the LLM.
# This avoids expensive LLM calls for borderline detections.
_MIN_CONFIDENCE_FOR_LLM: float = 0.50


# ─── Severity override  ──────────────────────────────────────────────────────
# Critical-severity anomalies always go to the LLM path regardless of
# confidence, because the stakes are too high to skip reasoning.
_ALWAYS_LLM_SEVERITIES: frozenset[Severity] = frozenset({
    Severity.CRITICAL,
})


class Router:
    """
    Stateless router.  Takes a ScoredResult, returns a RoutingDecision.

    Usage (called by pipeline.py):
        router  = Router()
        decision = router.route(scored_result)
    """

    def route(self, scored_result: ScoredResult) -> RoutingDecision:
        """
        Determine which path this scored result should take.

        Decision logic (evaluated in order):
          1. Not anomalous          → fast path  (healthy, no LLM needed)
          2. Critical severity      → LLM path   (always, regardless of confidence)
          3. Confidence < threshold → fast path  (weak signal, save LLM call)
          4. Default                → LLM path   (anomalous + confident enough)
        """
        path = self._select_path(scored_result)
        return RoutingDecision(scored_result=scored_result, path=path)

    # ── Private ───────────────────────────────────────────────────────────────

    def _select_path(self, scored_result: ScoredResult) -> RoutePath:
        rule   = scored_result.rule_result
        is_anomalous  = scored_result.is_anomalous
        severity      = rule.severity
        confidence    = rule.confidence

        # Rule 1: healthy → fast path
        if not is_anomalous:
            return RoutePath.FAST_PATH

        # Rule 2: critical severity → LLM path regardless of confidence
        if severity in _ALWAYS_LLM_SEVERITIES:
            return RoutePath.LLM_PATH

        # Rule 3: low confidence → fast path (weak signal)
        if confidence < _MIN_CONFIDENCE_FOR_LLM:
            return RoutePath.FAST_PATH

        # Rule 4: anomalous + confident enough → LLM path
        return RoutePath.LLM_PATH