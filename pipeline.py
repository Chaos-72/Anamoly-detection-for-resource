"""
pipeline.py
-----------
End-to-end orchestrator — wires every stage of the architecture together
in the exact order shown in the system diagram:

  raw dict(s)
      │
      ▼
  [Layer 1]  DataPreprocessor.preprocess()
      │         _fill_defaults → _validate_structure → _sanitize_values
      │         returns: cleaned dict  |  PreprocessingError
      ▼
  [Layer 2]  RuleRunner.run_all()
      │         runs every rule function against the cleaned resource
      │         returns: list[RuleResult]   (only the rules that fired)
      ▼
  [Layer 3]  ConfidenceScorer.score()
      │         selects winner, applies co-fire boosts
      │         returns: ScoredResult
      ▼
  [Layer 4]  Router.route()
      │         is_anomalous? → LLM path : fast path
      │         returns: RoutingDecision
      ▼
  [Layer 5]  OutputBuilder.build()
      │         LLM path  → Anthropic API → reason + action
      │         fast path → template      → reason + action
      │         returns: FinalOutput
      ▼
  structured JSON  (FinalOutput.model_dump())

Public API
----------
  pipeline = Pipeline()
  result   = pipeline.run(resource_dict)          # single resource
  results  = pipeline.run_batch(list_of_dicts)    # list of resources

Both return plain dicts (JSON-serialisable), not Pydantic models, so
callers don't need to import any model classes.
"""

from __future__ import annotations

import traceback
from typing import Union

from config import ANOMALY_META, PipelineConfig
from core.models import (
    AnomalyType,
    FinalOutput,
    PreprocessingError,
    RuleResult,
    RoutePath,
    Severity,
)
from core.output_builder import OutputBuilder
from core.router import Router
from core.scorer import ConfidenceScorer
from rules import ALL_RULES


# ─── Internal helpers ────────────────────────────────────────────────────────

def _log(msg: str, verbose: bool = False) -> None:
    """Print only when verbose logging is enabled in PipelineConfig."""
    if verbose or PipelineConfig.VERBOSE_LOGGING:
        print(msg)


def _dict_to_rule_result(raw: dict) -> RuleResult:
    """
    Convert the raw dict that every rule function returns into a typed
    RuleResult.  Rules return dicts (not models) to keep them independent
    of Pydantic — this function is the bridge.

    raw dict shape (from _build_result):
        {
          "anomaly_type": "over_provisioned",
          "severity":     "medium",
          "confidence":   0.72,
          "reason":       "CPU avg 5% ...",
        }
    """
    anomaly_type_str = raw["anomaly_type"]
    anomaly_type     = AnomalyType(anomaly_type_str)

    # Pull severity from ANOMALY_META to stay consistent with config —
    # the rule dict already has the right string, but we validate via enum.
    severity_str = raw.get("severity") or ANOMALY_META[anomaly_type]["severity"]
    severity     = Severity(severity_str)

    return RuleResult(
        anomaly_type = anomaly_type,
        severity     = severity,
        confidence   = float(raw["confidence"]),
        reason       = raw["reason"],
    )


# ─── Rule runner ─────────────────────────────────────────────────────────────

class RuleRunner:
    """
    Runs every rule function in ALL_RULES against a cleaned resource dict
    and collects the ones that fired (returned a non-None dict).

    Keeps pipeline.py decoupled from individual rule imports — adding a new
    rule only requires updating rules/__init__.py:ALL_RULES.
    """

    def run_all(self, resource: dict) -> list[RuleResult]:
        """
        Execute all rules and return typed results for the ones that fired.

        Parameters
        ----------
        resource : dict
            Sanitised resource dict produced by DataPreprocessor.

        Returns
        -------
        list[RuleResult]
            Empty list → no anomalies detected (resource is healthy).
        """
        fired: list[RuleResult] = []

        import rules as _rules_pkg
        for rule_fn in _rules_pkg.ALL_RULES:
            try:
                raw_result = rule_fn(resource)
            except Exception as exc:
                # A buggy rule must not abort the whole resource evaluation.
                # Log and skip — other rules still run.
                print(f"[WARN] Rule '{rule_fn.__name__}' raised an exception: {exc}")
                continue

            if raw_result is None:
                continue  # rule did not fire — expected, not an error

            fired.append(_dict_to_rule_result(raw_result))

        return fired


# ─── Pipeline ────────────────────────────────────────────────────────────────

class Pipeline:
    """
    Orchestrates all pipeline stages for one or many resources.

    Components are instantiated once and reused across all resources in a
    batch — they are all stateless so this is safe.

    Usage
    -----
        pipeline = Pipeline()

        # Single resource
        result = pipeline.run(resource_dict)

        # Batch
        results = pipeline.run_batch([dict1, dict2, ...])
    """

    def __init__(self) -> None:
        # Import DataPreprocessor here to mirror the Colab structure where
        # it lives in the same notebook scope.  Move to a top-level import
        # once preprocessor.py is extracted to core/preprocessor.py.
        from core.preprocessor import DataPreprocessor

        self._preprocessor  = DataPreprocessor()
        self._rule_runner   = RuleRunner()
        self._scorer        = ConfidenceScorer()
        self._router        = Router()
        self._output_builder = OutputBuilder()

    # ── Public API ────────────────────────────────────────────────────────────

    def run(self, resource: dict) -> dict:
        """
        Process a single resource dict through the full pipeline.

        Returns a plain dict (JSON-serialisable).  Never raises — errors are
        captured in the returned dict under an "error" key.
        """
        resource_id = resource.get("resource_id", "UNKNOWN")

        try:
            return self._run_single(resource)

        except Exception as exc:
            if not PipelineConfig.CONTINUE_ON_ERROR:
                raise
            print(f"[ERROR] Pipeline failed for '{resource_id}': {exc}")
            if PipelineConfig.VERBOSE_LOGGING:
                traceback.print_exc()
            return {
                "resource_id":  resource_id,
                "error":        str(exc),
                "is_anomalous": None,
            }

    def run_batch(self, resources: list[dict]) -> list[dict]:
        """
        Process a list of resource dicts.  Results are returned in the same
        order as the input list.

        Batches larger than PipelineConfig.MAX_BATCH_SIZE are chunked
        automatically; this is logged but not an error.
        """
        total = len(resources)
        if total > PipelineConfig.MAX_BATCH_SIZE:
            _log(
                f"[INFO] Batch size {total} exceeds MAX_BATCH_SIZE "
                f"({PipelineConfig.MAX_BATCH_SIZE}). Processing in chunks.",
                verbose=True,
            )

        results = []
        for idx, resource in enumerate(resources):
            resource_id = resource.get("resource_id", f"idx-{idx}")
            _log(f"[INFO] Processing {idx + 1}/{total}: {resource_id}")
            results.append(self.run(resource))

        return results

    # ── Private: single resource ──────────────────────────────────────────────

    def _run_single(self, raw_resource: dict) -> dict:
        """
        Execute all pipeline stages for one resource.
        Returns a plain dict.  Raises on any unrecoverable error.
        """
        resource_id = raw_resource.get("resource_id", "UNKNOWN")

        # ── Stage 1: Preprocessing ────────────────────────────────────────
        preprocessed = self._preprocessor.preprocess(raw_resource)

        # Preprocessor returns a dict with an "error" key on validation failure
        if "error" in preprocessed:
            _log(f"[WARN] Preprocessing failed for '{resource_id}': "
                 f"{preprocessed['error']}")
            return preprocessed   # early exit — shape matches PreprocessingError

        cleaned = preprocessed   # sanitised dict, all fields guaranteed present
        _log(f"[INFO] '{resource_id}' preprocessed OK.")

        # ── Stage 2: Rule engine ──────────────────────────────────────────
        fired_results: list[RuleResult] = self._rule_runner.run_all(cleaned)
        _log(
            f"[INFO] '{resource_id}': {len(fired_results)} rule(s) fired — "
            + (
                ", ".join(r.anomaly_type.value for r in fired_results)
                if fired_results else "none"
            )
        )

        # ── Stage 3: Confidence scorer ────────────────────────────────────
        scored = self._scorer.score(
            resource_id   = resource_id,
            fired_results = fired_results,
        )
        _log(
            f"[INFO] '{resource_id}': winner={scored.rule_result.anomaly_type.value} "
            f"confidence={scored.rule_result.confidence}"
        )

        # ── Stage 4: Routing decision ─────────────────────────────────────
        routing_decision = self._router.route(scored)
        _log(f"[INFO] '{resource_id}': path={routing_decision.path.value}")

        # ── Stage 5: Output builder ───────────────────────────────────────
        final_output: FinalOutput = self._output_builder.build(
            routing_decision = routing_decision,
            resource         = cleaned,
        )

        # Serialise to a plain dict — enum values become strings automatically
        # because AnomalyType, Severity, RoutePath all inherit from str.
        return final_output.model_dump()