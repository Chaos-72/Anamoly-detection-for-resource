"""
main.py
-------
Entry point for SentnelOps.

Can be run in two modes:

  1. Demo mode (no arguments)
     Runs the built-in sample resources that cover every anomaly category,
     prints a formatted summary to stdout, and writes full JSON to
     sentnelops_results.json.

     $ python main.py

  2. File mode (--input flag)
     Reads a JSON file containing a list of resource dicts, runs the
     full pipeline, and writes results to --output (default:
     sentnelops_results.json).

     $ python main.py --input resources.json
     $ python main.py --input resources.json --output my_results.json --verbose

Flags
-----
  --input   PATH    JSON file to read resources from.
  --output  PATH    Where to write JSON results. Default: sentnelops_results.json
  --verbose         Enable per-resource stage logging from pipeline.py.
  --no-llm          Skip LLM calls entirely (forces fast path for all resources).
                    Useful for offline testing or when ANTHROPIC_API_KEY is absent.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from pipeline import Pipeline
from config import PipelineConfig


# ─── Sample resources ─────────────────────────────────────────────────────────
# One resource per major anomaly category + one healthy resource.
# These are the canonical test cases used during development.

SAMPLE_RESOURCES: list[dict] = [
    {
        # ── Healthy ──────────────────────────────────────────────────────────
        "resource_id":       "i-healthy-01",
        "cpu_avg":           35.0,
        "cpu_p95":           50.0,
        "memory_avg":        55.0,
        "network_pct":       12.0,
        "internet_facing":   False,
        "identity_attached": True,
    },
    {
        # ── over_provisioned ─────────────────────────────────────────────────
        "resource_id":       "i-over-01",
        "cpu_avg":           2.0,
        "cpu_p95":           5.0,
        "memory_avg":        15.0,
        "network_pct":       3.0,
        "internet_facing":   False,
        "identity_attached": False,
    },
    {
        # ── under_provisioned ────────────────────────────────────────────────
        "resource_id":       "i-under-01",
        "cpu_avg":           92.0,
        "cpu_p95":           98.0,
        "memory_avg":        88.0,
        "network_pct":       45.0,
        "internet_facing":   False,
        "identity_attached": True,
    },
    {
        # ── cpu_spike_risk ───────────────────────────────────────────────────
        "resource_id":       "i-spike-01",
        "cpu_avg":           30.0,
        "cpu_p95":           96.0,
        "memory_avg":        40.0,
        "network_pct":       10.0,
        "internet_facing":   False,
        "identity_attached": True,
    },
    {
        # ── memory_pressure ──────────────────────────────────────────────────
        "resource_id":       "i-mem-01",
        "cpu_avg":           65.0,
        "cpu_p95":           70.0,
        "memory_avg":        97.0,
        "network_pct":       20.0,
        "internet_facing":   False,
        "identity_attached": True,
    },
    {
        # ── exposed_with_identity (CRITICAL) ─────────────────────────────────
        "resource_id":       "i-exposed-01",
        "cpu_avg":           55.0,
        "cpu_p95":           70.0,
        "memory_avg":        60.0,
        "network_pct":       75.0,
        "internet_facing":   True,
        "identity_attached": True,
    },
    {
        # ── idle_but_exposed ─────────────────────────────────────────────────
        "resource_id":       "i-idle-01",
        "cpu_avg":           1.0,
        "cpu_p95":           3.0,
        "memory_avg":        8.0,
        "network_pct":       2.0,
        "internet_facing":   True,
        "identity_attached": False,
    },
    {
        # ── cpu_memory_mismatch (high mem / low CPU) ──────────────────────────
        "resource_id":       "i-mismatch-01",
        "cpu_avg":           5.0,
        "cpu_p95":           10.0,
        "memory_avg":        92.0,
        "network_pct":       8.0,
        "internet_facing":   False,
        "identity_attached": True,
    },
    {
        # ── Missing required field (validation failure) ───────────────────────
        "resource_id":       "i-bad-01",
        "cpu_p95":           50.0,
        # cpu_avg intentionally missing
        "memory_avg":        60.0,
    },
]


# ─── Formatting helpers ───────────────────────────────────────────────────────

# ANSI colour codes — disabled automatically on Windows or non-TTY outputs
_USE_COLOUR = sys.stdout.isatty() and os.name != "nt"

_COLOUR = {
    "reset":   "\033[0m"  if _USE_COLOUR else "",
    "bold":    "\033[1m"  if _USE_COLOUR else "",
    "red":     "\033[31m" if _USE_COLOUR else "",
    "yellow":  "\033[33m" if _USE_COLOUR else "",
    "green":   "\033[32m" if _USE_COLOUR else "",
    "cyan":    "\033[36m" if _USE_COLOUR else "",
    "magenta": "\033[35m" if _USE_COLOUR else "",
    "gray":    "\033[90m" if _USE_COLOUR else "",
}

_SEVERITY_COLOUR = {
    "critical": _COLOUR["red"],
    "high":     _COLOUR["yellow"],
    "medium":   _COLOUR["cyan"],
    "none":     _COLOUR["green"],
}


def _colourise(text: str, colour: str) -> str:
    return f"{_COLOUR.get(colour, '')}{text}{_COLOUR['reset']}"


def _severity_badge(severity: str) -> str:
    colour = _SEVERITY_COLOUR.get(severity, "")
    label  = severity.upper().ljust(8)
    return f"{colour}[{label}]{_COLOUR['reset']}"


def _print_result(result: dict, index: int) -> None:
    """Pretty-print one pipeline result to stdout."""
    rid          = result.get("resource_id", "UNKNOWN")
    is_anomalous = result.get("is_anomalous")
    error        = result.get("error")

    # Header
    print(f"\n{'─' * 64}")
    print(f"  {_colourise(f'#{index + 1}', 'bold')}  {_colourise(rid, 'bold')}")
    print(f"{'─' * 64}")

    # Preprocessing failure
    if error and is_anomalous is None:
        print(f"  {_colourise('PREPROCESSING ERROR', 'red')}: {error}")
        return

    # Pipeline error (unexpected)
    if error:
        print(f"  {_colourise('PIPELINE ERROR', 'red')}: {error}")
        return

    # Normal output
    severity     = result.get("severity", "none")
    anomaly_type = result.get("anomaly_type", "unknown")
    confidence   = result.get("confidence", 0.0)
    path_taken   = result.get("path_taken", "")
    reason       = result.get("reason", "")
    action       = result.get("action", "")
    secondary    = result.get("secondary_anomalies", [])

    status_str = (
        _colourise("ANOMALOUS", "red")
        if is_anomalous
        else _colourise("HEALTHY", "green")
    )
    print(f"  Status      : {status_str}")
    print(f"  Anomaly     : {_colourise(anomaly_type, 'bold')}")
    print(f"  Severity    : {_severity_badge(severity)}")
    print(f"  Confidence  : {confidence:.0%}")
    print(f"  Path        : {_colourise(path_taken, 'gray')}")

    if secondary:
        print(f"  Also fired  : {_colourise(', '.join(secondary), 'gray')}")

    print(f"\n  {_colourise('Reason', 'cyan')}")
    # Wrap reason at 60 chars for readability
    words, line = reason.split(), ""
    for word in words:
        if len(line) + len(word) + 1 > 60:
            print(f"    {line}")
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        print(f"    {line}")

    print(f"\n  {_colourise('Recommended action', 'cyan')}")
    words, line = action.split(), ""
    for word in words:
        if len(line) + len(word) + 1 > 60:
            print(f"    {line}")
            line = word
        else:
            line = f"{line} {word}".strip()
    if line:
        print(f"    {line}")


def _print_summary(results: list[dict]) -> None:
    """Print a one-line-per-resource summary table."""
    print(f"\n{'═' * 64}")
    print(f"  {'SUMMARY':^60}")
    print(f"{'═' * 64}")

    total      = len(results)
    anomalous  = sum(1 for r in results if r.get("is_anomalous") is True)
    healthy    = sum(1 for r in results if r.get("is_anomalous") is False)
    errors     = sum(1 for r in results if r.get("is_anomalous") is None)

    print(f"  Total      : {total}")
    print(f"  Anomalous  : {_colourise(str(anomalous), 'red')}")
    print(f"  Healthy    : {_colourise(str(healthy), 'green')}")
    print(f"  Errors     : {_colourise(str(errors), 'yellow')}")

    severity_counts: dict[str, int] = {}
    for r in results:
        sev = r.get("severity")
        if sev and sev != "none":
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

    if severity_counts:
        print()
        for sev in ("critical", "high", "medium"):
            count = severity_counts.get(sev, 0)
            if count:
                print(f"  {_severity_badge(sev)} : {count}")

    print(f"{'═' * 64}\n")


# ─── CLI ─────────────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog        = "sentnelops",
        description = "Cloud resource anomaly detection pipeline.",
    )
    parser.add_argument(
        "--input",
        metavar = "PATH",
        help    = "Path to a JSON file containing a list of resource dicts.",
    )
    parser.add_argument(
        "--output",
        metavar  = "PATH",
        default  = "sentnelops_results.json",
        help     = "Where to write JSON results (default: sentnelops_results.json).",
    )
    parser.add_argument(
        "--verbose",
        action  = "store_true",
        help    = "Enable per-resource stage logging.",
    )
    parser.add_argument(
        "--no-llm",
        action  = "store_true",
        dest    = "no_llm",
        help    = "Skip LLM calls (fast path for all resources).",
    )
    return parser.parse_args()


def _load_resources(input_path: str) -> list[dict]:
    path = Path(input_path)
    if not path.exists():
        print(f"[ERROR] Input file not found: {input_path}", file=sys.stderr)
        sys.exit(1)
    try:
        with open(path) as f:
            data = json.load(f)
        if not isinstance(data, list):
            print("[ERROR] Input JSON must be a list of resource dicts.", file=sys.stderr)
            sys.exit(1)
        return data
    except json.JSONDecodeError as exc:
        print(f"[ERROR] Failed to parse JSON: {exc}", file=sys.stderr)
        sys.exit(1)


def _write_results(results: list[dict], output_path: str) -> None:
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2, default=str)
    print(f"\n  Results written to: {_colourise(output_path, 'bold')}")


# ─── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    args = _parse_args()

    # ── Apply flags that modify global config behaviour ───────────────────
    if args.verbose:
        # Monkeypatch PipelineConfig to enable verbose logging for this run.
        # config objects are frozen dataclasses; we use object.__setattr__
        # as a deliberate override (CLI flag takes precedence over config file).
        object.__setattr__(PipelineConfig, "VERBOSE_LOGGING", True)

    if args.no_llm:
        # Patch the router's LLM confidence floor to 1.01 so nothing ever
        # reaches the LLM path (max real confidence is 0.97).
        from core import router as _router_module
        _router_module._MIN_CONFIDENCE_FOR_LLM = 1.01
        print(_colourise("[INFO] --no-llm: LLM path disabled, using fast path for all resources.", "gray"))

    # ── Load resources ────────────────────────────────────────────────────
    if args.input:
        resources = _load_resources(args.input)
        print(f"[INFO] Loaded {len(resources)} resource(s) from '{args.input}'.")
    else:
        resources = SAMPLE_RESOURCES
        print(_colourise(
            f"[INFO] No --input provided. Running {len(resources)} built-in sample resources.",
            "gray",
        ))

    # ── Run pipeline ──────────────────────────────────────────────────────
    print(_colourise("\nStarting SentnelOps pipeline...\n", "bold"))
    pipeline = Pipeline()
    results  = pipeline.run_batch(resources)

    # ── Print results ─────────────────────────────────────────────────────
    for idx, result in enumerate(results):
        _print_result(result, idx)

    _print_summary(results)

    # ── Write JSON output ─────────────────────────────────────────────────
    _write_results(results, args.output)


if __name__ == "__main__":
    main()