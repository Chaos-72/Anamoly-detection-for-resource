"""
rules/__init__.py
-----------------
Exports ALL_RULES — the single list pipeline.py iterates over.

Adding a new rule:
  1. Implement check_your_rule(resource: dict) -> dict | None in the
     appropriate module (efficiency.py / performance.py / security.py /
     behavioral.py).
  2. Import it here and append to ALL_RULES.  Nothing else needs to change.

Order within ALL_RULES does not affect correctness (the scorer picks the
winner by severity + confidence), but grouping by category keeps the list
readable and makes co-fire relationships obvious.
"""

from rules.efficiency  import (
    check_over_provisioned,
    check_under_provisioned,
    check_unbalanced_utilization,
)
from rules.performance import (
    check_cpu_spike_risk,
    check_memory_pressure,
    check_network_saturation,
)
from rules.security    import (
    check_exposed_with_identity,
    check_exposed_no_identity,
    check_high_network_exposure,
)
from rules.behavioral  import (
    check_cpu_memory_mismatch,
    check_idle_but_exposed,
)

ALL_RULES: list = [
    # ── Resource efficiency ───────────────────────────────────────────────
    check_over_provisioned,
    check_under_provisioned,
    check_unbalanced_utilization,

    # ── Performance ───────────────────────────────────────────────────────
    check_cpu_spike_risk,
    check_memory_pressure,
    check_network_saturation,

    # ── Security ──────────────────────────────────────────────────────────
    check_exposed_with_identity,
    check_exposed_no_identity,
    check_high_network_exposure,

    # ── Behavioural ───────────────────────────────────────────────────────
    check_cpu_memory_mismatch,
    check_idle_but_exposed,
]