from core.scorer import _signal_strength_above, _signal_strength_below, _compute_confidence, _build_result


def check_over_provisioned(resource: dict) -> dict | None:
    """
    Fires when CPU, P95, memory, and network are all low.
    Confidence scales with how far each metric is from its threshold.
    """
    CPU_AVG_THRESHOLD = 10.0
    CPU_P95_THRESHOLD = 20.0
    MEM_THRESHOLD     = 40.0
    NET_THRESHOLD     = 20.0

    # Check if ALL conditions are met first
    if not (
        resource['cpu_avg']    < CPU_AVG_THRESHOLD and
        resource['cpu_p95']    < CPU_P95_THRESHOLD and
        resource['memory_avg'] < MEM_THRESHOLD     and
        resource['network_pct']< NET_THRESHOLD
    ):
        return None   # condition not met, not this anomaly type

    # Compute per-signal strength
    signals = [
        _signal_strength_below(resource['cpu_avg'],     CPU_AVG_THRESHOLD),
        _signal_strength_below(resource['cpu_p95'],     CPU_P95_THRESHOLD),
        _signal_strength_below(resource['memory_avg'],  MEM_THRESHOLD),
        _signal_strength_below(resource['network_pct'], NET_THRESHOLD),
    ]

    confidence = _compute_confidence(signals, "over_provisioned")

    # Build a dynamic reason using actual values
    reason = (
        f"CPU avg {resource['cpu_avg']}% (threshold <{CPU_AVG_THRESHOLD}%), "
        f"P95 {resource['cpu_p95']}%, "
        f"memory {resource['memory_avg']}%, "
        f"network {resource['network_pct']}% — "
        f"resource is significantly underutilized"
    )

    return _build_result("over_provisioned", confidence, reason, resource)


# ==========================================================

def check_under_provisioned(resource: dict) -> dict | None:
    """
    Fires when CPU avg OR memory are consistently near their limits.
    P95 acts as a corroborating signal — if it's also high, confidence rises.
    We use OR (not AND) because a resource straining on any single axis is risky.
    """
    CPU_AVG_THRESHOLD = 85.0
    CPU_P95_THRESHOLD = 95.0
    MEM_THRESHOLD     = 85.0

    cpu_over = resource['cpu_avg']    > CPU_AVG_THRESHOLD
    mem_over = resource['memory_avg'] > MEM_THRESHOLD

    # At least one primary metric must breach — otherwise not this anomaly
    if not (cpu_over or mem_over):
        return None

    signals = []
    reason_parts = []

    if cpu_over:
        signals.append(_signal_strength_above(resource['cpu_avg'], CPU_AVG_THRESHOLD))
        reason_parts.append(f"CPU avg {resource['cpu_avg']}% (threshold >{CPU_AVG_THRESHOLD}%)")

    # P95 is a corroborating signal for CPU pressure — included when CPU is stressed
    if resource['cpu_p95'] > CPU_P95_THRESHOLD:
        signals.append(_signal_strength_above(resource['cpu_p95'], CPU_P95_THRESHOLD))
        reason_parts.append(f"P95 {resource['cpu_p95']}% (threshold >{CPU_P95_THRESHOLD}%)")

    if mem_over:
        signals.append(_signal_strength_above(resource['memory_avg'], MEM_THRESHOLD))
        reason_parts.append(f"memory {resource['memory_avg']}% (threshold >{MEM_THRESHOLD}%)")

    confidence = _compute_confidence(signals, "under_provisioned")
    reason = (
        ", ".join(reason_parts) +
        " — resource is operating near its capacity limits"
    )

    return _build_result("under_provisioned", confidence, reason, resource)



# ==========================================================

def check_unbalanced_utilization(resource: dict) -> dict | None:
    """
    Fires when one metric is high while the others are low.
    Classic symptom: a resource sized for a workload it no longer runs,
    or a misconfigured service that hammers only one subsystem.

    We check three imbalance profiles:
      - CPU-heavy: cpu_avg high, memory low
      - Memory-heavy: memory high, cpu_avg low
      - Network-heavy: network_pct high, cpu_avg and memory both low

    This is distinct from cpu_memory_mismatch (behavioral) — here we focus
    on provisioning imbalance, not behavioral anomaly.
    """
    CPU_HIGH  = 75.0
    CPU_LOW   = 30.0
    MEM_HIGH  = 75.0
    MEM_LOW   = 30.0
    NET_HIGH  = 70.0

    cpu_high = resource['cpu_avg']    > CPU_HIGH
    cpu_low  = resource['cpu_avg']    < CPU_LOW
    mem_high = resource['memory_avg'] > MEM_HIGH
    mem_low  = resource['memory_avg'] < MEM_LOW
    net_high = resource['network_pct']> NET_HIGH

    signals      = []
    reason_parts = []

    # Profile 1: CPU-heavy, memory idle
    if cpu_high and mem_low:
        signals.append(_signal_strength_above(resource['cpu_avg'],    CPU_HIGH))
        signals.append(_signal_strength_below(resource['memory_avg'], MEM_LOW))
        reason_parts.append(
            f"CPU avg {resource['cpu_avg']}% is high while "
            f"memory {resource['memory_avg']}% is low"
        )

    # Profile 2: Memory-heavy, CPU idle
    if mem_high and cpu_low:
        signals.append(_signal_strength_above(resource['memory_avg'], MEM_HIGH))
        signals.append(_signal_strength_below(resource['cpu_avg'],    CPU_LOW))
        reason_parts.append(
            f"memory {resource['memory_avg']}% is high while "
            f"CPU avg {resource['cpu_avg']}% is low"
        )

    # Profile 3: Network-heavy, compute idle
    if net_high and cpu_low and mem_low:
        signals.append(_signal_strength_above(resource['network_pct'], NET_HIGH))
        signals.append(_signal_strength_below(resource['cpu_avg'],     CPU_LOW))
        signals.append(_signal_strength_below(resource['memory_avg'],  MEM_LOW))
        reason_parts.append(
            f"network {resource['network_pct']}% is high while "
            f"CPU {resource['cpu_avg']}% and memory {resource['memory_avg']}% are both low"
        )

    # No imbalance profile matched
    if not signals:
        return None

    confidence = _compute_confidence(signals, "unbalanced_utilization")
    reason = "; ".join(reason_parts) + " — utilization is skewed across resource dimensions"

    return _build_result("unbalanced_utilization", confidence, reason, resource)

