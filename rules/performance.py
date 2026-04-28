from core.scorer import _signal_strength_above, _signal_strength_below, _compute_confidence, _build_result


# CPU spike
def check_cpu_spike_risk(resource: dict) -> dict | None:
    """
    Fires when P95 is dangerously high even though the average looks acceptable.
    This is the 'calm average, violent spikes' pattern — a resource that appears
    fine on dashboards but regularly hits a wall under load.

    The gap between p95 and avg is the key signal: a large gap means the workload
    is bursty. We use both the absolute P95 level and the spread as signals.
    """
    CPU_P95_THRESHOLD  = 90.0   # P95 must be above this to matter
    CPU_AVG_CEILING    = 70.0   # avg must be BELOW this (otherwise it's just under_provisioned)
    MIN_SPREAD         = 20.0   # p95 must be at least this much higher than avg

    p95  = resource['cpu_p95']
    avg  = resource['cpu_avg']
    spread = p95 - avg

    if not (
        p95    > CPU_P95_THRESHOLD and
        avg    < CPU_AVG_CEILING   and
        spread > MIN_SPREAD
    ):
        return None

    # Signal 1: how alarmingly high is p95?
    sig_p95 = _signal_strength_above(p95, CPU_P95_THRESHOLD)

    # Signal 2: how large is the avg-to-p95 spread relative to the max possible?
    # spread / (100 - avg) → fraction of headroom consumed by spikes
    max_possible_spread = 100.0 - avg
    sig_spread = max_possible_spread and round(
        max(0.0, min(1.0, spread / max_possible_spread)), 4
    )

    signals = [sig_p95, sig_spread]
    confidence = _compute_confidence(signals, "cpu_spike_risk")

    reason = (
        f"CPU P95 {p95}% (threshold >{CPU_P95_THRESHOLD}%) "
        f"while avg is only {avg}% — "
        f"spike spread of {round(spread, 1)}% indicates bursty, "
        f"unpredictable CPU load"
    )

    return _build_result("cpu_spike_risk", confidence, reason, resource)



# Nenory usage

def check_memory_pressure(resource: dict) -> dict | None:
    """
    Fires when memory avg is consistently near saturation.
    Unlike CPU, memory doesn't 'spike and recover' cleanly — sustained high
    memory leads to swap, OOM kills, and cascading failures.

    We corroborate with CPU: if memory is maxed AND CPU is also elevated,
    the resource is truly overwhelmed (not just holding warm cache).
    """
    MEM_THRESHOLD      = 85.0
    MEM_CRITICAL       = 95.0   # above this → confidence gets a boost
    CPU_CORROBORATE    = 60.0   # CPU above this adds a corroborating signal

    mem = resource['memory_avg']

    if mem <= MEM_THRESHOLD:
        return None

    signals = [_signal_strength_above(mem, MEM_THRESHOLD)]
    reason_parts = [f"memory avg {mem}% (threshold >{MEM_THRESHOLD}%)"]

    # Critical memory zone — extra signal weight
    if mem > MEM_CRITICAL:
        signals.append(_signal_strength_above(mem, MEM_CRITICAL))
        reason_parts.append(f"memory is in critical zone (>{MEM_CRITICAL}%)")

    # CPU corroboration — resource is genuinely overwhelmed, not just caching
    if resource['cpu_avg'] > CPU_CORROBORATE:
        signals.append(_signal_strength_above(resource['cpu_avg'], CPU_CORROBORATE))
        reason_parts.append(
            f"CPU avg {resource['cpu_avg']}% also elevated — "
            f"resource is genuinely overwhelmed, not just warm cache"
        )

    confidence = _compute_confidence(signals, "memory_pressure")
    reason = "; ".join(reason_parts) + " — sustained memory saturation risks OOM events"

    return _build_result("memory_pressure", confidence, reason, resource)



# Networkd saturation 



def check_network_saturation(resource: dict) -> dict | None:
    """
    Fires when network_pct is unusually high.
    High network alone may be legitimate (e.g. a data pipeline node), but
    when paired with low compute it suggests the resource is a bandwidth sink
    rather than a processing node — worth flagging for review.

    We also check if the resource is internet-facing, which amplifies severity.
    """
    NET_THRESHOLD  = 80.0
    NET_CRITICAL   = 95.0
    CPU_LOW        = 40.0   # low CPU + high network = bandwidth-sink pattern

    net = resource['network_pct']

    if net <= NET_THRESHOLD:
        return None

    signals = [_signal_strength_above(net, NET_THRESHOLD)]
    reason_parts = [f"network usage {net}% (threshold >{NET_THRESHOLD}%)"]

    # Critical network zone
    if net > NET_CRITICAL:
        signals.append(_signal_strength_above(net, NET_CRITICAL))
        reason_parts.append(f"network is in critical zone (>{NET_CRITICAL}%)")

    # Low CPU with high network → bandwidth-sink pattern, adds signal
    if resource['cpu_avg'] < CPU_LOW:
        signals.append(_signal_strength_below(resource['cpu_avg'], CPU_LOW))
        reason_parts.append(
            f"CPU avg {resource['cpu_avg']}% is low — "
            f"bandwidth-sink pattern detected (high transfer, low processing)"
        )

    # Internet-facing flag is a corroborating concern (amplifies review urgency)
    if resource.get('internet_facing'):
        reason_parts.append("resource is internet-facing — high external bandwidth exposure")

    confidence = _compute_confidence(signals, "network_saturation")
    reason = "; ".join(reason_parts) + " — network throughput approaching saturation"

    return _build_result("network_saturation", confidence, reason, resource)


# 