from core.scorer import _signal_strength_above, _signal_strength_below, _compute_confidence, _build_result


def check_cpu_memory_mismatch(resource: dict) -> dict | None:
    """
    Fires when CPU and memory diverge strongly from each other.
    This is a behavioural signal — normal workloads tend to stress CPU and
    memory together. A strong divergence suggests either:
    - A memory leak (memory climbs while CPU stays low)
    - A CPU-bound tight loop with minimal data (CPU high, memory low)
    - A misconfigured or stalled process

    We check both directions: CPU-high/memory-low and memory-high/CPU-low.
    The mismatch magnitude drives confidence.
    """
    HIGH_THRESHOLD  = 75.0
    LOW_THRESHOLD   = 30.0
    MIN_GAP         = 40.0   # divergence must be large enough to be meaningful

    cpu = resource['cpu_avg']
    mem = resource['memory_avg']
    gap = abs(cpu - mem)

    cpu_high_mem_low = cpu > HIGH_THRESHOLD and mem < LOW_THRESHOLD
    mem_high_cpu_low = mem > HIGH_THRESHOLD and cpu < LOW_THRESHOLD

    if not (cpu_high_mem_low or mem_high_cpu_low) or gap < MIN_GAP:
        return None

    # Signal 1: how far above HIGH is the dominant metric?
    # Signal 2: how far below LOW is the suppressed metric?
    # Signal 3: how large is the raw gap as a fraction of the maximum possible (100)?
    if cpu_high_mem_low:
        sig_high = _signal_strength_above(cpu, HIGH_THRESHOLD)
        sig_low  = _signal_strength_below(mem, LOW_THRESHOLD)
        direction = (
            f"CPU avg {cpu}% is high while memory {mem}% is low — "
            f"possible CPU-bound tight loop or compute-only workload with no data retention"
        )
    else:
        sig_high = _signal_strength_above(mem, HIGH_THRESHOLD)
        sig_low  = _signal_strength_below(cpu, LOW_THRESHOLD)
        direction = (
            f"memory {mem}% is high while CPU avg {cpu}% is low — "
            f"possible memory leak or stalled process holding large in-memory state"
        )

    sig_gap = round(max(0.0, min(1.0, gap / 100.0)), 4)

    signals    = [sig_high, sig_low, sig_gap]
    confidence = _compute_confidence(signals, "cpu_memory_mismatch")
    reason     = direction + f"; divergence gap of {round(gap, 1)}% is abnormally large"

    return _build_result("cpu_memory_mismatch", confidence, reason, resource)


# ===================================


def check_idle_but_exposed(resource: dict) -> dict | None:
    """
    Fires when a resource is publicly accessible yet doing almost nothing.
    This pattern is suspicious for different reasons than an active exposed resource:
    - It may be a forgotten/abandoned instance left internet-facing
    - It could be a backdoor or C2 beacon running minimal workloads to avoid detection
    - It might be a misconfigured resource that was never properly decommissioned

    'Idle' means ALL compute and network metrics are low — we use AND here because
    a resource that's quiet on every axis is the hallmark of abandonment or stealth.
    """
    CPU_AVG_IDLE = 10.0
    CPU_P95_IDLE = 20.0
    MEM_IDLE     = 35.0
    NET_IDLE     = 15.0

    if not resource['internet_facing']:
        return None

    cpu_idle = resource['cpu_avg']    < CPU_AVG_IDLE
    p95_idle = resource['cpu_p95']    < CPU_P95_IDLE
    mem_idle = resource['memory_avg'] < MEM_IDLE
    net_idle = resource['network_pct']< NET_IDLE

    # All axes must be idle — a single busy metric rules out 'idle but exposed'
    if not (cpu_idle and p95_idle and mem_idle and net_idle):
        return None

    signals = [
        1.0,    # internet_facing flag is non-negotiable signal
        _signal_strength_below(resource['cpu_avg'],     CPU_AVG_IDLE),
        _signal_strength_below(resource['cpu_p95'],     CPU_P95_IDLE),
        _signal_strength_below(resource['memory_avg'],  MEM_IDLE),
        _signal_strength_below(resource['network_pct'], NET_IDLE),
    ]

    confidence = _compute_confidence(signals, "idle_but_exposed")

    reason = (
        f"internet-facing resource is idle across all metrics — "
        f"CPU avg {resource['cpu_avg']}% (threshold <{CPU_AVG_IDLE}%), "
        f"P95 {resource['cpu_p95']}%, "
        f"memory {resource['memory_avg']}%, "
        f"network {resource['network_pct']}% — "
        f"possible abandoned instance, dormant backdoor, or decommissioning oversight"
    )

    return _build_result("idle_but_exposed", confidence, reason, resource)


