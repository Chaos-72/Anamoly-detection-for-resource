from core.scorer import _signal_strength_above, _signal_strength_below, _compute_confidence, _build_result



def check_exposed_with_identity(resource: dict) -> dict | None:
    """
    Fires when a resource is both internet-facing AND has an IAM identity attached.
    This is the highest-risk security posture: a compromised internet-facing resource
    with an attached identity can pivot internally, exfiltrate data, or escalate privileges.

    Confidence scales with how active the resource is — an idle exposed resource
    with identity is bad; a busy one is worse (active attack surface).
    CPU and network activity act as 'surface area' signals.
    """
    NET_ACTIVITY_THRESHOLD = 30.0   # meaningful external traffic
    CPU_ACTIVITY_THRESHOLD = 30.0   # resource is actively processing

    if not (resource['internet_facing'] and resource['identity_attached']):
        return None

    # Base signals — the boolean flags are the primary trigger.
    # We start with a fixed base signal of 1.0 to reflect that the
    # flags alone are sufficient to flag this, regardless of load.
    signals = [1.0]
    reason_parts = [
        "resource is internet-facing with an IAM identity attached — "
        "a compromised instance could pivot internally or escalate privileges"
    ]

    # Activity corroboration: active resource = larger live attack surface
    if resource['network_pct'] > NET_ACTIVITY_THRESHOLD:
        signals.append(_signal_strength_above(resource['network_pct'], NET_ACTIVITY_THRESHOLD))
        reason_parts.append(
            f"network activity {resource['network_pct']}% is elevated — "
            f"resource is actively communicating externally"
        )

    if resource['cpu_avg'] > CPU_ACTIVITY_THRESHOLD:
        signals.append(_signal_strength_above(resource['cpu_avg'], CPU_ACTIVITY_THRESHOLD))
        reason_parts.append(
            f"CPU avg {resource['cpu_avg']}% is elevated — "
            f"resource is actively processing workloads"
        )

    confidence = _compute_confidence(signals, "exposed_with_identity")
    reason = "; ".join(reason_parts)

    return _build_result("exposed_with_identity", confidence, reason, resource)



def check_exposed_no_identity(resource: dict) -> dict | None:
    """
    Fires when a resource is internet-facing but has NO identity attached.
    This is a misconfiguration signal: internet-facing resources almost always
    need an identity for logging, secret access, or service communication.
    Its absence suggests the resource was set up hastily or incorrectly.

    Unlike exposed_with_identity, the risk here is misconfiguration rather
    than privilege abuse — so network activity is the primary amplifying signal.
    """
    NET_HIGH_THRESHOLD = 50.0   # high traffic on a misconfigured resource is alarming
    NET_LOW_THRESHOLD  = 10.0   # even low traffic on a misconfigured resource matters

    if not (resource['internet_facing'] and not resource['identity_attached']):
        return None

    # Start with a base signal reflecting the misconfiguration itself
    signals = [0.8]
    reason_parts = [
        "resource is internet-facing but has no IAM identity attached — "
        "likely a misconfiguration; public resources typically require an identity"
    ]

    # Network activity sharpens the concern
    if resource['network_pct'] > NET_HIGH_THRESHOLD:
        signals.append(_signal_strength_above(resource['network_pct'], NET_HIGH_THRESHOLD))
        reason_parts.append(
            f"network usage {resource['network_pct']}% is high — "
            f"resource is actively receiving or sending traffic without proper identity"
        )
    elif resource['network_pct'] > NET_LOW_THRESHOLD:
        # Some traffic — worth noting even if not alarming
        signals.append(_signal_strength_above(resource['network_pct'], NET_LOW_THRESHOLD) * 0.5)
        reason_parts.append(
            f"network usage {resource['network_pct']}% — "
            f"resource has some external traffic despite missing identity"
        )

    confidence = _compute_confidence(signals, "exposed_no_identity")
    reason = "; ".join(reason_parts)

    return _build_result("exposed_no_identity", confidence, reason, resource)



def check_high_network_exposure(resource: dict) -> dict | None:
    """
    Fires when an internet-facing resource has very high network utilization.
    This goes beyond check_network_saturation — here the concern is specifically
    the combination of public exposure + high bandwidth, which is the fingerprint
    of data exfiltration, DDoS amplification, or an overwhelmed public endpoint.

    We deliberately keep this separate from check_network_saturation so that:
      - network_saturation fires on ALL resources with high net (including internal)
      - high_network_exposure fires ONLY on internet-facing ones with extra severity
    """
    NET_THRESHOLD        = 70.0   # lower bar than network_saturation — exposure amplifies risk
    NET_CRITICAL         = 90.0
    CPU_ACTIVE_THRESHOLD = 40.0   # CPU activity suggests real traffic, not measurement noise

    net = resource['network_pct']

    if not (resource['internet_facing'] and net > NET_THRESHOLD):
        return None

    signals = [
        1.0,   # internet-facing flag is a hard risk amplifier
        _signal_strength_above(net, NET_THRESHOLD),
    ]
    reason_parts = [
        f"internet-facing resource has network usage of {net}% "
        f"(threshold >{NET_THRESHOLD}%) — elevated external bandwidth exposure"
    ]

    if net > NET_CRITICAL:
        signals.append(_signal_strength_above(net, NET_CRITICAL))
        reason_parts.append(
            f"network is in critical zone (>{NET_CRITICAL}%) — "
            f"possible exfiltration, DDoS amplification, or overwhelmed public endpoint"
        )

    # Active CPU corroborates real traffic (not just idle noise)
    if resource['cpu_avg'] > CPU_ACTIVE_THRESHOLD:
        signals.append(_signal_strength_above(resource['cpu_avg'], CPU_ACTIVE_THRESHOLD))
        reason_parts.append(
            f"CPU avg {resource['cpu_avg']}% confirms resource is actively processing "
            f"the high-volume external traffic"
        )

    confidence = _compute_confidence(signals, "high_network_exposure")
    reason = "; ".join(reason_parts)

    return _build_result("high_network_exposure", confidence, reason, resource)
