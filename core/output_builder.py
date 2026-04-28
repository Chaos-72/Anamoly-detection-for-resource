"""
core/output_builder.py
----------------------
Layer 5 in the architecture diagram — the merge point where both the LLM
path and the fast path converge into one FinalOutput.

Responsibilities:
  - Fast path  : generate a template-based reason string and a standard
                 healthy action message without any LLM call.
  - LLM path   : build the structured prompt, call the LLM, parse the
                 response, and extract reason + action.
  - Both paths : assemble the final FinalOutput object with all required
                 fields populated.

The LLM is given the rule-generated reason as *context* (ground truth from
the rule engine) and asked to produce:
  1. A concise, human-readable explanation for an ops engineer.
  2. A concrete, actionable remediation step.

If the LLM call fails for any reason, output_builder falls back gracefully
to the rule-generated reason so the pipeline never returns an empty result.
"""

from __future__ import annotations

import json
import os

from core.models import (
    AnomalyType,
    FinalOutput,
    RoutePath,
    RoutingDecision,
    RuleResult,
    ScoredResult,
    Severity,
)


# ─── Template actions for fast path (healthy) ────────────────────────────────

_HEALTHY_ACTION = (
    "No action required. Continue monitoring on the standard schedule."
)

# Template actions keyed by AnomalyType — used by fast path for weak-signal
# anomalies (confidence < threshold) that were routed away from the LLM.
_TEMPLATE_ACTIONS: dict[AnomalyType, str] = {
    AnomalyType.OVER_PROVISIONED: (
        "Review instance sizing. Consider downgrading to a smaller instance "
        "type or enabling auto-scaling to match actual demand."
    ),
    AnomalyType.UNDER_PROVISIONED: (
        "Scale up the instance or enable horizontal auto-scaling. "
        "Investigate workload growth trends to right-size proactively."
    ),
    AnomalyType.UNBALANCED_UTILIZATION: (
        "Profile the workload to identify which subsystem is the bottleneck. "
        "Consider instance families optimised for the dominant resource (CPU, "
        "memory, or network)."
    ),
    AnomalyType.CPU_SPIKE_RISK: (
        "Investigate bursty processes. Consider adding CPU credits (burstable "
        "instances), increasing baseline capacity, or adding a queue to smooth "
        "traffic spikes."
    ),
    AnomalyType.MEMORY_PRESSURE: (
        "Check for memory leaks in running processes. Consider upgrading to a "
        "memory-optimised instance type or adding swap as a short-term buffer."
    ),
    AnomalyType.NETWORK_SATURATION: (
        "Inspect high-bandwidth processes. Consider enabling enhanced "
        "networking, adding a CDN for static assets, or reviewing data "
        "transfer patterns."
    ),
    AnomalyType.EXPOSED_WITH_IDENTITY: (
        "Audit IAM permissions attached to this instance — apply least "
        "privilege. Review security group rules to restrict inbound access to "
        "known IP ranges only."
    ),
    AnomalyType.EXPOSED_NO_IDENTITY: (
        "Verify whether this resource should be internet-facing. If intentional, "
        "attach a scoped IAM role with minimal permissions and enable VPC flow "
        "logs. If accidental, restrict the security group immediately."
    ),
    AnomalyType.HIGH_NETWORK_EXPOSURE: (
        "Review inbound/outbound traffic patterns for signs of exfiltration or "
        "abuse. Tighten security group rules, enable GuardDuty, and consider "
        "placing the resource behind a load balancer or WAF."
    ),
    AnomalyType.CPU_MEMORY_MISMATCH: (
        "Profile the application for memory leaks (high memory/low CPU) or "
        "tight compute loops (high CPU/low memory). Correlate with application "
        "logs to pinpoint the offending process."
    ),
    AnomalyType.IDLE_BUT_EXPOSED: (
        "Verify this resource is still needed. If it is decommissioned or "
        "forgotten, terminate it. If it must remain, restrict security group "
        "access and remove the public IP."
    ),
    AnomalyType.HEALTHY: _HEALTHY_ACTION,
}


# ─── LLM prompt template ─────────────────────────────────────────────────────

_LLM_SYSTEM_PROMPT = """\
You are a cloud infrastructure anomaly analyst. You will be given:
  - A resource ID
  - An anomaly type and severity detected by a rule-based engine
  - The rule engine's technical reason string (ground truth — treat it as fact)
  - Raw metric values for context

Your job is to produce a response in VALID JSON with exactly two keys:
  "reason" : A clear, concise explanation (2-3 sentences) written for an
             on-call ops engineer. Explain *why* this is a problem and
             what risk it poses. Do not repeat the raw metric values
             verbatim — synthesise them into insight.
  "action" : One concrete, specific remediation step the engineer should
             take first. Be specific (e.g. name the AWS service, CLI
             command category, or configuration setting to change).

Return ONLY the JSON object. No markdown, no preamble, no explanation outside the JSON.
"""

_LLM_USER_TEMPLATE = """\
Resource ID   : {resource_id}
Anomaly type  : {anomaly_type}
Severity      : {severity}
Confidence    : {confidence}
Rule reason   : {reason}
Metrics       : {metrics}
"""


# ─── OutputBuilder ───────────────────────────────────────────────────────────

class OutputBuilder:
    """
    Assembles the FinalOutput from a RoutingDecision.

    Usage (called by pipeline.py):
        builder = OutputBuilder()
        output  = builder.build(routing_decision, resource_dict)

    Parameters
    ----------
    resource : dict
        The sanitised resource dict from the preprocessor.  Passed in so
        the LLM prompt can include raw metric values as context.
    """

    def build(
        self,
        routing_decision: RoutingDecision,
        resource: dict,
    ) -> FinalOutput:
        """
        Dispatch to the correct path and assemble FinalOutput.
        """
        scored  = routing_decision.scored_result
        path    = routing_decision.path
        rule    = scored.rule_result

        if path == RoutePath.FAST_PATH:
            reason, action = self._fast_path(rule)
        else:
            reason, action = self._llm_path(scored, resource)

        # Secondary anomaly type names (strings, not enum objects) for
        # clean JSON serialisation downstream
        secondary = [
            r.anomaly_type.value
            for r in scored.all_fired
            if r.anomaly_type != rule.anomaly_type
        ]

        return FinalOutput(
            resource_id         = scored.resource_id,
            is_anomalous        = scored.is_anomalous,
            anomaly_type        = rule.anomaly_type,
            severity            = rule.severity,
            confidence          = rule.confidence,
            reason              = reason,
            action              = action,
            path_taken          = path,
            secondary_anomalies = secondary,
        )

    # ── Fast path ─────────────────────────────────────────────────────────────

    def _fast_path(self, rule: RuleResult) -> tuple[str, str]:
        """
        Return the rule-generated reason as-is plus a template action.
        No LLM call — deterministic and instant.
        """
        reason = rule.reason
        action = _TEMPLATE_ACTIONS.get(rule.anomaly_type, _HEALTHY_ACTION)
        return reason, action

    # ── LLM path ─────────────────────────────────────────────────────────────

    def _llm_path(
        self,
        scored: ScoredResult,
        resource: dict,
    ) -> tuple[str, str]:
        """
        Call the LLM to generate a human-readable explanation and action.
        Falls back to the rule reason + template action if the call fails.
        """
        rule = scored.rule_result

        # Build the user message
        metrics_summary = {
            k: resource.get(k)
            for k in (
                "cpu_avg", "cpu_p95", "memory_avg",
                "network_pct", "internet_facing", "identity_attached",
            )
        }
        user_message = _LLM_USER_TEMPLATE.format(
            resource_id  = scored.resource_id,
            anomaly_type = rule.anomaly_type.value,
            severity     = rule.severity.value,
            confidence   = rule.confidence,
            reason       = rule.reason,
            metrics      = json.dumps(metrics_summary),
        )

        try:
            llm_reason, llm_action = self._call_llm(user_message)
            return llm_reason, llm_action

        except Exception as exc:
            # Graceful degradation — never let an LLM failure kill the pipeline
            print(f"[WARN] LLM call failed for {scored.resource_id}: {exc}. "
                  f"Falling back to rule reason.")
            fallback_action = _TEMPLATE_ACTIONS.get(
                rule.anomaly_type, _HEALTHY_ACTION
            )
            return rule.reason, fallback_action

    def _call_llm(self, user_message: str) -> tuple[str, str]:
        """
        Make the Gemini API call and parse the JSON response.

        Returns (reason, action) extracted from the LLM's JSON output.
        Raises on any failure so _llm_path can catch and fall back.
        """
        from langchain_google_genai import ChatGoogleGenerativeAI

        from langchain_openrouter import ChatOpenRouter
        from langchain_core.prompts import ChatPromptTemplate
        from langchain_core.output_parsers import SimpleJsonOutputParser

        from dotenv import load_dotenv
        load_dotenv()

        # output parser for JSON results
        parser = SimpleJsonOutputParser()
        format_instructions = (
            "Return a JSON object with exactly two keys: \"reason\" and \"action\"."
        )

        # Build prompt
        prompt = ChatPromptTemplate.from_messages([
            ("system", _LLM_SYSTEM_PROMPT),
            ("human", "{user_input}\n\n" + format_instructions),
        ])

        # model
        # model = ChatGoogleGenerativeAI(
        #     model="gemini-2.0-flash",
        #     temperature=1.0,
        # )

        model = ChatOpenRouter(
            model="nvidia/nemotron-3-super-120b-a12b:free",
            temperature=0.8,
        )

        # 5. Chain everything
        chain = prompt | model | parser

        # 6. Invoke
        result = chain.invoke({
            "user_input": user_message,
        })

        # result is already parsed dict
        reason = result["reason"].strip()
        action = result["action"].strip()

        if not reason or not action:
            raise ValueError(f"Missing fields in LLM response: {result}")

        return reason, action
    
       