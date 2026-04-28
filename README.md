# SentnelOps

SentnelOps is a Python-based cloud resource anomaly detection pipeline. It evaluates metrics for CPU, memory, network, and exposure, applies rule-based detection, computes confidence, and optionally uses an LLM to generate human-readable explanations and remediation guidance.

## Architecture

- `main.py` - CLI entry point. Runs built-in sample resources or a JSON input file.
- `pipeline.py` - End-to-end pipeline orchestration: preprocessing, rule evaluation, scoring, routing, and final output.
- `core/preprocessor.py` - Validates input structure, sanitizes values, and fills missing optional fields.
- `rules/` - Domain-specific anomaly detection rules grouped by category:
  - `efficiency.py`
  - `performance.py`
  - `security.py`
  - `behavioral.py`
- `core/scorer.py` - Converts raw rule outputs into typed results and computes confidence scores.
- `core/router.py` - Routes resources to either the fast path or LLM path based on severity and confidence.
- `core/output_builder.py` - Builds the final response and invokes the LLM when appropriate.
- `core/models.py` - Typed data models for resources, rule results, scored results, and final output.
- `config.py` - Central metadata and configuration for anomaly severities, thresholds, scoring, and pipeline behavior.

<img src="/image/sentnelops_system_architecture.svg" alt="system-architecture" height="800" style="text-align: center;">

<p style="text-align: center; font-weight: bold">Fig. System Architecture</p>

## Approach

SentnelOps is built around a hybrid rule-based and LLM-assisted design:

1. **Preprocessing**: each resource is validated and normalized before any rules run.
2. **Rule evaluation**: every rule function inspects a resource and returns an anomaly result only if its conditions match.
3. **Scoring**: fired rule signals are combined into a confidence score with cross-rule co-fire adjustments.
4. **Routing**: anomalous resources are either sent to the fast path or the LLM path based on severity and confidence.
5. **Output building**: fast path returns deterministic reason and action text; LLM path generates more polished human-readable explanations.

## Why this approach

- **Explainability**: rule-based detection makes it clear why an anomaly fired.
- **Reliability**: deterministic rules ensure the system can still function even if the LLM fails.
- **Modularity**: rule logic, scoring, routing, and output generation are separated into independent layers.
- **Human-friendly output**: the LLM path is used only when the signal is sufficiently strong, improving explanations without replacing the anomaly engine.

## Tradeoffs

- **Coverage limits**: the engine detects only the anomaly patterns implemented in `rules/`; new patterns require new rules.
- **LLM dependency**: the LLM path adds external API dependency, runtime cost, and potential latency.
- **Threshold maintenance**: some thresholds are currently defined locally in rule files, so tuning requires careful coordination.
- **Incomplete dependency linkage**: runtime behavior relies on packages such as `langchain-openrouter` and `python-dotenv` that are not currently listed in `requirements.txt`.

## What to improve with more time

- Centralize thresholds and anomaly metadata so rule behavior can be tuned from one location.
- Add comprehensive unit and integration tests for the preprocessor, rule engine, scorer, router, and LLM fallback.
- Extend the rule set to cover additional cloud failure modes and infrastructure telemetry.
- Add a statistical or ML-based anomaly detector to complement the rule engine.
- Harden the LLM integration with provider selection, retry logic, and schema validation.
- Add CI/CD automation, containerization, and a pinned dependency lock file.

## Usage

### Setup

```bash
python -m venv env
env\Scripts\activate
pip install -r requirements.txt
```

### Run built-in samples

```bash
python main.py
```

### Run with custom input

```bash
python main.py --input resources.json --output results.json --verbose
```

### Disable LLM path

```bash
python main.py --no-llm
```

## Configuration

- The main runtime configuration is in `config.py`.
- Secrets and provider keys should be stored in a `.env` file.
- The current output builder uses `langchain_openrouter` and expects `OPENROUTER_API_KEY`.

## Built-in sample resources

`main.py` includes nine built-in sample resources covering:

- healthy resource
- over-provisioned and under-provisioned states
- CPU spike risk and memory pressure
- high network exposure and exposed resources
- idle but exposed resources
- CPU/memory mismatch cases
- invalid input validation failure

## Output

The pipeline produces JSON output that includes:

- `resource_id`
- `is_anomalous`
- `anomaly_type`
- `severity`
- `confidence`
- `reason`
- `action`
- `path_taken`
- `secondary_anomalies`
