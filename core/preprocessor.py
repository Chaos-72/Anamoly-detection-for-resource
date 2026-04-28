
# ===============================

def _validate_structure(resource: dict) -> tuple[bool, list]:
  """
    Check that all required fields exists in resource

    Return:
      (True, []) -> all fields are present
      (False, ['cpu_avg', 'cpu_p95']) -> missing fields listed
  """
  REQUIRED_FIELDS = ['resource_id', 'cpu_avg', 'cpu_p95', 'memory_avg']
  OPTIONAL_FIELDS = ['network_pct', 'internet_facing', 'identity_attached']

  # Find which required field is missing
  missing = [
        field for field in REQUIRED_FIELDS
        if field not in resource          # 'not in' checks key existence, not value
    ]

  # Even if resource_id is exists it should not be empty
  if 'resource_id' in resource:
    if not str(resource['resource_id']).strip():
      missing.append('resource_id_empty')

  is_valid = len(missing) == 0
  return (is_valid, missing)


def _sanitize_values(resource: dict) -> tuple[dict, list]:
  """
    Fix types and clamp values to valid ranges.

    Returns:
        (sanitized_resource_dict, list_of_warning_strings)
  """
  cleaned = resource.copy()
  warnings = []

  numeric_fields = {
      'cpu_avg': (0.0, 100.0),
      'cpu_p95': (0.0, 100.0),
      'memory_avg': (0.0, 100.0),
      'network_pct': (0.0, 100.0),
  }

  for field, (min_val, max_val) in numeric_fields.items():
    # print(f"field: {field}\nMin: {min_val}\nMax: {max_val}")

    # skip fields not present
    if field not in cleaned:
      continue

    raw = cleaned[field]

    # Type conversion
    try:
      value = float(raw)
    except (ValueError, TypeError):
      warnings.append(f"{field}: could not convert '{raw}' to float, defaulting to 0.0")
      cleaned[field] = 0.0
      continue

    # Range clamping
    if value < min_val:
      warnings.append(f"{field}: value {value} is below minimum {min_val},clamped to {min_val}")
      value = min_val

    elif value > max_val:
      warnings.append(f"{field}: value {value} is above maximum {max_val},clamped to {max_val}")
      value = max_val

    cleaned[field] = value    # store the cleaned float

  # ===== Boolean fields =======
  bool_fields = ['internet_facing', 'identity_attached']

  # Map string representations to actual booleans

  bool_map = {
        'true': True, 'false': False,
        '1': True, '0': False,
        'yes': True, 'no': False,
    }

  for field in bool_fields:
    if field not in cleaned:
      continue

    raw = cleaned[field]

    # Already a proper boolean -> nothing to do
    if isinstance(raw, bool):
      continue

    # Try to map string -> boolean
    # .lower() handles "True", "TRUE", "true" all the same
    coerced = bool_map.get(str(raw).lower())

    if coerced is not None:
      warnings.append(f"{field}: converted '{raw}' (string) to {coerced} (bool)")
      cleaned[field] = coerced

    else:
      # unrecognizable value - default to False
      warnings.append(f"{field}: unrecognizable value '{raw}' defaulting to False")
      cleaned[field] = False


    # Bussiness logic check

    # p95 must have always be >= average by mathematical defnition
    # If data violets this, it's data quality issue worth flaggin

  if 'cpu_avg' in cleaned and 'cpu_p95' in cleaned:
    if cleaned['cpu_p95'] < cleaned['cpu_avg']:
      warnings.append(f"cpu_p95 ({cleaned['cpu_p95']}) < cpu_avg )({cleaned['cpu_avg']}):"
                        f"suspicious data, setting cpu_p95 = cpu_avg")
      cleaned['cpu_p95'] = cleaned['cpu_avg']

  return (cleaned, warnings)


def _fill_defaults(resource: dict) -> dict:
  """
    Fill the optional fields with default values
    Return:
      resource: filled with default fields
  """
  filled = resource.copy()

  OPTIONAL_FIELDS = ['network_pct', 'internet_facing', 'identity_attached']
  default_values = [0.0, False, False]

  for field, default in zip(OPTIONAL_FIELDS, default_values):
    if field not in filled:
      filled[field] = default

  return filled


# ==============================


class DataPreprocessor:
  """
  Perform data preprocessing such as validate structure, senitize values, handle missing values
  """
  def preprocess(self, resource: dict) -> dict:
    """
      resource: input dict with resource information

      res = [
        {
          "resource_id": "i-1",
          "cpu_avg": 2,
          "cpu_p95": 5,
          "memory_avg": 70,
          "network_pct": 10,
          "internet_facing":True,
          "identity_attached": True
        },
        {
          "resource_id": "i-2",
          "cpu_avg": 85,
          "cpu_p95": 98,
          "memory_avg": 40,
          "network_pct": 60,
          "internet_facing": False,
          "identity_attached": False
        }
      ]
    """
    
    # Step 1: fill optional fields with defaults first
    resource = _fill_defaults(resource)

    # Step 2: validate structure on the now-complete resource
    is_valid, missing = _validate_structure(resource)

    if not is_valid:
      # Don't process furthur - require data is absent 
      return {
          "resource_id": resource.get("resource_id", "UNKNOWN"),
          "error": f"Validation failed - missing fields: {missing}",
          "is_anomalous": None
      }

    # Step 3: sanitize values
    cleaned, warnings = _sanitize_values(resource)

    if warnings:
      print(f"[WARN]: {cleaned['resource_id']}: {warnings}")
    
    return cleaned