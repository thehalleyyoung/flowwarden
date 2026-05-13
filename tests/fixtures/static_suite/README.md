# Static analyser fixture suite

Each subdirectory is a self-contained mini agent codebase consumed by
`tests/test_static_fixture_suite.py`. The directory layout is uniform:

```
<scenario>/
    app.py              # the agent code under analysis
    policy.fw           # the policy gating it
    expected_report.json  # golden static report (schema v1)
```

The test runs `flowwarden.static.analyse_flows` over `app.py` with the
parsed `policy.fw`, emits a JSON report via `to_json_report`, normalises
volatile fields (absolute paths, the installed flowwarden version) and
asserts byte-for-byte equality with `expected_report.json`.

## Regenerating the goldens

After deliberately changing analyser output, regenerate every golden:

```
FLOWWARDEN_REGEN_GOLDEN=1 pytest tests/test_static_fixture_suite.py
```

Review the diff carefully — every change to a golden is a behavioural
change to the static analyser that downstream consumers will observe.

## Scenarios

| dir                  | what it exercises                              |
| -------------------- | ---------------------------------------------- |
| `pii_email`          | PII → `send_email` forbidden flow (FW0010)     |
| `secret_llm`         | secret → LLM-wrapper tool forbidden (FW0010)   |
| `cross_tenant`       | tenant-attr label crossing tenant boundary     |
| `accepts_violation`  | label exceeds tool's `accepts=` (FW0011)       |
| `clean_summariser`   | policy-allowed flow, no violations             |
| `regulator`          | PHI → unapproved external sink (FW0010)        |
