# Static analyser corpus (`static_corpus`)

> **Implementation note:** The fixture corpus described in step 49 of
> `100_STEPS.md` lives under `tests/fixtures/static_suite/` (historical
> name chosen before this directory was created).  Treat
> `tests/fixtures/static_suite/` as the canonical location for all
> static-analyser golden fixtures.

## Scenarios covered

The corpus provides golden reports for these five classes of agent
codebase (one subdirectory each in `static_suite/`):

| Scenario           | Directory              | What it exercises                       |
| ------------------ | ---------------------- | --------------------------------------- |
| PII → email        | `pii_email/`           | `pii` label reaches `send_email` sink   |
| cross-tenant       | `cross_tenant/`        | `tenant` attr crossing tenant boundary  |
| secret → LLM       | `secret_llm/`          | `secret` label into LLM chat call       |
| summariser (clean) | `clean_summariser/`    | Policy-allowed flow, zero violations    |
| regulator (HIPAA)  | `regulator/`           | PHI label reaching unapproved ext. sink |

## Running the golden tests

```
pytest tests/test_static_fixture_suite.py -q
```

To regenerate goldens after a deliberate analyser change:

```
FLOWWARDEN_REGEN_GOLDEN=1 pytest tests/test_static_fixture_suite.py
```
