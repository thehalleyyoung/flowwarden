# Flaky-test quarantine policy

> Source: 100_STEPS.md §45 — *"Add flaky-test quarantine policy. Benchmarks can
> be statistical, but correctness tests must be deterministic."*

## TL;DR

* **Correctness tests are deterministic.** A test that exercises label
  algebra, marker codecs, the policy DSL, attestations, calibration math, the
  transparency log, the public API contract, or any other module on the
  *correctness path* MUST pass 100% of the time on the supported interpreter
  matrix. Such tests MAY NEVER carry the `flaky` marker. A regression that
  turns a correctness test red is a release blocker.
* **Statistical / benchmark tests are allowed to be approximate but bounded.**
  They MAY use the `flaky` marker, but only if (a) the underlying behaviour
  really is non-deterministic for principled reasons (clock, randomized seeds,
  embedding ensembles, third-party model behaviour, network reachability) and
  (b) the test has a documented, *upper-bounded* failure rate.
* **Quarantine is a temporary state.** Every quarantined test has an owner, a
  rationale, an opened tracking issue, and a deadline. The list lives in
  [`tests/QUARANTINE.toml`](../tests/QUARANTINE.toml). The CI `coverage`
  job and the default `pytest` invocation deselect quarantined tests so they
  cannot mask regressions; a separate nightly job reruns them with retries
  and surfaces persistent failures.

## Definitions

A **flaky test** is a test whose pass/fail outcome depends on something other
than the code under test — process scheduling, wall-clock, network weather,
filesystem ordering, third-party model output, RNG state, GC timing, etc.
Tests that fail because the code under test is genuinely broken are *not*
flaky; they are bugs and must be fixed, not quarantined.

A **correctness path** test is any test in the following set (mirrors the
`CORE_MODULES` and `HARDENING_MODULES` lists in
[`scripts/check_coverage.py`](../scripts/check_coverage.py)):

| Path / module | Why it must be deterministic |
| --- | --- |
| `flowwarden/labels.py` | Lattice algebra is total and pure. |
| `flowwarden/policy.py` | Policy decisions must be reproducible. |
| `flowwarden/sidechannel.py` | Marker codecs are byte-deterministic. |
| `flowwarden/transparency.py` | RFC-6962 proofs are deterministic. |
| `flowwarden/attest.py` | Signed bundles must round-trip exactly. |
| `flowwarden/calibration.py` | Threshold math is deterministic given inputs. |
| `flowwarden/embedding.py` (offline backends) | Hashed-n-gram backend is seedless and deterministic. |
| `flowwarden/spec/**` | Wire-format encoders are canonical. |
| `flowwarden/cli.py` | CLI exit codes and golden snapshots. |
| `tests/test_public_api_contract.py` | Public surface is a SemVer commitment. |
| `tests/test_fw_ifc_vectors.py` | Conformance vectors are hash-anchored. |

A test that touches any of these MUST NOT be marked `flaky`. The guard test
[`tests/test_flaky_quarantine_policy.py`](../tests/test_flaky_quarantine_policy.py)
enforces this at suite collection time.

## Marker

Add a single marker to a test you genuinely believe is flaky for principled
reasons:

```python
import pytest

@pytest.mark.flaky(reason="cosine variance with the ensemble backend; "
                          "see issue #NNN; expires 2026-12-31")
def test_semantic_propagation_with_ensemble():
    ...
```

`reason=` is required (the `flaky` marker is registered with a `reason`
keyword). It must contain at minimum:

1. A short root-cause statement.
2. A reference to a tracking issue (`issue #NNN`, `gh-NNN`, or a URL).
3. An explicit `expires YYYY-MM-DD` date no more than 90 days out.

The collection-time guard (see below) parses the reason string and rejects
markers that are missing any of those three components.

## Manifest

Beyond the marker, every quarantined test MUST be listed in
[`tests/QUARANTINE.toml`](../tests/QUARANTINE.toml) with a structured entry:

```toml
[[quarantined]]
nodeid    = "tests/test_semantic_corpus.py::test_ensemble_drift"
owner     = "@github-handle"
reason    = "Embedding ensemble exhibits ~0.5% disagreement on the dev split."
issue     = "https://github.com/flowwarden/flowwarden/issues/NNN"
opened    = "2026-05-01"
expires   = "2026-08-01"
max_fail_rate = 0.02   # tolerable failure rate over 100 retries; 0 = never
```

The manifest is the single source of truth that drives:

* The `pytest --deselect-quarantined` plugin (registered automatically).
* The `scripts/run_quarantined.py` runner used by the nightly CI job.
* The collection-time guard test that rejects out-of-date entries.

## Default pytest behaviour

By default, `pytest` (and `tox -e py3xx`, and the CI `test` job) **deselects
every test listed in `tests/QUARANTINE.toml`**. This is implemented by the
`tests/_flowwarden_quarantine_plugin.py` pytest plugin, which is registered
through `tests/conftest.py` alongside the no-network plugin (see §44).

To run the quarantined tests on demand, pass `--run-quarantined`:

```
pytest --run-quarantined tests/test_semantic_corpus.py::test_ensemble_drift
```

The flag is intentionally *not* a CLI default. Quarantine should never be
silent.

## Nightly retry runner

`scripts/run_quarantined.py` is the supported entry point for the nightly
extended job (see 100_STEPS.md §51). Behaviour:

1. Loads `tests/QUARANTINE.toml`.
2. For each entry whose `expires` date has passed, fails the run with a
   non-zero exit code (the test must either be fixed or have its expiry
   re-justified by a maintainer).
3. For each remaining entry, runs the corresponding test up to `N` times
   (default: 100, override with `FW_QUARANTINE_RUNS=`).
4. Computes the empirical failure rate. If it exceeds the entry's
   `max_fail_rate`, exits non-zero.
5. Writes a JSON report at `quarantine-report.json` and prints a one-line
   summary per entry.

The script has zero non-stdlib dependencies (`tomllib` ships with Python
3.11+, with a `tomli` fallback for 3.10) and is safe to invoke from CI on a
clean checkout. The nightly CI workflow lives at
[`.github/workflows/nightly-quarantine.yml`](../.github/workflows/nightly-quarantine.yml).

For local debugging or to point the runner at an alternate manifest (for
example, while iterating on a new entry on a feature branch), pass
`--manifest path/to/QUARANTINE.toml`. The runner exports
`FW_QUARANTINE_MANIFEST` into the spawned pytest subprocesses so the plugin
sees the same file.

## Lifecycle

1. **Open.** A maintainer or contributor adds the `flaky` marker, opens a
   tracking issue, and lands an entry in `tests/QUARANTINE.toml` in the same
   PR. CI passes (because the entry deselects the test from the default run
   and the manifest entry is structurally valid).
2. **Investigate.** The owner files a root-cause hypothesis on the tracking
   issue. The nightly runner records empirical failure rates.
3. **Resolve.** Either:
   * The underlying issue is fixed; the marker and manifest entry are removed
     in the same PR. The default suite picks the test back up.
   * The behaviour is judged inherently statistical and the test is rewritten
     to assert a *bound* (e.g. `assert recall >= 0.95`) rather than equality.
     The marker is removed.
   * In rare, documented cases (e.g. a third-party CI runner regression we
     cannot fix), the expiry is extended once, with maintainer sign-off
     recorded in the issue.
4. **Expire.** Past `expires`, the manifest entry is rejected by the guard
   test and the nightly runner. There is no silent re-quarantine.

## Why a guard test, not just a marker

A bare pytest marker is too easy to forget about. We've seen, in other
projects, marker-based quarantines accrete for years; a quarantined test is
indistinguishable from a deleted test in practice. The guard test
([`tests/test_flaky_quarantine_policy.py`](../tests/test_flaky_quarantine_policy.py))
makes the policy enforceable:

* Every test marked `flaky` MUST appear in `tests/QUARANTINE.toml`.
* Every entry in `tests/QUARANTINE.toml` MUST resolve to a real test nodeid
  (so manifests can't drift after a rename).
* No quarantined test may live in a `CORRECTNESS_PATHS` module.
* No entry may be older than 90 days from `opened` without a fresh
  `expires`.
* Every entry's `expires` must be a valid future ISO date.

These checks run in regular PR CI, so the policy is never silently violated.

## Related steps

* §33 — `--strict-markers` is on; the `flaky` marker is registered in
  `pyproject.toml`.
* §43 — `soak` marker for long-running stability tests.
* §44 — no-network plugin; bundled alongside the quarantine plugin.
* §46 — concurrency tests must be deterministic and may not be quarantined.
* §51 — nightly extended suite invokes `scripts/run_quarantined.py`.
