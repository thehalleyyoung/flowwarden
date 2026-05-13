# FW-IFC v0.1 conformance harness

`tests/conformance/` is the **reusable conformance harness** referenced
by 100_STEPS §52. It is the single place where the four FW-IFC
spec-bearing wire formats — `label-lattice`, `marker-codec`,
`policy-ir`, and `attestation-bundle` — are checked against the golden
vectors under `specs/fw-ifc/v0.1/vectors/`.

Three audiences:

1. **The Python reference implementation.** `PythonReferenceTarget`
   re-runs every on-disk vector against the live `flowwarden`
   encoders. The pytest module `tests/conformance/test_harness.py`
   asserts a clean run — any drift between the encoders and the
   vectors fails CI. (This is an additional check on top of
   `tests/test_fw_ifc_vectors.py`; the harness adds the pluggable
   target API.)

2. **External Python adapters / third-party implementations.** A
   downstream package implements `ConformanceTarget` and calls
   `run_conformance(target)` to obtain a deterministic report:

   ```python
   from tests.conformance import ConformanceTarget, run_conformance

   class AcmeTarget(ConformanceTarget):
       name = "acme-fw-ifc"
       language = "python"

       def supports_kind(self, kind):
           return kind in ("label-lattice", "marker-codec")

       def encode_label_lattice(self, vector):
           return acme_canonical.encode_label(vector.expected_canonical)

       def encode_marker_codec(self, vector):
           return acme_codec.encode(vector.inputs)

   report = run_conformance(AcmeTarget())
   assert report.is_clean, report.summary()
   ```

   Unimplemented kinds raise `NotImplementedForKind` (the default) and
   are reported as `SKIP`, never `FAIL`. `is_clean` only flags
   *claimed-but-divergent* behaviour.

3. **Non-Python bindings (Rust, JS, Go, JVM, WASM).** Those bindings
   cannot import the harness, so they consume a **JSON test plan** and
   emit a **JSON report** that the Python harness re-verifies:

   ```bash
   # Step 1 — emit the plan the binding needs to satisfy
   python3 -m tests.conformance plan > plan.json

   # Step 2 — the binding reads plan.json, encodes each vector's
   #          inputs through its own encoders, and writes:
   #
   # {
   #   "harness_format_version": "fw-ifc-conformance-harness-v0.1",
   #   "spec_version": "fw-ifc-v0.1-draft",
   #   "target": {"name": "rust-fw_markers", "language": "rust"},
   #   "outputs": [
   #     {"vector_id": "label-lattice/01-label-minimal",
   #      "actual_canonical_json": "{...}"},
   #     ...
   #   ]
   # }

   # Step 3 — verify the binding's report
   python3 -m tests.conformance verify --report report.json
   ```

   Exit code is `0` iff every claimed vector passed.

## Wire-format versioning

The harness's plan/report shape is pinned by
`HARNESS_FORMAT_VERSION = "fw-ifc-conformance-harness-v0.1"`. It is
distinct from `FW_IFC_SPEC_VERSION` because the harness wrapper can
evolve without changing the underlying wire format. Any change to the
plan/report shape must bump `HARNESS_FORMAT_VERSION` and be paired
with a CHANGELOG entry under `specs/fw-ifc/changelog/`.

## What the harness *does not* do

* **It never regenerates vectors.** Run
  `python3 scripts/regen_fw_ifc_vectors.py` for that.
* **It does not pass-through ad-hoc encoder behaviour.** A target's
  `encode_*` method must return the canonical-JSON *string* it
  produces; the harness compares bytes and digests.
* **It does not import flowwarden in the abstract base.**
  `ConformanceTarget` is a pure protocol so an adapter that does not
  depend on `flowwarden` internals can subclass it.
