//! Rust-side golden round-trip tests for all five wire-format schemas.
//!
//! Mirrors ``tests/test_spec_golden_roundtrip.py`` on the Python side.
//! Each test opens the on-disk golden fixture, parses it as JSON (via
//! serde_json), and checks the required top-level discriminator fields so
//! that a schema-breaking change to a Python emitter fails on both sides.
//!
//! Path convention: the fixture directory is resolved relative to the Cargo
//! workspace root (CARGO_MANIFEST_DIR/../../.. from the crate root).

use std::fs;
use std::path::PathBuf;

fn fixtures_dir() -> PathBuf {
    // fw_attest is at  <repo>/flowwarden-core/crates/fw_attest
    // fixtures are at  <repo>/tests/fixtures/spec/v1
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    crate_dir
        .ancestors()
        .nth(3) // <repo>
        .expect("Could not find repository root from CARGO_MANIFEST_DIR")
        .join("tests")
        .join("fixtures")
        .join("spec")
        .join("v1")
}

fn load_golden(kind: &str) -> serde_json::Value {
    let path = fixtures_dir().join(format!("{kind}.golden.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Cannot read {}: {e}\nRun: python3 scripts/regen_spec_golden_fixtures.py", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("Invalid JSON in {}: {e}", path.display()))
}

/// Assert that a required string field equals the expected value.
fn assert_string_field(obj: &serde_json::Value, field: &str, expected: &str, kind: &str) {
    let val = obj
        .get(field)
        .unwrap_or_else(|| panic!("{kind} golden missing required field '{field}'"));
    let s = val
        .as_str()
        .unwrap_or_else(|| panic!("{kind}.{field} must be a string"));
    assert_eq!(
        s, expected,
        "{kind}.{field} has unexpected value; emitter may have drifted"
    );
}

/// Assert that a required field is an array.
fn assert_array_field(obj: &serde_json::Value, field: &str, kind: &str) {
    let val = obj
        .get(field)
        .unwrap_or_else(|| panic!("{kind} golden missing required field '{field}'"));
    assert!(
        val.is_array(),
        "{kind}.{field} must be an array; got {val:?}"
    );
}

// ---------------------------------------------------------------------------
// provenance_graph
// ---------------------------------------------------------------------------

#[test]
fn test_provenance_graph_golden_parses() {
    let v = load_golden("provenance_graph");
    let obj = v.as_object().expect("provenance_graph golden must be a JSON object");

    assert_string_field(&v, "schema_version", "1.0", "provenance_graph");
    assert_string_field(&v, "object_type", "flowwarden.provenance.graph", "provenance_graph");
    assert!(obj.contains_key("run_id"), "provenance_graph missing 'run_id'");
    assert_array_field(&v, "nodes", "provenance_graph");
    assert_array_field(&v, "edges", "provenance_graph");
    assert_array_field(&v, "label_inheritance", "provenance_graph");

    // Basic node structure check
    let nodes = v["nodes"].as_array().unwrap();
    assert!(!nodes.is_empty(), "provenance_graph.nodes must not be empty");
    for node in nodes {
        assert!(node.get("id").is_some(), "provenance_graph node missing 'id'");
        assert!(node.get("kind").is_some(), "provenance_graph node missing 'kind'");
        assert!(node.get("name").is_some(), "provenance_graph node missing 'name'");
    }
}

// ---------------------------------------------------------------------------
// attestation
// ---------------------------------------------------------------------------

#[test]
fn test_attestation_golden_parses() {
    let v = load_golden("attestation");
    let obj = v.as_object().expect("attestation golden must be a JSON object");

    assert_string_field(&v, "schema", "cyclonedx-ai/1.0-flowwarden", "attestation");
    assert!(obj.contains_key("run_id"), "attestation missing 'run_id'");
    assert!(obj.contains_key("response_hash"), "attestation missing 'response_hash'");
    assert!(obj.contains_key("provenance_graph_hash"), "attestation missing 'provenance_graph_hash'");
    assert!(obj.contains_key("signer"), "attestation missing 'signer'");

    // response_hash and provenance_graph_hash must start with "sha256:"
    let rh = v["response_hash"].as_str().unwrap();
    assert!(rh.starts_with("sha256:"), "attestation.response_hash must start with 'sha256:'");
    let gh = v["provenance_graph_hash"].as_str().unwrap();
    assert!(gh.starts_with("sha256:"), "attestation.provenance_graph_hash must start with 'sha256:'");
}

// ---------------------------------------------------------------------------
// static_report
// ---------------------------------------------------------------------------

#[test]
fn test_static_report_golden_parses() {
    let v = load_golden("static_report");
    let obj = v.as_object().expect("static_report golden must be a JSON object");

    assert_string_field(&v, "schema_version", "1.0", "static_report");
    assert!(obj.contains_key("flowwarden_version"), "static_report missing 'flowwarden_version'");
    assert!(obj.contains_key("root"), "static_report missing 'root'");
    assert_array_field(&v, "tools", "static_report");
    assert_array_field(&v, "flows", "static_report");
    assert_array_field(&v, "violations", "static_report");

    let summary = v.get("summary").expect("static_report missing 'summary'");
    assert!(summary.get("tool_count").is_some(), "summary missing 'tool_count'");
    assert!(summary.get("flow_count").is_some(), "summary missing 'flow_count'");
    assert!(summary.get("violation_count").is_some(), "summary missing 'violation_count'");
    assert!(summary.get("error_count").is_some(), "summary missing 'error_count'");
    assert!(summary.get("warning_count").is_some(), "summary missing 'warning_count'");
}

// ---------------------------------------------------------------------------
// runlog  (wrapper object containing an array of events)
// ---------------------------------------------------------------------------

#[test]
fn test_runlog_golden_parses() {
    let v = load_golden("runlog");
    let obj = v.as_object().expect("runlog golden must be a JSON object");

    let events = obj
        .get("events")
        .expect("runlog golden missing 'events' wrapper array")
        .as_array()
        .expect("runlog.events must be an array");

    assert!(!events.is_empty(), "runlog.events must not be empty");

    // Every event must have "event" and "ts" fields.
    for ev in events {
        assert!(ev.get("event").is_some(), "runlog event missing 'event' field");
        assert!(ev.get("ts").is_some(), "runlog event missing 'ts' field");
    }

    // Check that expected event types are present.
    let event_kinds: Vec<&str> = events
        .iter()
        .filter_map(|e| e["event"].as_str())
        .collect();
    for expected in &["run_start", "tool_call", "llm_call", "run_end"] {
        assert!(
            event_kinds.contains(expected),
            "runlog golden missing event type '{expected}'"
        );
    }
}

// ---------------------------------------------------------------------------
// replay_trace
// ---------------------------------------------------------------------------

#[test]
fn test_replay_trace_golden_parses() {
    let v = load_golden("replay_trace");
    let obj = v.as_object().expect("replay_trace golden must be a JSON object");

    assert!(obj.contains_key("id"), "replay_trace missing 'id'");
    assert!(obj.contains_key("model_class"), "replay_trace missing 'model_class'");
    assert!(obj.contains_key("task"), "replay_trace missing 'task'");
    assert_array_field(&v, "labels", "replay_trace");
    assert!(obj.contains_key("tagged_input"), "replay_trace missing 'tagged_input'");
    assert!(obj.contains_key("response"), "replay_trace missing 'response'");
}
