//! C FFI facade over the flowwarden Rust core.
//!
//! Exposes `fw_labels`, `fw_markers`, `fw_policy`, and `fw_attest` through a
//! stable C ABI for embedding in non-Rust runtimes or sidecar proxies.
//! Full implementation tracked in 100_STEPS.md §60, §62.

pub use fw_attest::Attestation;
pub use fw_labels::{Label, LabelSet};
pub use fw_markers::{parse_markers_lossy, strip_markers_lossy, ParseResult, Span};
pub use fw_policy::{Decision, Effect, Policy, Rule};
