//! WebAssembly (wasm32-unknown-unknown) build of the flowwarden core.
//!
//! Exposes `fw_labels` and `fw_policy` to browser / Cloudflare Worker
//! environments as a minimal `.wasm` module.
//! Full implementation tracked in 100_STEPS.md §60.

use fw_labels::LabelSet;
use fw_policy::{Effect, Policy};

/// Evaluate a policy against a label set, returning the dominant effect as a
/// string (`"Allow"`, `"Deny"`, or `"Audit"`).
pub fn evaluate_str(policy: &Policy, labels: &LabelSet) -> &'static str {
    match policy.evaluate(labels).effect {
        Effect::Allow => "Allow",
        Effect::Deny => "Deny",
        Effect::Audit => "Audit",
    }
}
