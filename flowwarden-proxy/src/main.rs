//! flowwarden proxy (`fwd`) — policy-enforcement sidecar.
//!
//! Minimal entry-point for the proxy binary.  The proxy intercepts LLM API
//! calls, injects marker spans, evaluates the policy, and forwards or blocks
//! responses according to the configured rules.
//!
//! Full implementation tracked in 100_STEPS.md §62–§64.

fn main() {
    eprintln!("fwd: flowwarden proxy (stub — full implementation pending 100_STEPS §62)");
    std::process::exit(0);
}
