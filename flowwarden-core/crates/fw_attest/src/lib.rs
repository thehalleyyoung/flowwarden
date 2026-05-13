//! Attestation primitives for flowwarden.
//!
//! Provides Ed25519 signing and verification stubs for the attestation layer.
//! Full implementation will be wired in a later step (100_STEPS.md §92).

/// A placeholder attestation record.  The structure will expand once the
/// CycloneDX-AI emitter and Ed25519 signing are fully implemented.
#[derive(Debug, Clone)]
pub struct Attestation {
    pub run_id: String,
    pub policy_hash: String,
    pub signature: Vec<u8>,
}
