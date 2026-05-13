#![no_main]
//! `cargo +nightly fuzz run fw_markers_strip`
//!
//! Asserts that `fw_markers::strip_markers_lossy` is idempotent and never
//! grows the (lossy-decoded) input. Idempotency is the contract the marker
//! redaction pipeline relies on; a strip pass that produced new markers
//! would create an infinite loop in downstream redactors.
//!
//! See `100_STEPS.md` §38.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let once = fw_markers::strip_markers_lossy(data);
    let twice = fw_markers::strip_markers_lossy(once.as_bytes());
    assert_eq!(once, twice, "strip_markers_lossy is not idempotent");
    // Stripping can only remove bytes, never add them.
    let upper = String::from_utf8_lossy(data).len();
    assert!(once.len() <= upper, "strip grew input: {} > {}", once.len(), upper);
});
