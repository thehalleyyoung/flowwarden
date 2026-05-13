#![no_main]
//! `cargo +nightly fuzz run fw_markers_parse`
//!
//! Drives `fw_markers::parse_markers_lossy` with arbitrary bytes and
//! enforces structural invariants that any future, real marker parser must
//! also uphold:
//!
//! * The parser never panics on arbitrary input.
//! * Returned spans are well-ordered (`start <= end`).
//! * Spans never reference offsets past the lossily-decoded UTF-8 length
//!   (lossy decode may inflate length by replacement chars, so we use the
//!   decoded length as the upper bound).
//! * Labels were not invented: every label name extracted from a span must
//!   appear *somewhere* in the input as the substring of a `labels="…"`
//!   attribute. (We perform a conservative substring check; the goal here
//!   is to catch a parser that hallucinates labels, not to re-validate the
//!   full attribute grammar.)
//!
//! See `100_STEPS.md` §38.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let r = fw_markers::parse_markers_lossy(data);
    let lossy = String::from_utf8_lossy(data);
    let upper = lossy.len();

    for s in &r.spans {
        assert!(s.start <= s.end, "span has start > end: {s:?}");
        assert!(s.end <= upper, "span end past lossy length: {s:?} upper={upper}");
        for label in s.labels.iter() {
            // Conservative anti-hallucination check: every emitted label
            // name must appear as a substring of the input. Real marker
            // dialects always quote labels in attribute values, so this
            // substring is a necessary (not sufficient) condition.
            assert!(
                lossy.contains(&label.0),
                "parser invented label {label:?} not present in input"
            );
        }
    }
});
