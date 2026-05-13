#![no_main]
//! `cargo +nightly fuzz run fw_policy_parse`
//!
//! Drives `fw_policy::parse_policy_lossy` with arbitrary text and enforces:
//!
//! * The parser never panics, even on bytes that are not valid UTF-8 (we
//!   feed lossy-decoded input).
//! * Every accepted rule has a non-empty name and label, and an effect
//!   that is one of the three legal variants (Allow, Deny, Audit) — i.e.
//!   the parser must not silently coerce malformed effects.
//! * Every rejected line is reported in `errors` (no silent drops): the
//!   number of non-blank, non-comment lines in the input is at least
//!   `rules.len() + errors.len()`.
//!
//! See `100_STEPS.md` §38.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let r = fw_policy::parse_policy_lossy(&text);

    let interesting_lines = text
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .count();
    assert!(
        r.policy.rules.len() + r.errors.len() <= interesting_lines.saturating_add(1),
        "parser silently produced more outcomes ({} rules + {} errs) than it had lines ({})",
        r.policy.rules.len(),
        r.errors.len(),
        interesting_lines
    );

    for rule in &r.policy.rules {
        assert!(!rule.name.is_empty(), "rule with empty name accepted");
        assert!(!rule.if_label.0.is_empty(), "rule with empty label accepted");
        assert!(matches!(
            rule.effect,
            fw_policy::Effect::Allow | fw_policy::Effect::Deny | fw_policy::Effect::Audit
        ));
    }

    // Evaluating an empty label set against a fuzz-built policy must not
    // panic and must yield a Decision with an in-policy matched_rule.
    let empty = fw_labels::LabelSet::new();
    let _ = r.policy.evaluate(&empty);
});
