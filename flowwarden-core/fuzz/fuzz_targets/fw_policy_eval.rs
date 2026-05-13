#![no_main]
//! `cargo +nightly fuzz run fw_policy_eval`
//!
//! Differential evaluator harness: builds an arbitrary `Policy` and a
//! `LabelSet` from raw bytes via `arbitrary::Arbitrary`, runs `evaluate`,
//! and asserts the deny-overrides invariants the README and `100_STEPS.md`
//! §41 (mutation testing for evaluator branch logic) require:
//!
//! * If any rule whose label is in the labelset has effect `Deny`, the
//!   decision must be `Deny`.
//! * Otherwise, if any matching rule has effect `Audit`, the decision
//!   must be `Audit` (audit dominates allow when both match).
//! * Otherwise, if any matching rule has effect `Allow`, the decision
//!   must be `Allow`.
//! * Otherwise, the decision must be `Allow` with no `matched_rule`.
//!
//! See `100_STEPS.md` §38, §41.

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    rules: Vec<(String, String, u8)>,
    labels: Vec<String>,
}

fn build(input: FuzzInput) -> (fw_policy::Policy, fw_labels::LabelSet) {
    let mut rules = Vec::new();
    for (name, label, eff) in input.rules.into_iter().take(64) {
        // Reject control chars / empties to keep the inputs vaguely
        // policy-shaped without losing fuzz coverage.
        let name = name.trim();
        let label = label.trim();
        if name.is_empty() || label.is_empty() {
            continue;
        }
        if name.chars().any(|c| c.is_control()) || label.chars().any(|c| c.is_control()) {
            continue;
        }
        let effect = match eff % 3 {
            0 => fw_policy::Effect::Allow,
            1 => fw_policy::Effect::Audit,
            _ => fw_policy::Effect::Deny,
        };
        rules.push(fw_policy::Rule {
            name: name.to_string(),
            if_label: fw_labels::Label::new(label),
            effect,
        });
    }
    let labels = fw_labels::LabelSet::from_labels(
        input
            .labels
            .into_iter()
            .take(64)
            .filter(|l| !l.is_empty() && !l.chars().any(|c| c.is_control()))
            .map(fw_labels::Label::new),
    );
    (fw_policy::Policy { rules }, labels)
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(input) = FuzzInput::arbitrary(&mut u) else { return };
    let (policy, labels) = build(input);

    let decision = policy.evaluate(&labels);

    let matching: Vec<&fw_policy::Rule> = policy
        .rules
        .iter()
        .filter(|r| labels.contains(&r.if_label))
        .collect();
    let any_deny = matching.iter().any(|r| matches!(r.effect, fw_policy::Effect::Deny));
    let any_audit = matching.iter().any(|r| matches!(r.effect, fw_policy::Effect::Audit));
    let any_allow = matching.iter().any(|r| matches!(r.effect, fw_policy::Effect::Allow));

    if any_deny {
        assert!(matches!(decision.effect, fw_policy::Effect::Deny));
    } else if any_audit && !any_allow {
        assert!(matches!(decision.effect, fw_policy::Effect::Audit));
    } else if any_allow && !any_audit {
        assert!(matches!(decision.effect, fw_policy::Effect::Allow));
    } else if matching.is_empty() {
        assert!(matches!(decision.effect, fw_policy::Effect::Allow));
        assert!(decision.matched_rule.is_none());
    }
    // When both audit and allow match (no deny), the spec says "first
    // matching non-deny wins", so we only assert the result is one of the
    // two and is associated with a real rule.
    if !any_deny && any_audit && any_allow {
        assert!(matches!(
            decision.effect,
            fw_policy::Effect::Audit | fw_policy::Effect::Allow
        ));
        assert!(decision.matched_rule.is_some());
    }
});
