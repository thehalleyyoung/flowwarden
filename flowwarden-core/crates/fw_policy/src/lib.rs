//! Policy DSL parser and evaluator for flowwarden.
//!
//! The policy grammar is intentionally minimal for this scaffold; the full
//! Lark grammar lives in `grammar/policy.lark` on the Python side.
//! This crate provides the Rust-native evaluator used by `flowwarden-core`
//! and the fuzz harnesses in `flowwarden-core/fuzz/`.
//!
//! # Contract (from 100_STEPS.md §38, §60)
//! - `parse_policy_lossy` never panics on arbitrary input.
//! - `parse_skeleton_policy` exactly mirrors the Python `skeleton_policy.py` parser
//!   including error messages, so differential tests are byte-identical.
//! - `Policy::evaluate` returns a deterministic `Decision` for any `LabelSet`.
//! - Effect precedence: `Deny` overrides `Audit` overrides `Allow`.
//! - `evaluate_graph` evaluates a policy against every node in a provenance graph.

use fw_labels::{Label, LabelSet};

/// The three possible policy effects, in increasing priority order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Audit,
    Deny,
}

/// A single policy rule.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Unique rule name (e.g. `"no-pii-to-email"`).
    pub name: String,
    /// The label that triggers this rule.
    pub if_label: Label,
    /// The effect to apply when the label is present.
    pub effect: Effect,
}

/// A collection of rules to evaluate against a label set.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub rules: Vec<Rule>,
}

/// A policy evaluation decision.
#[derive(Debug, Clone)]
pub struct Decision {
    pub effect: Effect,
    /// The first rule (by index) that determined the decision, if any.
    pub matched_rule: Option<String>,
}

impl Policy {
    /// Evaluate this policy against `labels`.
    ///
    /// Semantics mirror the Python `SkeletonPolicy.evaluate` reference:
    /// - A matching `Deny` rule short-circuits and wins immediately.
    /// - Otherwise the **first** matching non-deny rule's effect is returned.
    /// - If no rule matches, `Allow` with no matched rule is returned.
    ///
    /// This is deliberately *not* a pure priority scheme — `Audit` does not
    /// override an earlier `Allow` match.  The order of rules matters and must
    /// agree with the Python reference to satisfy the differential tests.
    pub fn evaluate(&self, labels: &LabelSet) -> Decision {
        let mut first_non_deny: Option<&Rule> = None;

        for rule in &self.rules {
            if !labels.contains(&rule.if_label) {
                continue;
            }
            if rule.effect == Effect::Deny {
                // Deny short-circuits immediately, overriding any earlier match.
                return Decision {
                    effect: Effect::Deny,
                    matched_rule: Some(rule.name.clone()),
                };
            }
            if first_non_deny.is_none() {
                first_non_deny = Some(rule);
            }
        }

        match first_non_deny {
            Some(rule) => Decision {
                effect: rule.effect,
                matched_rule: Some(rule.name.clone()),
            },
            None => Decision {
                effect: Effect::Allow,
                matched_rule: None,
            },
        }
    }
}

/// Result of a lossy policy parse pass.
pub struct ParsePolicyResult {
    pub policy: Policy,
    pub errors: Vec<String>,
}

/// Parse a policy from text, lossily accepting as many well-formed rules as
/// possible and collecting errors for malformed lines.  Never panics.
///
/// Line grammar (whitespace-insensitive):
/// ```text
/// <effect> label(<name>) [# comment]
/// ```
/// where `effect` is `allow`, `deny`, or `audit`.
pub fn parse_policy_lossy(text: &str) -> ParsePolicyResult {
    let mut rules = Vec::new();
    let mut errors = Vec::new();

    for (lineno, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        // Skip blank lines and comments.
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Strip trailing inline comment.
        let code = trimmed.splitn(2, '#').next().unwrap_or(trimmed).trim();

        match parse_rule_line(code, lineno + 1) {
            Ok(rule) => rules.push(rule),
            Err(msg) => errors.push(msg),
        }
    }

    ParsePolicyResult {
        policy: Policy { rules },
        errors,
    }
}

fn parse_rule_line(line: &str, lineno: usize) -> Result<Rule, String> {
    let parts: Vec<&str> = line.splitn(2, char::is_whitespace).collect();
    if parts.len() < 2 {
        return Err(format!("line {lineno}: expected `<effect> label(<name>)`, got `{line}`"));
    }
    let effect_str = parts[0].to_lowercase();
    let effect = match effect_str.as_str() {
        "allow" => Effect::Allow,
        "deny" => Effect::Deny,
        "audit" => Effect::Audit,
        other => return Err(format!("line {lineno}: unknown effect `{other}`")),
    };

    let rest = parts[1].trim();
    // Accept either `label(name)` or just a bare name.
    let label_name = if let Some(inner) = rest.strip_prefix("label(").and_then(|s| s.strip_suffix(')')) {
        inner.trim()
    } else {
        rest
    };

    if label_name.is_empty() {
        return Err(format!("line {lineno}: empty label name"));
    }

    let rule_name = format!("rule_{lineno}_{label_name}");
    Ok(Rule {
        name: rule_name,
        if_label: Label::new(label_name),
        effect,
    })
}

// ---------------------------------------------------------------------------
// Provenance graph types (§60)
// ---------------------------------------------------------------------------

/// A single node in a provenance graph.
///
/// For evaluation purposes only `labels_out` (and the node's `kind` / `name`
/// for future sink-predicate matching) are required.  The full Python
/// `ProvenanceNode` has additional fields that are irrelevant for the
/// skeleton evaluator.
#[derive(Debug, Clone)]
pub struct ProvenanceNode {
    /// Unique node identifier within the graph.
    pub id: String,
    /// Node kind: `"tool_call"`, `"llm_call"`, `"input"`, or `"sink"`.
    pub kind: String,
    /// Human-readable node name (tool / model name).
    pub name: String,
    /// Label set on the node's output.
    pub labels_out: LabelSet,
}

/// A directed edge in the provenance graph.
#[derive(Debug, Clone)]
pub struct ProvenanceEdge {
    /// Source node id.
    pub src: String,
    /// Destination node id.
    pub dst: String,
    /// Labels carried by this data-flow edge.
    pub labels: LabelSet,
}

/// A minimal provenance graph containing nodes and directed edges.
#[derive(Debug, Clone, Default)]
pub struct ProvenanceGraph {
    /// Unique run identifier.
    pub run_id: String,
    pub nodes: Vec<ProvenanceNode>,
    pub edges: Vec<ProvenanceEdge>,
}

/// Per-node policy decision from `evaluate_graph`.
#[derive(Debug, Clone)]
pub struct NodeDecision {
    /// The id of the node this decision applies to.
    pub node_id: String,
    /// The winning effect for this node (Allow when no rules match).
    pub effect: Effect,
    /// The name of the first rule that determined the effect, if any.
    pub matched_rule: Option<String>,
}

/// Evaluate `policy` against every node in `graph`.
///
/// For each node the effective label set is the union of the node's own
/// `labels_out` and all labels carried by incoming edges.  The policy is
/// then evaluated against that union using deny-overrides-audit-overrides-
/// allow precedence.  One [`NodeDecision`] is returned per node.
///
/// This is the `policy::evaluate(graph, rules) -> Decisions` entry point
/// described in `100_STEPS.md` §60.
pub fn evaluate_graph(policy: &Policy, graph: &ProvenanceGraph) -> Vec<NodeDecision> {
    graph
        .nodes
        .iter()
        .map(|node| {
            // Collect labels from incoming edges.
            let mut label_names: std::collections::HashSet<String> =
                node.labels_out.iter().map(|l| l.name().to_owned()).collect();
            for edge in &graph.edges {
                if edge.dst == node.id {
                    for lbl in edge.labels.iter() {
                        label_names.insert(lbl.name().to_owned());
                    }
                }
            }
            let effective = LabelSet::from_labels(label_names.into_iter().map(Label::new));
            let decision = policy.evaluate(&effective);
            NodeDecision {
                node_id: node.id.clone(),
                effect: decision.effect,
                matched_rule: decision.matched_rule,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Skeleton grammar parser (§60 differential tests)
//
// Grammar:
//   rule NAME if LABEL effect (allow|deny|audit)
//
// This exactly mirrors `flowwarden/experimental/skeleton_policy.py` —
// including whitespace handling, control-char detection, and error messages —
// so that the Hypothesis differential tests in
// `tests/test_policy_differential_skeleton.py` are byte-identical.
// ---------------------------------------------------------------------------

/// Unicode White_Space code points recognised by Rust's `char::is_whitespace`.
///
/// Python's `str.split()` uses a *different* whitespace set, so the Python
/// reference re-implements this list explicitly in `_RS_WHITESPACE`.
fn is_rs_whitespace(c: char) -> bool {
    // Fast path for the most common case.
    if c.is_ascii() {
        return matches!(c, '\t' | '\n' | '\x0B' | '\x0C' | '\r' | ' ');
    }
    matches!(
        c,
        '\u{0085}'
            | '\u{00A0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200A}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202F}'
            | '\u{205F}'
            | '\u{3000}'
    )
}

/// Return `true` iff `c` is a Unicode control character (Cc category).
///
/// Mirrors `char::is_control` in Rust: U+0000..U+001F and U+007F..U+009F.
fn is_control(c: char) -> bool {
    let cp = c as u32;
    cp < 0x20 || (0x7F..=0x9F).contains(&cp)
}

fn rs_trim(s: &str) -> &str {
    let bytes = s.as_bytes();
    let start = s
        .char_indices()
        .find(|(_, c)| !is_rs_whitespace(*c))
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    let end = s
        .char_indices()
        .rev()
        .find(|(_, c)| !is_rs_whitespace(*c))
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    if start >= end {
        return "";
    }
    let _ = bytes; // suppress unused warning
    &s[start..end]
}

fn rs_split_whitespace(s: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start: Option<usize> = None;
    for (i, c) in s.char_indices() {
        if is_rs_whitespace(c) {
            if let Some(s_idx) = start {
                result.push(&s[s_idx..i]);
                start = None;
            }
        } else {
            if start.is_none() {
                start = Some(i);
            }
        }
    }
    if let Some(s_idx) = start {
        result.push(&s[s_idx..]);
    }
    result
}

/// Result of `parse_skeleton_policy`.
pub struct SkeletonParseResult {
    pub policy: Policy,
    pub errors: Vec<String>,
}

/// Parse a skeleton policy from text, mirroring the Python
/// `flowwarden.experimental.skeleton_policy.parse_skeleton_policy` function.
///
/// Grammar: `rule NAME if LABEL effect (allow|deny|audit)`
///
/// Error messages are byte-identical with the Python implementation so
/// Hypothesis differential tests pass without normalisation.  Never panics.
pub fn parse_skeleton_policy(text: &str) -> SkeletonParseResult {
    let mut rules = Vec::new();
    let mut errors = Vec::new();

    // Mirror Rust str::lines(): split on '\n', strip trailing '\r', drop
    // the trailing empty entry produced by a final '\n'.
    let lines: Vec<&str> = {
        let mut parts: Vec<&str> = text.split('\n').collect();
        if parts.last() == Some(&"") {
            parts.pop();
        }
        parts
            .into_iter()
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect()
    };

    for (lineno, raw) in lines.iter().enumerate() {
        let line = rs_trim(raw);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = rs_split_whitespace(line);
        // Exactly 6 tokens: rule NAME if LABEL effect EFFECT
        if toks.len() != 6
            || toks[0].to_lowercase() != "rule"
            || toks[2].to_lowercase() != "if"
            || toks[4].to_lowercase() != "effect"
        {
            errors.push(format!("line {}: malformed rule", lineno + 1));
            continue;
        }
        let effect_kw = toks[5].to_lowercase();
        let effect = match effect_kw.as_str() {
            "allow" => Effect::Allow,
            "deny" => Effect::Deny,
            "audit" => Effect::Audit,
            _ => {
                errors.push(format!(
                    "line {}: unknown effect {:?}",
                    lineno + 1,
                    toks[5]
                ));
                continue;
            }
        };
        // toks[1] = name, toks[3] = label
        if toks[1].chars().any(is_control) || toks[3].chars().any(is_control) {
            errors.push(format!("line {}: control char in name/label", lineno + 1));
            continue;
        }
        rules.push(Rule {
            name: toks[1].to_owned(),
            if_label: Label::new(toks[3]),
            effect,
        });
    }

    SkeletonParseResult {
        policy: Policy { rules },
        errors,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_allow_by_default() {
        let policy = Policy::default();
        let ls = LabelSet::new();
        let d = policy.evaluate(&ls);
        assert_eq!(d.effect, Effect::Allow);
        assert!(d.matched_rule.is_none());
    }

    #[test]
    fn test_evaluate_deny_wins() {
        let policy = Policy {
            rules: vec![
                Rule { name: "r1".into(), if_label: Label::new("pii"), effect: Effect::Allow },
                Rule { name: "r2".into(), if_label: Label::new("pii"), effect: Effect::Deny },
            ],
        };
        let ls = LabelSet::from_labels(vec![Label::new("pii")].into_iter());
        let d = policy.evaluate(&ls);
        assert_eq!(d.effect, Effect::Deny);
        assert_eq!(d.matched_rule.as_deref(), Some("r2"));
    }

    #[test]
    fn test_skeleton_parser_simple() {
        let res = parse_skeleton_policy("rule deny-pii if pii effect deny\n");
        assert!(res.errors.is_empty(), "{:?}", res.errors);
        assert_eq!(res.policy.rules.len(), 1);
        let r = &res.policy.rules[0];
        assert_eq!(r.name, "deny-pii");
        assert_eq!(r.if_label.name(), "pii");
        assert_eq!(r.effect, Effect::Deny);
    }

    #[test]
    fn test_skeleton_parser_malformed() {
        let res = parse_skeleton_policy("deny label(pii)\n");
        assert_eq!(res.errors, vec!["line 1: malformed rule"]);
        assert!(res.policy.rules.is_empty());
    }

    #[test]
    fn test_skeleton_parser_unknown_effect() {
        let res = parse_skeleton_policy("rule r if L effect bogus\n");
        assert_eq!(res.errors, vec!["line 1: unknown effect \"bogus\""]);
    }

    #[test]
    fn test_evaluate_graph_basic() {
        let policy_res = parse_skeleton_policy("rule r if pii effect deny\n");
        let policy = policy_res.policy;
        let graph = ProvenanceGraph {
            run_id: "run1".into(),
            nodes: vec![
                ProvenanceNode {
                    id: "n1".into(),
                    kind: "tool_call".into(),
                    name: "send_email".into(),
                    labels_out: LabelSet::from_labels(vec![Label::new("pii")].into_iter()),
                },
                ProvenanceNode {
                    id: "n2".into(),
                    kind: "tool_call".into(),
                    name: "log".into(),
                    labels_out: LabelSet::new(),
                },
            ],
            edges: vec![],
        };
        let decisions = evaluate_graph(&policy, &graph);
        assert_eq!(decisions.len(), 2);
        let n1 = decisions.iter().find(|d| d.node_id == "n1").unwrap();
        assert_eq!(n1.effect, Effect::Deny);
        let n2 = decisions.iter().find(|d| d.node_id == "n2").unwrap();
        assert_eq!(n2.effect, Effect::Allow);
    }
}
