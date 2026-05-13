//! Label model and lattice for flowwarden.
//!
//! A [`Label`] is a named tag (e.g. `"pii"`, `"secret"`) optionally carrying
//! a level.  A [`LabelSet`] is a deduplicated, order-independent collection of
//! labels used to annotate data flowing through an agent pipeline.
//!
//! # Contract (from 100_STEPS.md §31, §32, §38)
//! - Labels are compared by name only; construction is cheap (one allocation).
//! - `LabelSet::contains` is O(n) in set size.
//! - `LabelSet::from_labels` deduplicates on construction.

use std::collections::HashSet;

/// A single named label.  The tuple field is the canonical name string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Label(pub String);

impl Label {
    /// Construct a label from any string-like value.
    pub fn new(name: impl Into<String>) -> Self {
        Label(name.into())
    }

    /// The canonical name of this label.
    pub fn name(&self) -> &str {
        &self.0
    }
}

/// An immutable, deduplicated set of [`Label`]s.
#[derive(Debug, Clone, Default)]
pub struct LabelSet {
    inner: HashSet<Label>,
}

impl LabelSet {
    /// Construct an empty label set.
    pub fn new() -> Self {
        LabelSet::default()
    }

    /// Construct from an iterator of labels, deduplicating on insertion.
    pub fn from_labels(labels: impl Iterator<Item = Label>) -> Self {
        LabelSet {
            inner: labels.collect(),
        }
    }

    /// Return `true` iff `label` is a member of this set.
    pub fn contains(&self, label: &Label) -> bool {
        self.inner.contains(label)
    }

    /// Number of distinct labels in the set.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Return `true` iff the set is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Iterate over the labels in an unspecified order.
    pub fn iter(&self) -> impl Iterator<Item = &Label> {
        self.inner.iter()
    }
}
