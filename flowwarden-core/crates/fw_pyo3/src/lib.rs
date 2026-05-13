//! Python bindings (pyo3) for the flowwarden Rust core.
//!
//! Exposes `fw_labels`, `fw_markers`, and `fw_policy` to Python via pyo3.
//! The compiled `.abi3.so` lives under
//! `flowwarden-core/python/src/flowwarden_core/`.
//! Full implementation tracked in 100_STEPS.md §60.
//!
//! # Public surface
//!
//! ```python
//! from flowwarden_core._fw_core import (
//!     Label, LabelSet, Effect, Rule, Policy, Decision,
//!     ProvenanceNode, ProvenanceEdge, ProvenanceGraph, NodeDecision,
//!     parse_skeleton_policy, evaluate_graph,
//!     version, crate_versions,
//! )
//! ```

use pyo3::prelude::*;
use pyo3::types::PyList;

use fw_labels::{Label as RsLabel, LabelSet as RsLabelSet};
use fw_policy::{
    Effect as RsEffect,
    Policy as RsPolicy,
    ProvenanceEdge as RsProvenanceEdge,
    ProvenanceGraph as RsProvenanceGraph,
    ProvenanceNode as RsProvenanceNode,
    Rule as RsRule,
    evaluate_graph as rs_evaluate_graph,
    parse_skeleton_policy as rs_parse_skeleton_policy,
};

// ---------------------------------------------------------------------------
// Label and LabelSet
// ---------------------------------------------------------------------------

/// A single named label (e.g. ``"pii"``).
#[pyclass(name = "Label")]
#[derive(Clone)]
pub struct PyLabel {
    inner: RsLabel,
}

#[pymethods]
impl PyLabel {
    #[new]
    fn new(name: &str) -> Self {
        PyLabel { inner: RsLabel::new(name) }
    }

    #[getter]
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn __repr__(&self) -> String {
        format!("Label({:?})", self.inner.name())
    }

    fn __eq__(&self, other: &PyLabel) -> bool {
        self.inner == other.inner
    }

    fn __hash__(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.inner.hash(&mut h);
        h.finish()
    }
}

/// An immutable, deduplicated set of :class:`Label` objects.
#[pyclass(name = "LabelSet")]
#[derive(Clone)]
pub struct PyLabelSet {
    inner: RsLabelSet,
}

#[pymethods]
impl PyLabelSet {
    /// Construct from an iterable of :class:`Label` objects or strings.
    #[new]
    fn new(labels: &Bound<'_, PyList>) -> PyResult<Self> {
        let mut rs_labels = Vec::new();
        for item in labels.iter() {
            if let Ok(py_lbl) = item.extract::<PyLabel>() {
                rs_labels.push(py_lbl.inner.clone());
            } else if let Ok(s) = item.extract::<String>() {
                rs_labels.push(RsLabel::new(s));
            } else {
                return Err(pyo3::exceptions::PyTypeError::new_err(
                    "LabelSet items must be Label instances or strings",
                ));
            }
        }
        Ok(PyLabelSet {
            inner: RsLabelSet::from_labels(rs_labels.into_iter()),
        })
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn __repr__(&self) -> String {
        let mut names: Vec<&str> = self.inner.iter().map(|l| l.name()).collect();
        names.sort();
        format!("LabelSet({names:?})")
    }

    fn contains(&self, label: &PyLabel) -> bool {
        self.inner.contains(&label.inner)
    }
}

// ---------------------------------------------------------------------------
// Effect enum
// ---------------------------------------------------------------------------

/// Effect of a policy rule (Allow, Audit, or Deny).
#[pyclass(name = "Effect", eq, eq_int)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PyEffect {
    Allow = 0,
    Audit = 1,
    Deny = 2,
}

impl PyEffect {
    fn from_rs(e: RsEffect) -> Self {
        match e {
            RsEffect::Allow => PyEffect::Allow,
            RsEffect::Audit => PyEffect::Audit,
            RsEffect::Deny => PyEffect::Deny,
        }
    }

    fn to_rs(self) -> RsEffect {
        match self {
            PyEffect::Allow => RsEffect::Allow,
            PyEffect::Audit => RsEffect::Audit,
            PyEffect::Deny => RsEffect::Deny,
        }
    }
}

// ---------------------------------------------------------------------------
// Rule
// ---------------------------------------------------------------------------

/// A single policy rule pairing a label trigger with an effect.
#[pyclass(name = "Rule")]
#[derive(Clone)]
pub struct PyRule {
    inner: RsRule,
}

#[pymethods]
impl PyRule {
    #[new]
    fn new(name: String, if_label: &PyLabel, effect: PyEffect) -> Self {
        PyRule {
            inner: RsRule {
                name,
                if_label: if_label.inner.clone(),
                effect: effect.to_rs(),
            },
        }
    }

    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    #[getter]
    fn if_label(&self) -> PyLabel {
        PyLabel { inner: self.inner.if_label.clone() }
    }

    #[getter]
    fn effect(&self) -> PyEffect {
        PyEffect::from_rs(self.inner.effect)
    }

    fn __repr__(&self) -> String {
        format!("Rule({:?}, {:?}, {:?})", self.inner.name, self.inner.if_label.name(), self.inner.effect)
    }
}

// ---------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------

/// Result of evaluating a policy against a label set.
#[pyclass(name = "Decision")]
#[derive(Clone)]
pub struct PyDecision {
    pub effect: PyEffect,
    pub matched_rule: Option<String>,
}

#[pymethods]
impl PyDecision {
    #[getter]
    fn effect(&self) -> PyEffect {
        self.effect
    }

    #[getter]
    fn matched_rule(&self) -> Option<&str> {
        self.matched_rule.as_deref()
    }

    fn __repr__(&self) -> String {
        format!(
            "Decision(effect={:?}, matched_rule={:?})",
            self.effect as u8,
            self.matched_rule
        )
    }
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

/// A collection of :class:`Rule` objects with evaluation logic.
#[pyclass(name = "Policy")]
#[derive(Clone)]
pub struct PyPolicy {
    inner: RsPolicy,
}

#[pymethods]
impl PyPolicy {
    #[new]
    #[pyo3(signature = (rules=None))]
    fn new(rules: Option<&Bound<'_, PyList>>) -> PyResult<Self> {
        let mut rs_rules = Vec::new();
        if let Some(list) = rules {
            for item in list.iter() {
                let r = item.extract::<PyRule>()?;
                rs_rules.push(r.inner.clone());
            }
        }
        Ok(PyPolicy {
            inner: RsPolicy { rules: rs_rules },
        })
    }

    /// Append a single rule to this policy in-place.
    ///
    /// This is the mutable builder API used by the differential tests:
    /// ``policy = Policy(); policy.append_rule(Rule(...))``.
    fn append_rule(&mut self, rule: PyRule) {
        self.inner.rules.push(rule.inner.clone());
    }

    /// Return the list of rules in this policy (callable to match the
    /// differential-test contract: ``for rule in policy.rules()``).
    fn rules(&self) -> Vec<PyRule> {
        self.inner
            .rules
            .iter()
            .map(|r| PyRule { inner: r.clone() })
            .collect()
    }

    fn __len__(&self) -> usize {
        self.inner.rules.len()
    }

    /// Evaluate this policy against ``labels``.
    ///
    /// Returns a :class:`Decision` with the winning effect and (optionally)
    /// the name of the first rule that determined it.
    fn evaluate(&self, labels: &PyLabelSet) -> PyDecision {
        let d = self.inner.evaluate(&labels.inner);
        PyDecision {
            effect: PyEffect::from_rs(d.effect),
            matched_rule: d.matched_rule,
        }
    }
}

// ---------------------------------------------------------------------------
// Provenance graph types (§60)
// ---------------------------------------------------------------------------

/// A node in a provenance graph.
#[pyclass(name = "ProvenanceNode")]
#[derive(Clone)]
pub struct PyProvenanceNode {
    inner: RsProvenanceNode,
}

#[pymethods]
impl PyProvenanceNode {
    #[new]
    fn new(id: String, kind: String, name: String, labels_out: &Bound<'_, PyList>) -> PyResult<Self> {
        let labels: Vec<RsLabel> = labels_out
            .iter()
            .map(|item| {
                if let Ok(s) = item.extract::<String>() {
                    Ok(RsLabel::new(s))
                } else if let Ok(l) = item.extract::<PyLabel>() {
                    Ok(l.inner.clone())
                } else {
                    Err(pyo3::exceptions::PyTypeError::new_err(
                        "labels_out items must be strings or Label instances",
                    ))
                }
            })
            .collect::<PyResult<_>>()?;
        Ok(PyProvenanceNode {
            inner: RsProvenanceNode {
                id,
                kind,
                name,
                labels_out: RsLabelSet::from_labels(labels.into_iter()),
            },
        })
    }

    #[getter]
    fn id(&self) -> &str {
        &self.inner.id
    }

    #[getter]
    fn kind(&self) -> &str {
        &self.inner.kind
    }

    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }
}

/// A directed edge in a provenance graph.
#[pyclass(name = "ProvenanceEdge")]
#[derive(Clone)]
pub struct PyProvenanceEdge {
    inner: RsProvenanceEdge,
}

#[pymethods]
impl PyProvenanceEdge {
    #[new]
    fn new(src: String, dst: String, labels: &Bound<'_, PyList>) -> PyResult<Self> {
        let ls: Vec<RsLabel> = labels
            .iter()
            .map(|item| {
                if let Ok(s) = item.extract::<String>() {
                    Ok(RsLabel::new(s))
                } else if let Ok(l) = item.extract::<PyLabel>() {
                    Ok(l.inner.clone())
                } else {
                    Err(pyo3::exceptions::PyTypeError::new_err(
                        "labels items must be strings or Label instances",
                    ))
                }
            })
            .collect::<PyResult<_>>()?;
        Ok(PyProvenanceEdge {
            inner: RsProvenanceEdge {
                src,
                dst,
                labels: RsLabelSet::from_labels(ls.into_iter()),
            },
        })
    }

    #[getter]
    fn src(&self) -> &str {
        &self.inner.src
    }

    #[getter]
    fn dst(&self) -> &str {
        &self.inner.dst
    }
}

/// A minimal provenance graph for policy evaluation.
///
/// To convert from a Python ``flowwarden.provenance.graph.ProvenanceGraph``
/// use :meth:`from_python`.
#[pyclass(name = "ProvenanceGraph")]
#[derive(Clone)]
pub struct PyProvenanceGraph {
    inner: RsProvenanceGraph,
}

#[pymethods]
impl PyProvenanceGraph {
    #[new]
    fn new(
        run_id: String,
        nodes: &Bound<'_, PyList>,
        edges: &Bound<'_, PyList>,
    ) -> PyResult<Self> {
        let rs_nodes: Vec<RsProvenanceNode> = nodes
            .iter()
            .map(|item| {
                item.extract::<PyProvenanceNode>()
                    .map(|n| n.inner.clone())
                    .map_err(|_| {
                        pyo3::exceptions::PyTypeError::new_err(
                            "nodes items must be ProvenanceNode instances",
                        )
                    })
            })
            .collect::<PyResult<_>>()?;
        let rs_edges: Vec<RsProvenanceEdge> = edges
            .iter()
            .map(|item| {
                item.extract::<PyProvenanceEdge>()
                    .map(|e| e.inner.clone())
                    .map_err(|_| {
                        pyo3::exceptions::PyTypeError::new_err(
                            "edges items must be ProvenanceEdge instances",
                        )
                    })
            })
            .collect::<PyResult<_>>()?;
        Ok(PyProvenanceGraph {
            inner: RsProvenanceGraph {
                run_id,
                nodes: rs_nodes,
                edges: rs_edges,
            },
        })
    }

    /// Construct from an existing Python
    /// ``flowwarden.provenance.graph.ProvenanceGraph`` object.
    ///
    /// This converts the Python dataclass in-memory without any
    /// serialisation overhead.
    #[staticmethod]
    fn from_python(py_graph: &Bound<'_, PyAny>) -> PyResult<Self> {
        let run_id: String = py_graph.getattr("run_id")?.extract()?;
        let py_nodes = py_graph.getattr("nodes")?;
        let py_edges = py_graph.getattr("edges")?;

        let mut nodes = Vec::new();
        for node in py_nodes.iter()? {
            let node = node?;
            let id: String = node.getattr("id")?.extract()?;
            let kind: String = node.getattr("kind")?.extract()?;
            let name: String = node.getattr("name")?.extract()?;
            let labels_out_obj = node.getattr("labels_out")?;
            let mut label_names: Vec<RsLabel> = Vec::new();
            for lbl in labels_out_obj.iter()? {
                let lbl = lbl?;
                // Python Label objects have a `name` attribute.
                let lbl_name: String = lbl.getattr("name")?.extract()?;
                label_names.push(RsLabel::new(lbl_name));
            }
            nodes.push(RsProvenanceNode {
                id,
                kind,
                name,
                labels_out: RsLabelSet::from_labels(label_names.into_iter()),
            });
        }

        let mut edges = Vec::new();
        for edge in py_edges.iter()? {
            let edge = edge?;
            let src: String = edge.getattr("src")?.extract()?;
            let dst: String = edge.getattr("dst")?.extract()?;
            let labels_obj = edge.getattr("labels")?;
            let mut label_names: Vec<RsLabel> = Vec::new();
            for lbl in labels_obj.iter()? {
                let lbl = lbl?;
                let lbl_name: String = lbl.getattr("name")?.extract()?;
                label_names.push(RsLabel::new(lbl_name));
            }
            edges.push(RsProvenanceEdge {
                src,
                dst,
                labels: RsLabelSet::from_labels(label_names.into_iter()),
            });
        }

        Ok(PyProvenanceGraph {
            inner: RsProvenanceGraph { run_id, nodes, edges },
        })
    }

    #[getter]
    fn run_id(&self) -> &str {
        &self.inner.run_id
    }

    fn node_count(&self) -> usize {
        self.inner.nodes.len()
    }

    fn edge_count(&self) -> usize {
        self.inner.edges.len()
    }
}

/// Per-node policy decision returned by :func:`evaluate_graph`.
#[pyclass(name = "NodeDecision")]
#[derive(Clone)]
pub struct PyNodeDecision {
    pub node_id: String,
    pub effect: PyEffect,
    pub matched_rule: Option<String>,
}

#[pymethods]
impl PyNodeDecision {
    #[getter]
    fn node_id(&self) -> &str {
        &self.node_id
    }

    #[getter]
    fn effect(&self) -> PyEffect {
        self.effect
    }

    #[getter]
    fn matched_rule(&self) -> Option<&str> {
        self.matched_rule.as_deref()
    }

    fn __repr__(&self) -> String {
        format!(
            "NodeDecision(node_id={:?}, effect={:?}, matched_rule={:?})",
            self.node_id, self.effect as u8, self.matched_rule
        )
    }
}

// ---------------------------------------------------------------------------
// Module-level functions
// ---------------------------------------------------------------------------

/// Parse a policy in the skeleton grammar shared with the Python
/// ``flowwarden.experimental.skeleton_policy`` module.
///
/// Returns a ``(Policy, list[str])`` tuple where the list contains
/// human-readable error strings for malformed lines. Arbitrary input
/// never panics.
///
/// Grammar: ``rule NAME if LABEL effect (allow|deny|audit)``
#[pyfunction]
fn parse_skeleton_policy(text: &str) -> (PyPolicy, Vec<String>) {
    let res = rs_parse_skeleton_policy(text);
    (PyPolicy { inner: res.policy }, res.errors)
}

/// Evaluate ``policy`` against every node in ``graph``.
///
/// Returns one :class:`NodeDecision` per node in the graph.  Each decision
/// contains the node id, the winning effect, and the name of the matched rule
/// (if any).
///
/// This is the ``policy::evaluate(graph, rules) -> Decisions`` entry point
/// described in ``100_STEPS.md`` §60.
#[pyfunction]
fn evaluate_graph(policy: &PyPolicy, graph: &PyProvenanceGraph) -> Vec<PyNodeDecision> {
    rs_evaluate_graph(&policy.inner, &graph.inner)
        .into_iter()
        .map(|d| PyNodeDecision {
            node_id: d.node_id,
            effect: PyEffect::from_rs(d.effect),
            matched_rule: d.matched_rule,
        })
        .collect()
}

/// Return the package version string.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Return a tuple of ``(crate_name, version)`` pairs for every compiled crate.
#[pyfunction]
fn crate_versions() -> Vec<(&'static str, &'static str)> {
    vec![
        ("fw_labels", env!("CARGO_PKG_VERSION")),
        ("fw_markers", env!("CARGO_PKG_VERSION")),
        ("fw_policy", env!("CARGO_PKG_VERSION")),
    ]
}

// ---------------------------------------------------------------------------
// Module registration
// ---------------------------------------------------------------------------

#[pymodule(name = "_fw_core")]
fn fw_pyo3(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__spec_status__", "experimental")?;
    m.add("__all__", vec![
        "Label", "LabelSet", "Effect", "Rule", "Policy", "Decision",
        "ProvenanceNode", "ProvenanceEdge", "ProvenanceGraph", "NodeDecision",
        "parse_skeleton_policy", "evaluate_graph",
        "version", "crate_versions",
    ])?;
    m.add_class::<PyLabel>()?;
    m.add_class::<PyLabelSet>()?;
    m.add_class::<PyEffect>()?;
    m.add_class::<PyRule>()?;
    m.add_class::<PyDecision>()?;
    m.add_class::<PyPolicy>()?;
    m.add_class::<PyProvenanceNode>()?;
    m.add_class::<PyProvenanceEdge>()?;
    m.add_class::<PyProvenanceGraph>()?;
    m.add_class::<PyNodeDecision>()?;
    m.add_function(wrap_pyfunction!(parse_skeleton_policy, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_graph, m)?)?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    m.add_function(wrap_pyfunction!(crate_versions, m)?)?;
    Ok(())
}
