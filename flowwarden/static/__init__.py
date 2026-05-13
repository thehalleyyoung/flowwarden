"""Static AST-based dataflow analyser.

Two-pass analysis:

1. ``discover_tools`` walks every ``*.py`` under ``root`` and collects
   the ``@tool`` callable definitions, recording each tool's declared
   ``returns`` (label expression) and ``accepts`` (per-arg label
   expression). The ``returns`` / ``accepts`` strings are also parsed
   into ``LabelPredicate``-style ``LabelHint`` records so the policy
   evaluator can reason about them without re-parsing.

2. ``analyse_flows`` performs intra-procedural taint tracking inside
   every function body in the tree:

   * each assignment ``x = some_tool(...)`` records that local ``x``
     carries the labels declared by ``some_tool``'s ``returns=``;
   * each call ``other_tool(arg=x)`` (or positional) records a
     **StaticFlow** edge from ``some_tool`` -> ``other_tool`` carrying
     those labels.  String concatenations (``a + b``), f-strings
     (``f"... {x} ..."``) and ``.format(...)`` calls propagate labels
     from each referenced source variable.
   * flows are also chained through intermediate locals
     (``y = x + "..."``, then ``send_email(body=y)`` still sees PII).

The analyser is deliberately intra-procedural — a function-call graph
across modules is a milestone-2 concern. For the PII-from-CRM-to-email
class of bug (the README's flagship example) intra-procedural tracking
is sufficient and matches what static SAST taint engines (Bandit,
Semgrep taint mode, Pysa) provide as their first level.

The analyser then evaluates a parsed :class:`Policy` against the
discovered flows and returns :class:`StaticViolation` records, which
the CLI renders as SARIF results with rule IDs:

    FW0001  ToolDiscovered    (informational; one per ``@tool`` def)
    FW0010  ForbiddenFlow     (a ``forbid`` rule fires on a flow)
    FW0011  ExceedsAcceptedLabel
                              (an ``accepts=`` annotation is violated
                               by a labelled flow into that arg)
    FW0012  UntrackedSinkArg  (a sink arg references a value with no
                               static origin; flagged as ``warning``
                               so the auditor can confirm it's safe)

Tests: see ``tests/test_static.py`` and
``tests/test_static_flows.py``.
"""
from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Sequence

from ..policy import Policy


# ---------------------------------------------------------------------------
# Tool discovery
# ---------------------------------------------------------------------------


@dataclass
class LabelHint:
    """A coarse parse of a ``returns=`` / ``accepts=`` literal.

    The static analyser sees only source text, not values. We extract
    a *name* (e.g. ``"pii"``, ``"external"``) so the policy
    evaluator's :class:`LabelPredicate` can match. ``raw`` holds the
    original expression for diagnostics.
    """

    name: str
    raw: str
    attrs: dict[str, str] = field(default_factory=dict)


@dataclass
class StaticToolDef:
    name: str
    file: str
    line: int
    returns: str | None = None
    accepts: dict[str, str] = field(default_factory=dict)
    return_labels: list[LabelHint] = field(default_factory=list)
    accept_labels: dict[str, list[LabelHint]] = field(default_factory=dict)

    def declared_labels(self) -> "DeclaredLabels":
        """Return a :class:`DeclaredLabels` snapshot built from static analysis hints."""
        from ..tools import DeclaredLabels
        from ..labels import Label, LabelSet

        def hints_to_labelset(hints: list[LabelHint]) -> LabelSet:
            labels = []
            for h in hints:
                h_attrs = dict(h.attrs)
                level = h_attrs.pop("level", "internal")
                attrs_tuple = tuple(h_attrs.items())
                labels.append(Label(h.name, level=level, attrs=attrs_tuple))
            return LabelSet(labels)

        returns_is_dynamic = bool(self.returns) and not self.return_labels
        accepts_map = {
            arg: hints_to_labelset(hints)
            for arg, hints in self.accept_labels.items()
        }
        return DeclaredLabels(
            returns=hints_to_labelset(self.return_labels),
            returns_is_dynamic=returns_is_dynamic,
            accepts=accepts_map,
        )


_LABEL_CTOR_RE = re.compile(r"""Label\(\s*['"]([\w-]+)['"]""")
_BARE_STR_RE = re.compile(r"""['"]([\w=:.-]+)['"]""")
# Symbol assignments ``PII = Label("pii", level=...)`` are detected
# module-wide and mapped: symbol -> label name.
_LEVEL_KW_RE = re.compile(r"""level\s*=\s*['"](\w+)['"]""")


def _hint_from_expr(expr: str, symbol_table: dict[str, LabelHint]) -> list[LabelHint]:
    """Extract zero-or-more label hints from a source expression.

    We support:
        Label("pii")
        Label("pii", level="confidential")
        PII (a symbol previously bound to Label("pii"))
        "external"               (string label spec)
        (Label("pii"), Label("audit"))
        [Label("pii"), "external"]
    """
    expr = expr.strip()
    # tuple / list literal: split top-level commas
    if expr.startswith(("(", "[")) and expr.endswith((")", "]")):
        inner = expr[1:-1]
        out: list[LabelHint] = []
        for part in _split_top_commas(inner):
            out.extend(_hint_from_expr(part, symbol_table))
        return out
    # Label(...) literal
    m = _LABEL_CTOR_RE.search(expr)
    if m:
        hint = LabelHint(name=m.group(1), raw=expr)
        lvl = _LEVEL_KW_RE.search(expr)
        if lvl:
            hint.attrs["level"] = lvl.group(1)
        return [hint]
    # Bare string ("external", "tenant=acme")
    m = _BARE_STR_RE.fullmatch(expr)
    if m:
        spec = m.group(1)
        if "=" in spec:
            name, value = spec.split("=", 1)
            return [LabelHint(name=name, raw=expr, attrs={name: value})]
        return [LabelHint(name=spec, raw=expr)]
    # Symbol lookup
    if expr.isidentifier() and expr in symbol_table:
        return [symbol_table[expr]]
    return []


def _split_top_commas(s: str) -> list[str]:
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in s:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        out.append(tail)
    return out


def _module_label_symbols(tree: ast.AST) -> dict[str, LabelHint]:
    """Find module-level ``X = Label("y", ...)`` assignments."""
    symbols: dict[str, LabelHint] = {}
    for node in ast.iter_child_nodes(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name):
                src = ast.unparse(node.value)
                hints = _hint_from_expr(src, symbols)
                if hints:
                    symbols[tgt.id] = hints[0]
    return symbols


def _discover_tools_in_tree(
    tree: ast.AST,
    filepath: str,
    symbols: dict[str, LabelHint],
) -> list[StaticToolDef]:
    """Extract all ``@tool``-decorated definitions from an already-parsed AST."""
    found: list[StaticToolDef] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            if not _is_tool_decorator(dec):
                continue
            sd = StaticToolDef(name=node.name, file=filepath, line=node.lineno)
            if isinstance(dec, ast.Call):
                for kw in dec.keywords:
                    if kw.arg == "returns":
                        sd.returns = ast.unparse(kw.value)
                        sd.return_labels = _hint_from_expr(sd.returns, symbols)
                    elif kw.arg == "accepts" and isinstance(kw.value, ast.Dict):
                        for k, v in zip(kw.value.keys, kw.value.values):
                            if isinstance(k, ast.Constant):
                                raw = ast.unparse(v)
                                sd.accepts[str(k.value)] = raw
                                sd.accept_labels[str(k.value)] = _hint_from_expr(raw, symbols)
            found.append(sd)
    return found


def discover_tools(root: str | Path) -> list[StaticToolDef]:
    root = Path(root)
    found: list[StaticToolDef] = []
    for py in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(py.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        symbols = _module_label_symbols(tree)
        found.extend(_discover_tools_in_tree(tree, str(py), symbols))
    return found


def _is_tool_decorator(dec: ast.expr) -> bool:
    if isinstance(dec, ast.Call):
        dec = dec.func
    if isinstance(dec, ast.Name):
        return dec.id == "tool"
    if isinstance(dec, ast.Attribute):
        return dec.attr == "tool"
    return False


# ---------------------------------------------------------------------------
# Flow analysis
# ---------------------------------------------------------------------------


@dataclass
class StaticFlow:
    """A discovered intra-procedural tool→tool flow."""

    source_tool: str
    source_labels: list[LabelHint]
    sink_tool: str
    sink_arg: str | None  # the keyword name, or "argN" for positional
    via: list[str]  # chain of intermediate locals (audit trail)
    file: str
    line: int

    def label_names(self) -> list[str]:
        return [h.name for h in self.source_labels]


@dataclass
class StaticViolation:
    flow: StaticFlow
    rule_id: str
    rule_text: str
    message: str
    level: str = "error"  # "error" | "warning" | "note"
    policy_line: int = 0


@dataclass
class StaticAnalysisResult:
    tools: list[StaticToolDef]
    flows: list[StaticFlow]
    violations: list[StaticViolation]


def _call_name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _collect_referenced_locals(expr: ast.AST) -> list[str]:
    names: list[str] = []
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
            names.append(sub.id)
    return names


def _expr_label_sources(
    expr: ast.AST,
    var_origins: dict[str, tuple[str, list[LabelHint]]],
    tool_by_name: dict[str, StaticToolDef],
    wrappers: "dict[str, str] | None" = None,
) -> list[tuple[str, list[LabelHint]]]:
    """Return list of (source_tool, labels) contributing to expr.

    Handles direct calls, references to already-tainted locals, binary
    string concatenation, f-string interpolation, and ``.format()``.
    """
    sources: list[tuple[str, list[LabelHint]]] = []

    if isinstance(expr, ast.Call):
        callee = _call_name(expr.func)
        if callee in tool_by_name:
            t = tool_by_name[callee]
            sources.append((callee, list(t.return_labels)))
        elif callee and wrappers:
            resolved = resolve_trivial_wrapper(callee, wrappers)
            if resolved is not None and resolved in tool_by_name:
                t = tool_by_name[resolved]
                sources.append((resolved, list(t.return_labels)))
        # ``something.format(x, y=z)`` propagates from receiver and args
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
            sources.extend(
                _expr_label_sources(expr.func.value, var_origins, tool_by_name, wrappers)
            )
            for a in expr.args:
                sources.extend(_expr_label_sources(a, var_origins, tool_by_name, wrappers))
            for kw in expr.keywords:
                sources.extend(_expr_label_sources(kw.value, var_origins, tool_by_name, wrappers))
        # ``str.join(items)``
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "join":
            for a in expr.args:
                sources.extend(_expr_label_sources(a, var_origins, tool_by_name, wrappers))
        return sources

    if isinstance(expr, ast.Name):
        origin = var_origins.get(expr.id)
        if origin is not None:
            sources.append(origin)
        return sources

    if isinstance(expr, ast.JoinedStr):
        for v in expr.values:
            if isinstance(v, ast.FormattedValue):
                sources.extend(_expr_label_sources(v.value, var_origins, tool_by_name, wrappers))
        return sources

    if isinstance(expr, ast.BinOp):
        sources.extend(_expr_label_sources(expr.left, var_origins, tool_by_name, wrappers))
        sources.extend(_expr_label_sources(expr.right, var_origins, tool_by_name, wrappers))
        return sources

    if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
        for elt in expr.elts:
            sources.extend(_expr_label_sources(elt, var_origins, tool_by_name, wrappers))
        return sources

    if isinstance(expr, ast.Dict):
        for v in expr.values:
            if v is not None:
                sources.extend(_expr_label_sources(v, var_origins, tool_by_name, wrappers))
        return sources

    if isinstance(expr, ast.Subscript):
        return _expr_label_sources(expr.value, var_origins, tool_by_name, wrappers)

    if isinstance(expr, ast.Attribute):
        return _expr_label_sources(expr.value, var_origins, tool_by_name, wrappers)

    return sources


def _walk_function_for_flows(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    tool_by_name: dict[str, StaticToolDef],
    file: str,
    wrappers: "dict[str, str] | None" = None,
) -> list[StaticFlow]:
    """Linear (statement-order) scan of function body."""
    var_origins: dict[str, tuple[str, list[LabelHint]]] = {}
    flows: list[StaticFlow] = []

    for stmt in ast.walk(func):
        if isinstance(stmt, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            value = getattr(stmt, "value", None)
            if value is None:
                continue
            srcs = _expr_label_sources(value, var_origins, tool_by_name, wrappers)
            if not srcs:
                continue
            # union all contributing labels under the first source name
            primary_src = srcs[0][0]
            merged: list[LabelHint] = []
            for _, hints in srcs:
                for h in hints:
                    if not any(existing.name == h.name for existing in merged):
                        merged.append(h)
            targets: list[ast.expr]
            if isinstance(stmt, ast.Assign):
                targets = list(stmt.targets)
            else:
                targets = [stmt.target]
            for tgt in targets:
                if isinstance(tgt, ast.Name):
                    var_origins[tgt.id] = (primary_src, merged)

        if isinstance(stmt, ast.Call):
            callee = _call_name(stmt.func)
            if callee is None:
                continue
            # Direct tool call or wrapper resolved to a tool.
            sink = tool_by_name.get(callee)
            if sink is None and wrappers:
                resolved = resolve_trivial_wrapper(callee, wrappers)
                if resolved is not None:
                    sink = tool_by_name.get(resolved)
            if sink is None:
                continue
            for idx, arg in enumerate(stmt.args):
                _record_arg_flow(
                    flows, arg, f"arg{idx}", sink, var_origins, tool_by_name, file, stmt.lineno, wrappers
                )
            for kw in stmt.keywords:
                if kw.arg is None:
                    continue
                _record_arg_flow(
                    flows, kw.value, kw.arg, sink, var_origins, tool_by_name, file, stmt.lineno, wrappers
                )

    return flows


def _record_arg_flow(
    flows: list[StaticFlow],
    arg_expr: ast.AST,
    arg_name: str,
    sink: StaticToolDef,
    var_origins: dict[str, tuple[str, list[LabelHint]]],
    tool_by_name: dict[str, StaticToolDef],
    file: str,
    line: int,
    wrappers: "dict[str, str] | None" = None,
) -> None:
    srcs = _expr_label_sources(arg_expr, var_origins, tool_by_name, wrappers)
    if not srcs:
        return
    referenced = _collect_referenced_locals(arg_expr) if not isinstance(arg_expr, ast.Call) else []
    for source_tool, hints in srcs:
        if not hints:
            continue
        flows.append(
            StaticFlow(
                source_tool=source_tool,
                source_labels=hints,
                sink_tool=sink.name,
                sink_arg=arg_name,
                via=[v for v in referenced if v in var_origins],
                file=file,
                line=line,
            )
        )


def analyse_flows(
    root: str | Path,
    *,
    policy: Policy | None = None,
    cache: "str | Path | StaticCache | None" = None,
) -> StaticAnalysisResult:
    """Discover @tool defs, intra-procedural flows, and policy violations.

    Parameters
    ----------
    root:
        Root directory to scan for ``*.py`` files.
    policy:
        Optional :class:`Policy` to evaluate against discovered flows.
    cache:
        Optional on-disk cache.  Pass a :class:`pathlib.Path`, a path
        string, or a :class:`StaticCache` instance.  When provided the
        cache is consulted before parsing each file and updated after
        the analysis completes.  A ``None`` value disables caching.
    """
    from ._cache import (
        StaticCache,
        FileCacheEntry,
        compute_tools_hash,
    )

    root = Path(root)

    if cache is None:
        # ---- Non-cached path (original behaviour) ----
        tools = discover_tools(root)
        tool_by_name = {t.name: t for t in tools}
        wrappers = find_trivial_wrappers(root)
        flows: list[StaticFlow] = []
        for py in sorted(root.rglob("*.py")):
            try:
                tree = ast.parse(py.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    flows.extend(_walk_function_for_flows(node, tool_by_name, str(py), wrappers))
    else:
        # ---- Cached path ----
        if not isinstance(cache, StaticCache):
            cache = StaticCache(cache)
        state = cache.load()

        # Phase 1 — tool discovery.  Skip ast.parse for content-hash hits.
        all_tools: list[StaticToolDef] = []
        parsed_trees: dict[str, ast.AST] = {}
        file_hashes: dict[str, str] = {}

        for py in sorted(root.rglob("*.py")):
            try:
                raw = py.read_bytes()
            except OSError:
                continue
            content_hash = hashlib.sha256(raw).hexdigest()
            file_hashes[str(py)] = content_hash

            entry = state.files.get(str(py))
            if entry is not None and entry.content_hash == content_hash:
                # Content unchanged — reuse cached tool defs.
                all_tools.extend(entry.tools)
            else:
                # Content changed (or first run) — must parse.
                try:
                    text = raw.decode("utf-8", errors="replace")
                    tree = ast.parse(text)
                except (SyntaxError, UnicodeDecodeError):
                    continue
                parsed_trees[str(py)] = tree
                symbols = _module_label_symbols(tree)
                file_tools = _discover_tools_in_tree(tree, str(py), symbols)
                all_tools.extend(file_tools)
                state.files[str(py)] = FileCacheEntry(
                    content_hash=content_hash,
                    tools=file_tools,
                    wrappers={},
                    flows=[],
                )

        # Phase 2 — check whether the global tool table is stable.
        new_tools_hash = compute_tools_hash(all_tools)
        cache_tools_valid = new_tools_hash == state.tools_hash
        tools = all_tools
        tool_by_name = {t.name: t for t in tools}
        wrappers = find_trivial_wrappers(root)

        # Phase 3 — flow analysis.  Reuse cached flows when the tool
        # table is unchanged; otherwise re-walk (but skip re-parse when
        # the file's AST was already produced in phase 1).
        flows = []
        for py in sorted(root.rglob("*.py")):
            py_str = str(py)
            if py_str not in file_hashes:
                continue

            entry = state.files.get(py_str)

            if cache_tools_valid and entry is not None:
                # Tool table stable → reuse cached flows (even if empty).
                flows.extend(entry.flows)
                continue

            # Need to walk flows for this file.
            if py_str in parsed_trees:
                file_tree: ast.AST = parsed_trees[py_str]
            else:
                # tools_hash changed but content was a cache hit; we must
                # re-parse to re-walk flows.
                try:
                    raw = Path(py_str).read_bytes()
                    text = raw.decode("utf-8", errors="replace")
                    file_tree = ast.parse(text)
                except (SyntaxError, UnicodeDecodeError):
                    continue

            file_flows: list[StaticFlow] = []
            for node in ast.walk(file_tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    file_flows.extend(
                        _walk_function_for_flows(node, tool_by_name, py_str, wrappers)
                    )
            flows.extend(file_flows)

            # Update the cache entry with the fresh flows.
            if entry is not None:
                entry.flows = file_flows

        # Persist the updated state.
        state.tools_hash = new_tools_hash
        cache.save(state)

    violations: list[StaticViolation] = []
    if policy is not None:
        violations = _evaluate_policy(flows, tool_by_name, policy)

    return StaticAnalysisResult(tools=tools, flows=flows, violations=violations)


def _evaluate_policy(
    flows: list[StaticFlow],
    tool_by_name: dict[str, StaticToolDef],
    policy: Policy,
) -> list[StaticViolation]:
    """Match each static flow against policy rules.

    Reuses :class:`Policy.evaluate_flow` by constructing a transient
    :class:`LabelSet` from the flow's :class:`LabelHint`s.
    """
    from ..labels import Label, LabelSet

    out: list[StaticViolation] = []
    for flow in flows:
        labels = LabelSet({
            Label(
                name=h.name,
                level=h.attrs.get("level", "internal"),
                attrs=tuple(sorted(h.attrs.items())),
            )
            for h in flow.source_labels
        })
        # Forbid/allow policy rules on the sink tool
        decisions = policy.evaluate_flow(
            labels,
            kind="tool",
            name=flow.sink_tool,
            ctx={"tool": {"name": flow.sink_tool}},
        )
        from ..policy import Decision
        forbid_seen = False
        for rule, dec in decisions:
            if dec == Decision.ALLOW:
                forbid_seen = False
                break
            if dec == Decision.FORBID:
                forbid_seen = True
                out.append(
                    StaticViolation(
                        flow=flow,
                        rule_id="FW0010",
                        rule_text=str(rule),
                        message=(
                            f"Forbidden flow: {flow.source_tool} -> {flow.sink_tool}"
                            f" (arg={flow.sink_arg}, labels=[{','.join(flow.label_names())}])"
                            f"  blocked by `{rule}` (policy.fw:{rule.line})"
                        ),
                        policy_line=rule.line,
                    )
                )

        # ``accepts=`` enforcement: if the sink declared accepted
        # labels for this arg and the flowing labels exceed them, that
        # is a static violation independently of the policy file.
        sink_def = tool_by_name.get(flow.sink_tool)
        if sink_def and flow.sink_arg in sink_def.accept_labels:
            allowed = {h.name for h in sink_def.accept_labels[flow.sink_arg]}
            actual = set(flow.label_names())
            extra = actual - allowed
            if extra and not forbid_seen:
                out.append(
                    StaticViolation(
                        flow=flow,
                        rule_id="FW0011",
                        rule_text=f"@tool({flow.sink_tool}) accepts={sorted(allowed)}",
                        message=(
                            f"Label(s) [{','.join(sorted(extra))}] flow into"
                            f" {flow.sink_tool}({flow.sink_arg}=...) which only"
                            f" accepts [{','.join(sorted(allowed))}]"
                        ),
                        level="error",
                    )
                )
    return out


# ---------------------------------------------------------------------------
# SARIF emission
# ---------------------------------------------------------------------------


_SARIF_LEVELS = {"error", "warning", "note", "none"}


def to_sarif(result: StaticAnalysisResult) -> dict:
    """Emit a SARIF 2.1.0 report including discovered tools AND
    flow-violation results.
    """
    rules = [
        {
            "id": "FW0001",
            "name": "ToolDiscovered",
            "shortDescription": {"text": "@tool callable discovered"},
            "defaultConfiguration": {"level": "note"},
        },
        {
            "id": "FW0010",
            "name": "ForbiddenFlow",
            "shortDescription": {"text": "Forbidden cross-tool dataflow"},
            "fullDescription": {
                "text": (
                    "A labelled value produced by a @tool flows into a sink "
                    "@tool that the active policy forbids."
                )
            },
            "defaultConfiguration": {"level": "error"},
            "helpUri": "https://github.com/halleyyoung/flowwarden#policy",
        },
        {
            "id": "FW0011",
            "name": "ExceedsAcceptedLabel",
            "shortDescription": {"text": "Flow exceeds tool's accepts= annotation"},
            "defaultConfiguration": {"level": "error"},
        },
    ]

    results: list[dict] = []
    for t in result.tools:
        results.append(
            {
                "ruleId": "FW0001",
                "level": "note",
                "message": {
                    "text": (
                        f"Discovered @tool callable {t.name!r} "
                        f"(returns={t.returns}, accepts={t.accepts})"
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": t.file},
                            "region": {"startLine": t.line},
                        }
                    }
                ],
            }
        )
    for v in result.violations:
        lvl = v.level if v.level in _SARIF_LEVELS else "error"
        results.append(
            {
                "ruleId": v.rule_id,
                "level": lvl,
                "message": {"text": v.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": v.flow.file},
                            "region": {"startLine": v.flow.line},
                        }
                    }
                ],
                "properties": {
                    "source_tool": v.flow.source_tool,
                    "sink_tool": v.flow.sink_tool,
                    "sink_arg": v.flow.sink_arg,
                    "labels": v.flow.label_names(),
                    "policy_line": v.policy_line,
                },
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "flowwarden",
                        "informationUri": "https://github.com/halleyyoung/flowwarden",
                        "version": "0.0.1",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }


__all__ = [
    "LabelHint",
    "StaticToolDef",
    "StaticFlow",
    "StaticViolation",
    "StaticAnalysisResult",
    "StaticCache",
    "discover_tools",
    "analyse_flows",
    "to_sarif",
    "build_call_graph",
    "CallSite",
    "ToolCallGraph",
    "find_trivial_wrappers",
    "resolve_trivial_wrapper",
    "to_json_report",
    "load_static_report_schema",
    "STATIC_REPORT_SCHEMA_VERSION",
]


STATIC_REPORT_SCHEMA_VERSION: str = "1.0"

_SCHEMA_DIR = Path(__file__).parent / "schemas"


def load_static_report_schema() -> dict:
    """Return the JSON Schema for the v1 static-analysis report format."""
    import json as _json
    schema_path = _SCHEMA_DIR / "static-report-v1.schema.json"
    return _json.loads(schema_path.read_text(encoding="utf-8"))


def to_json_report(
    result: StaticAnalysisResult,
    root: "str | Path | None" = None,
    *,
    policy_path: "str | None" = None,
    policy_bytes: "bytes | None" = None,
) -> dict:
    """Emit a v1 JSON report dict from a :class:`StaticAnalysisResult`.

    If ``policy_path`` and ``policy_bytes`` are supplied the report records
    the policy file metadata including its SHA-256 digest.
    """
    import flowwarden as _fw

    root_str = str(root) if root else ""

    def _hint_to_dict(h: LabelHint) -> dict:
        return {"name": h.name, "raw": h.raw, "attrs": dict(h.attrs)}

    tools = []
    for t in result.tools:
        tools.append({
            "name": t.name,
            "file": t.file,
            "line": t.line,
            "returns": t.returns,
            "accepts": dict(t.accepts),
            "return_labels": [_hint_to_dict(h) for h in t.return_labels],
            "accept_labels": {
                k: [_hint_to_dict(h) for h in v]
                for k, v in t.accept_labels.items()
            },
        })

    flows = []
    for f in result.flows:
        flows.append({
            "source_tool": f.source_tool,
            "sink_tool": f.sink_tool,
            "sink_arg": f.sink_arg,
            "labels": [h.name for h in f.source_labels],
            "via": list(f.via),
            "file": f.file,
            "line": f.line,
        })

    violations = []
    for v in result.violations:
        violations.append({
            "rule_id": v.rule_id,
            "level": v.level,
            "message": v.message,
            "rule": v.rule_text,
            "policy_line": v.policy_line,
            "file": v.flow.file,
            "line": v.flow.line,
            "source_tool": v.flow.source_tool,
            "sink_tool": v.flow.sink_tool,
            "sink_arg": v.flow.sink_arg,
            "labels": [h.name for h in v.flow.source_labels],
        })

    error_count = sum(1 for v in violations if v["level"] == "error")
    warning_count = sum(1 for v in violations if v["level"] == "warning")

    policy: "dict | None" = None
    if policy_path is not None:
        policy = {"path": str(policy_path)}
        if policy_bytes is not None:
            import hashlib as _hashlib
            policy["sha256"] = _hashlib.sha256(policy_bytes).hexdigest()

    return {
        "schema_version": STATIC_REPORT_SCHEMA_VERSION,
        "flowwarden_version": getattr(_fw, "__version__", "unknown"),
        "root": root_str if root_str else "",
        "policy": policy,
        "tools": tools,
        "flows": flows,
        "violations": violations,
        "summary": {
            "tool_count": len(tools),
            "flow_count": len(flows),
            "violation_count": len(violations),
            "error_count": error_count,
            "warning_count": warning_count,
        },
    }


# ---------------------------------------------------------------------------
# Call graph
# ---------------------------------------------------------------------------

from dataclasses import dataclass as _dc, field as _field
from typing import Iterator as _Iterator


@_dc
class CallSite:
    """A single call edge in the static call graph."""

    caller: str
    callee: str
    line: int = 0
    file: str = ""
    callee_is_tool: bool = False
    resolves_to: "str | None" = None

    def to_dict(self) -> dict:
        d = {
            "caller": self.caller,
            "callee": self.callee,
            "line": self.line,
            "file": self.file,
            "callee_is_tool": self.callee_is_tool,
            "resolves_to": self.resolves_to,
        }
        # resolves_to_tool is True when resolves_to names a known tool.
        # We can't know the tools set here, so we leave it as None by default
        # and let ToolCallGraph.to_dict() fill it in.
        d["resolves_to_tool"] = None
        return d


class ToolCallGraph:
    """Static call graph for an analysed codebase."""

    def __init__(
        self,
        edges: "list[CallSite]",
        tools: "dict[str, StaticToolDef]",
    ) -> None:
        self.edges: list[CallSite] = edges
        self.tools: dict[str, StaticToolDef] = tools

    def callees_of(self, caller: str) -> "list[CallSite]":
        """Return all call-sites where *caller* is the calling function."""
        return [e for e in self.edges if e.caller == caller]

    def callers_of(self, callee: str) -> "list[CallSite]":
        """Return all call-sites where *callee* is the called function."""
        return [e for e in self.edges if e.callee == callee]

    def tool_callees_of(self, caller: str) -> "list[CallSite]":
        """Return direct tool-call sites from *caller*."""
        return [e for e in self.callees_of(caller) if e.callee_is_tool]

    def reaches(self, caller: str, target: str) -> bool:
        """Return True if *caller* transitively calls *target*."""
        visited: set[str] = set()
        queue = [caller]
        while queue:
            fn = queue.pop()
            if fn in visited:
                continue
            visited.add(fn)
            for site in self.callees_of(fn):
                if site.callee == target:
                    return True
                queue.append(site.callee)
        return False

    def to_dict(self) -> dict:
        return {
            "tools": {name: {"name": name, "file": t.file, "line": t.line}
                      for name, t in self.tools.items()},
            "edges": [
                {**e.to_dict(), "resolves_to_tool": (
                    e.resolves_to in self.tools if e.resolves_to else False
                )}
                for e in self.edges
            ],
        }


def build_call_graph(root: "str | Path") -> ToolCallGraph:
    """Walk all ``*.py`` files under *root* and build a static call graph.

    Returns a :class:`ToolCallGraph` with one :class:`CallSite` per
    call expression found. Tools decorated with ``@flowwarden.tool``
    (in any import style) are flagged as tools in the graph.
    """
    import ast as _ast

    root = Path(root)
    # First, discover tools.
    tools: dict[str, StaticToolDef] = {}
    for tool_def in discover_tools(root):
        tools[tool_def.name] = tool_def

    # Discover trivial wrappers.
    wrappers = find_trivial_wrappers(root)

    edges: list[CallSite] = []

    def _qual_name(parts: list[str]) -> str:
        return ".".join(parts) if parts else "<module>"

    def _walk_body(
        stmts: list[_ast.stmt],
        scope: list[str],
        file: str,
        tools_set: set[str],
    ) -> None:
        for node in stmts:
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                new_scope = scope + [node.name]
                _walk_body(node.body, new_scope, file, tools_set)
            elif isinstance(node, _ast.ClassDef):
                new_scope = scope + [node.name]
                _walk_body(node.body, new_scope, file, tools_set)
            else:
                for subnode in _ast.walk(node):
                    if isinstance(subnode, _ast.Call):
                        callee_name: str | None = None
                        func = subnode.func
                        if isinstance(func, _ast.Name):
                            callee_name = func.id
                        elif isinstance(func, _ast.Attribute):
                            callee_name = func.attr
                        if callee_name and callee_name != "tool":
                            caller = _qual_name(scope)
                            resolved = resolve_trivial_wrapper(callee_name, wrappers)
                            edges.append(CallSite(
                                caller=caller,
                                callee=callee_name,
                                line=getattr(subnode, "lineno", 0),
                                file=file,
                                callee_is_tool=(
                                    callee_name in tools_set
                                    or (resolved is not None and resolved in tools_set)
                                ),
                                resolves_to=resolved,
                            ))

    tools_set = set(tools)
    for py_file in sorted(root.rglob("*.py")):
        try:
            tree = _ast.parse(py_file.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        rel = str(py_file)
        _walk_body(tree.body, [], rel, tools_set)

    return ToolCallGraph(edges=edges, tools=tools)


def find_trivial_wrappers(root: "str | Path") -> dict[str, str]:
    """Find trivial passthrough functions in all ``*.py`` under *root*.

    A "trivial wrapper" is a function with exactly one return statement
    (optionally preceded by a docstring) that passes all parameters
    through to a single callee.  Returns a ``{wrapper_name: callee_name}``
    mapping.  Self-recursive functions are excluded.
    """
    import ast as _ast

    root = Path(root)
    result: dict[str, str] = {}

    for py_file in sorted(root.rglob("*.py")):
        try:
            tree = _ast.parse(py_file.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue

        for node in _ast.walk(tree):
            if not isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                continue
            callee = _get_trivial_callee(node)
            # Exclude self-recursive: callee is the same function name
            if callee and callee != node.name:
                result[node.name] = callee

    return result


def _get_trivial_callee(fn: "ast.FunctionDef | ast.AsyncFunctionDef") -> "str | None":
    """If *fn* is a trivial wrapper, return the callee name; else None."""
    import ast as _ast

    stmts = fn.body
    # Allow a leading docstring.
    if (
        stmts
        and isinstance(stmts[0], _ast.Expr)
        and isinstance(stmts[0].value, _ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]

    if len(stmts) != 1:
        return None
    stmt = stmts[0]
    if not isinstance(stmt, _ast.Return):
        return None
    if not isinstance(stmt.value, _ast.Call):
        return None

    call = stmt.value
    # Callee name
    func = call.func
    if isinstance(func, _ast.Name):
        callee = func.id
    elif isinstance(func, _ast.Attribute):
        callee = func.attr
    else:
        return None

    # Gather formal parameter names.
    params: set[str] = set()
    for arg in fn.args.args + fn.args.posonlyargs + fn.args.kwonlyargs:
        params.add(arg.arg)
    if fn.args.vararg:
        params.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        params.add(fn.args.kwarg.arg)

    # Gather arguments passed to callee.
    passed: set[str] = set()
    has_starargs = False
    has_kwargs = False
    for arg in call.args:
        if isinstance(arg, _ast.Starred):
            if isinstance(arg.value, _ast.Name):
                passed.add(arg.value.id)
            has_starargs = True
        elif isinstance(arg, _ast.Name):
            passed.add(arg.id)
        else:
            return None  # literal or expression — not a pure passthrough
    for kw in call.keywords:
        if kw.arg is None:
            # **kwargs unpacking
            if isinstance(kw.value, _ast.Name):
                passed.add(kw.value.id)
            has_kwargs = True
        elif isinstance(kw.value, _ast.Name):
            passed.add(kw.value.id)
        else:
            return None  # literal value — not a pure passthrough

    # All passed names must be a subset of the declared parameters.
    if not passed.issubset(params):
        return None
    # All parameters must be forwarded.
    if passed != params:
        return None

    return callee


def resolve_trivial_wrapper(
    name: str,
    wrappers: "dict[str, str]",
    *,
    max_depth: int = 20,
) -> "str | None":
    """Transitively resolve *name* through the *wrappers* map.

    Returns the terminal non-wrapper callee, or ``None`` if *name* is
    not a wrapper or if a cycle is detected.
    """
    if name not in wrappers:
        return None
    seen: set[str] = set()
    current = name
    for _ in range(max_depth):
        seen.add(current)
        nxt = wrappers.get(current)
        if nxt is None:
            return current
        if nxt in seen:
            return None  # cycle
        current = nxt
    return None  # exceeded max depth — treat as cycle


def _get_static_cache_class():
    from ._cache import StaticCache
    return StaticCache


# Re-export StaticCache at the package level so ``from flowwarden.static
# import StaticCache`` works without an extra submodule import.
def __getattr__(name: str):  # noqa: N807
    if name == "StaticCache":
        from ._cache import StaticCache
        return StaticCache
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
