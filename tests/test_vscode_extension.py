"""Tests for the flowwarden VS Code extension scaffold (Step 103).

These tests validate:
  1. The extension directory structure is complete and well-formed.
  2. The TextMate grammar JSON is valid and covers all expected token scopes.
  3. The ``package.json`` manifest declares the expected contributes entries.
  4. The hover-docs table in ``extension.js`` covers all DSL keywords
     defined in the policy grammar.
  5. The lint-output parsing regex is correct for every documented output
     format variant.

All tests are offline-only (no network calls, no VS Code runtime required).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
EXT_DIR = REPO_ROOT / "vscode-flowwarden"

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def package_json() -> dict:
    return json.loads((EXT_DIR / "package.json").read_text())


@pytest.fixture(scope="module")
def tmlanguage() -> dict:
    return json.loads(
        (EXT_DIR / "syntaxes" / "flowwarden-policy.tmLanguage.json").read_text()
    )


@pytest.fixture(scope="module")
def language_config() -> dict:
    return json.loads((EXT_DIR / "language-configuration.json").read_text())


@pytest.fixture(scope="module")
def extension_js() -> str:
    return (EXT_DIR / "extension.js").read_text()


# ---------------------------------------------------------------------------
# 1. Directory structure
# ---------------------------------------------------------------------------


def test_extension_dir_exists():
    assert EXT_DIR.is_dir(), "vscode-flowwarden/ directory must exist"


@pytest.mark.parametrize("filename", [
    "package.json",
    "language-configuration.json",
    "syntaxes/flowwarden-policy.tmLanguage.json",
    "extension.js",
    "README.md",
    "CHANGELOG.md",
])
def test_required_file_exists(filename):
    assert (EXT_DIR / filename).exists(), f"{filename} must exist"


# ---------------------------------------------------------------------------
# 2. package.json manifest
# ---------------------------------------------------------------------------


def test_package_json_language_contribution(package_json):
    langs = package_json["contributes"]["languages"]
    fw_lang = next((l for l in langs if l["id"] == "flowwarden-policy"), None)
    assert fw_lang is not None, "contributes.languages must include 'flowwarden-policy'"
    assert ".fw" in fw_lang["extensions"], "language must register .fw extension"


def test_package_json_grammar_contribution(package_json):
    grammars = package_json["contributes"]["grammars"]
    fw_grammar = next(
        (g for g in grammars if g.get("language") == "flowwarden-policy"), None
    )
    assert fw_grammar is not None, "contributes.grammars must include flowwarden-policy grammar"
    assert fw_grammar["scopeName"] == "source.fw"
    assert fw_grammar["path"].endswith("flowwarden-policy.tmLanguage.json")


def test_package_json_configuration_properties(package_json):
    props = package_json["contributes"]["configuration"]["properties"]
    assert "flowwardenPolicy.lintOnSave" in props
    assert "flowwardenPolicy.executablePath" in props
    assert "flowwardenPolicy.lintArgs" in props


def test_package_json_main_points_to_extension(package_json):
    assert package_json["main"] == "./extension.js"


def test_package_json_engines_vscode(package_json):
    assert "vscode" in package_json["engines"]


def test_package_json_activation_events(package_json):
    events = package_json.get("activationEvents", [])
    assert any("flowwarden-policy" in e for e in events), (
        "activationEvents must include onLanguage:flowwarden-policy"
    )


# ---------------------------------------------------------------------------
# 3. TextMate grammar
# ---------------------------------------------------------------------------


def test_tmlanguage_scope_name(tmlanguage):
    assert tmlanguage["scopeName"] == "source.fw"


def test_tmlanguage_has_comment_pattern(tmlanguage):
    repo = tmlanguage["repository"]
    assert "comment" in repo
    comment_pattern = repo["comment"]
    # Must match # line comments
    assert "#" in comment_pattern.get("match", "")


def test_tmlanguage_comment_scope(tmlanguage):
    repo = tmlanguage["repository"]
    scope = repo["comment"].get("name", "")
    assert "comment" in scope, "comment pattern must use a comment.* scope"


def test_tmlanguage_has_flow_rule_keywords(tmlanguage):
    repo = tmlanguage["repository"]
    assert "flow-rule" in repo
    # The flow-rule entry must reference forbid/allow/redact somewhere
    flow_text = json.dumps(repo["flow-rule"])
    for kw in ("forbid", "allow", "redact"):
        assert kw in flow_text, f"flow-rule must reference '{kw}'"


def test_tmlanguage_has_string_pattern(tmlanguage):
    repo = tmlanguage["repository"]
    assert "string" in repo
    string_entry = repo["string"]
    # Must be a begin/end block (not a single match)
    assert "begin" in string_entry and "end" in string_entry


def test_tmlanguage_has_number_pattern(tmlanguage):
    repo = tmlanguage["repository"]
    assert "number" in repo
    assert "match" in repo["number"]


def test_tmlanguage_sink_call_captures_type_and_name(tmlanguage):
    repo = tmlanguage["repository"]
    assert "sink-call" in repo
    captures = repo["sink-call"].get("captures", {})
    # capture group 1 = sink type, group 3 = sink name
    assert "1" in captures and "3" in captures


def test_tmlanguage_label_call_pattern_present(tmlanguage):
    repo = tmlanguage["repository"]
    assert "label-call" in repo


def test_tmlanguage_operator_patterns(tmlanguage):
    repo = tmlanguage["repository"]
    assert "operator" in repo
    op_text = json.dumps(repo["operator"])
    # Must cover comparison operators and logical keywords
    for op in ("==", "!=", "and", "or", "not"):
        assert op in op_text, f"operator patterns must cover '{op}'"


# ---------------------------------------------------------------------------
# 4. Hover-docs coverage of DSL keywords
# ---------------------------------------------------------------------------

# All keywords from grammar/policy.lark that a user might hover over.
EXPECTED_HOVER_KEYWORDS = {
    "forbid", "allow", "redact",
    "require", "config",
    "flow_to", "where", "at", "if",
    "propagate", "to_output",
    "label", "tool", "sink", "llm_call",
    "provenance_coverage", "attestation", "signed",
    "before", "when", "preceded",
    "for", "task",
    "and", "or", "not", "in",
    "true", "false",
}


def test_hover_docs_table_exists(extension_js):
    assert "HOVER_DOCS" in extension_js, "extension.js must define a HOVER_DOCS table"


def test_hover_docs_covers_all_keywords(extension_js):
    # Extract keys from the HOVER_DOCS literal by finding quoted identifiers
    # in the block between "const HOVER_DOCS = {" and the matching closing "};".
    start = extension_js.find("const HOVER_DOCS = {")
    assert start != -1, "HOVER_DOCS not found"
    # Find all keys of the form:  word: `...`  or  "word": `...`
    key_re = re.compile(r'^\s+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_]*))\s*:', re.MULTILINE)
    keys_found = set()
    for m in key_re.finditer(extension_js, start):
        key = m.group(1) or m.group(2)
        if key:
            keys_found.add(key)

    missing = EXPECTED_HOVER_KEYWORDS - keys_found
    assert not missing, (
        f"HOVER_DOCS missing entries for: {sorted(missing)}\n"
        f"Found keys: {sorted(keys_found)}"
    )


# ---------------------------------------------------------------------------
# 5. Lint-output parsing regex (offline unit test)
# ---------------------------------------------------------------------------

# Regex copied from extension.js
_LINE_RE = re.compile(
    r"^[^\s:]+:(\d+):(\d+):\s*(error|warning|info|hint|note):\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)


@pytest.mark.parametrize("line,expected_line,expected_col,expected_sev,expected_msg", [
    (
        "policy.fw:3:5: error: Unexpected token 'flow_to'",
        3, 5, "error", "Unexpected token 'flow_to'",
    ),
    (
        "policy.fw:10:1: warning: Unused predicate 'label(debug)'",
        10, 1, "warning", "Unused predicate 'label(debug)'",
    ),
    (
        "/abs/path/to/my.fw:1:12: info: Rule shadowed by line 5",
        1, 12, "info", "Rule shadowed by line 5",
    ),
    (
        "policy.fw:99:3: hint: Consider using label(*) for a wildcard",
        99, 3, "hint", "Consider using label(*) for a wildcard",
    ),
    (
        "my_policy.fw:7:15: note: Propagate guard always true here",
        7, 15, "note", "Propagate guard always true here",
    ),
])
def test_lint_output_regex_parses(line, expected_line, expected_col, expected_sev, expected_msg):
    m = _LINE_RE.match(line)
    assert m is not None, f"Regex did not match: {line!r}"
    assert int(m.group(1)) == expected_line
    assert int(m.group(2)) == expected_col
    assert m.group(3).lower() == expected_sev
    assert m.group(4).strip() == expected_msg


def test_lint_output_regex_rejects_non_diagnostic_lines():
    non_diagnostic = [
        "# This is a comment",
        "forbid label(pii) flow_to tool(*)",
        "Checking policy.fw ...",
        "",
    ]
    for line in non_diagnostic:
        assert _LINE_RE.match(line) is None, f"Should not match: {line!r}"


# ---------------------------------------------------------------------------
# 6. Language configuration
# ---------------------------------------------------------------------------


def test_language_config_line_comment(language_config):
    assert language_config["comments"]["lineComment"] == "#"


def test_language_config_brackets(language_config):
    brackets = language_config["brackets"]
    pairs = {tuple(b) for b in brackets}
    assert ("(", ")") in pairs
    assert ("[", "]") in pairs


def test_language_config_auto_close_string(language_config):
    pairs = language_config["autoClosingPairs"]
    double_quote = next(
        (p for p in pairs if p.get("open") == '"' and p.get("close") == '"'), None
    )
    assert double_quote is not None, "autoClosingPairs must include double-quote pair"
