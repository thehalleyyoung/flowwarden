"""Tests for the flowwarden RFC process structure.

Validates that every RFC file in rfcs/ has well-formed front matter,
that numbers are unique and match filenames, and that the template and
README are present.  Parses front matter with stdlib only (no PyYAML).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

RFCS_ROOT = Path(__file__).parent.parent / "rfcs"

# TOML-style front matter: lines of the form "key: value" between "---" delimiters.
_FRONT_MATTER_DELIM = re.compile(r"^---\s*$")
_KV_LINE = re.compile(r"^(\w+)\s*:\s*(.+?)\s*$")

VALID_STATUSES = frozenset({"Draft", "Review", "Accepted", "Rejected", "Withdrawn"})
REAL_RFC_PATTERN = re.compile(r"^(\d{4})-[\w-]+\.md$")


def _parse_front_matter(path: Path) -> dict[str, str]:
    """Return the key→value mapping from the TOML-like front matter block."""
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines or not _FRONT_MATTER_DELIM.match(lines[0]):
        return {}
    result: dict[str, str] = {}
    for line in lines[1:]:
        if _FRONT_MATTER_DELIM.match(line):
            break
        m = _KV_LINE.match(line)
        if m:
            result[m.group(1)] = m.group(2)
    return result


def _real_rfcs() -> list[Path]:
    """Return all RFC files that are NOT the template (0000-template.md)."""
    return sorted(
        p
        for p in RFCS_ROOT.glob("*.md")
        if REAL_RFC_PATTERN.match(p.name) and p.name != "0000-template.md"
    )


# ---------------------------------------------------------------------------
# Infrastructure checks
# ---------------------------------------------------------------------------

def test_rfcs_directory_exists() -> None:
    assert RFCS_ROOT.is_dir(), f"rfcs/ directory not found at {RFCS_ROOT}"


def test_readme_exists() -> None:
    readme = RFCS_ROOT / "README.md"
    assert readme.is_file(), "rfcs/README.md is missing"


def test_template_exists() -> None:
    template = RFCS_ROOT / "0000-template.md"
    assert template.is_file(), "rfcs/0000-template.md is missing"


def test_readme_mentions_breaking_change_rule() -> None:
    readme = RFCS_ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    assert "breaking" in text.lower(), (
        "rfcs/README.md must document the 'one RFC per breaking spec change' rule"
    )


# ---------------------------------------------------------------------------
# Template front matter
# ---------------------------------------------------------------------------

def test_template_has_valid_front_matter() -> None:
    template = RFCS_ROOT / "0000-template.md"
    fm = _parse_front_matter(template)
    assert fm.get("number") == "0000", "template must have number: 0000"
    assert "title" in fm, "template must have a title field"
    assert "status" in fm, "template must have a status field"
    assert "spec_version" in fm, "template must have a spec_version field"
    assert "breaking_change" in fm, "template must have a breaking_change field"


# ---------------------------------------------------------------------------
# Parametrised tests over every real RFC
# ---------------------------------------------------------------------------

@pytest.fixture(params=_real_rfcs(), ids=lambda p: p.name)
def rfc_path(request: pytest.FixtureRequest) -> Path:
    return request.param  # type: ignore[return-value]


def test_rfc_filename_pattern(rfc_path: Path) -> None:
    assert REAL_RFC_PATTERN.match(rfc_path.name), (
        f"{rfc_path.name}: filename must match NNNN-slug.md"
    )


def test_rfc_has_required_front_matter_fields(rfc_path: Path) -> None:
    fm = _parse_front_matter(rfc_path)
    for field in ("number", "title", "status", "spec_version", "breaking_change"):
        assert field in fm, f"{rfc_path.name}: missing front matter field '{field}'"


def test_rfc_number_matches_filename(rfc_path: Path) -> None:
    fm = _parse_front_matter(rfc_path)
    filename_number = rfc_path.name[:4]
    assert fm.get("number") == filename_number, (
        f"{rfc_path.name}: front matter number={fm.get('number')!r} "
        f"does not match filename prefix {filename_number!r}"
    )


def test_rfc_status_is_valid(rfc_path: Path) -> None:
    fm = _parse_front_matter(rfc_path)
    status = fm.get("status", "")
    assert status in VALID_STATUSES, (
        f"{rfc_path.name}: status={status!r} must be one of {sorted(VALID_STATUSES)}"
    )


def test_rfc_breaking_change_is_bool(rfc_path: Path) -> None:
    fm = _parse_front_matter(rfc_path)
    value = fm.get("breaking_change", "")
    assert value in ("true", "false"), (
        f"{rfc_path.name}: breaking_change must be 'true' or 'false', got {value!r}"
    )


def test_rfc_spec_version_matches_package(rfc_path: Path) -> None:
    """The RFC's spec_version must be a recognised FW-IFC version."""
    from flowwarden.spec import SUPPORTED_SPEC_VERSIONS, SPEC_VERSION_ALIASES

    fm = _parse_front_matter(rfc_path)
    sv = fm.get("spec_version", "")
    recognised = set(SUPPORTED_SPEC_VERSIONS) | set(SPEC_VERSION_ALIASES.keys())
    assert sv in recognised, (
        f"{rfc_path.name}: spec_version={sv!r} is not in SUPPORTED_SPEC_VERSIONS "
        f"or SPEC_VERSION_ALIASES: {sorted(recognised)}"
    )


# ---------------------------------------------------------------------------
# Global uniqueness
# ---------------------------------------------------------------------------

def test_rfc_numbers_are_unique() -> None:
    numbers: list[str] = []
    for p in _real_rfcs():
        fm = _parse_front_matter(p)
        numbers.append(fm.get("number", p.name[:4]))
    assert len(numbers) == len(set(numbers)), (
        f"Duplicate RFC numbers found: {[n for n in numbers if numbers.count(n) > 1]}"
    )


def test_all_initial_spec_surfaces_have_rfcs() -> None:
    """The seven initial spec surfaces must each be covered by an Accepted RFC."""
    accepted_titles: list[str] = []
    for p in _real_rfcs():
        fm = _parse_front_matter(p)
        if fm.get("status") == "Accepted":
            accepted_titles.append((fm.get("title") or p.name).lower())

    keywords = [
        "taxonomy",
        "lattice",
        "policy",
        "provenance",
        "attestation",
        "trace",
        "marker",
    ]
    for kw in keywords:
        assert any(kw in t for t in accepted_titles), (
            f"No Accepted RFC found covering the '{kw}' spec surface. "
            f"Accepted RFC titles: {accepted_titles}"
        )
