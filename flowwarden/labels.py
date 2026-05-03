"""Label model and lattice.

A Label is a named taint tag with optional level and arbitrary
attributes (role, tenant, …). LabelSet is an immutable frozenset
that supports lattice meet/join and the predicate matching used by
the policy DSL.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping


_LEVELS = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
    "secret": 4,
}


@dataclass(frozen=True)
class Label:
    """A taint tag.

    name:   short identifier (``pii``, ``secret``, ``external``)
    level:  optional confidentiality level (``public`` < ``internal`` <
            ``confidential`` < ``restricted`` < ``secret``).
    role:   optional role marker (``sink``, ``source``).
    attrs:  arbitrary key→value attributes (``tenant=acme``).
    """

    name: str
    level: str = "internal"
    role: str | None = None
    attrs: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.level not in _LEVELS:
            raise ValueError(
                f"Label level must be one of {sorted(_LEVELS)}, got {self.level!r}"
            )

    @classmethod
    def from_str(cls, spec: str) -> "Label":
        """Parse a compact spec like ``pii`` or ``tenant=acme``."""
        spec = spec.strip()
        if "=" in spec:
            name, value = spec.split("=", 1)
            return cls(name=name.strip(), attrs=((name.strip(), value.strip()),))
        return cls(name=spec)

    def matches(self, pattern: "Label | str") -> bool:
        """Pattern match — the predicate used by the policy evaluator.

        A pattern matches if names are equal AND every attribute in
        the pattern is also present (with the same value) on self.
        Wildcard ``*`` in the name matches any name.
        """
        pat = pattern if isinstance(pattern, Label) else Label.from_str(pattern)
        if pat.name != "*" and pat.name != self.name:
            return False
        own = dict(self.attrs)
        for k, v in pat.attrs:
            if own.get(k) != v:
                return False
        return True

    @property
    def level_value(self) -> int:
        return _LEVELS[self.level]

    def __str__(self) -> str:
        if self.attrs:
            attr = ",".join(f"{k}={v}" for k, v in self.attrs)
            return f"{self.name}[{attr}]"
        return self.name


class LabelSet(frozenset):
    """Immutable set of Labels with lattice operations."""

    def __new__(cls, items: Iterable[Label] = ()) -> "LabelSet":
        return super().__new__(cls, items)

    def join(self, other: "LabelSet | Iterable[Label]") -> "LabelSet":
        return LabelSet(set(self) | set(other))

    def meet(self, other: "LabelSet | Iterable[Label]") -> "LabelSet":
        return LabelSet(set(self) & set(other))

    def names(self) -> set[str]:
        return {l.name for l in self}

    def matches_any(self, pattern: "Label | str") -> bool:
        return any(l.matches(pattern) for l in self)

    def __or__(self, other):  # type: ignore[override]
        return self.join(other)

    def __repr__(self) -> str:
        return "LabelSet({" + ", ".join(str(l) for l in sorted(self, key=str)) + "})"


@dataclass
class Lattice:
    """The label lattice.

    Stores the registered labels and a partial order via ``level``.
    ``flows_to(a, b)`` returns True if information labelled ``a`` is
    permitted by the lattice to flow into a context expecting at most
    label ``b`` — i.e. ``a.level <= b.level``.
    """

    labels: dict[str, Label] = field(default_factory=dict)

    def register(self, label: Label) -> Label:
        existing = self.labels.get(label.name)
        if existing is not None and existing != label:
            raise ValueError(
                f"Label {label.name} already registered as {existing!s} "
                f"(level={existing.level}); cannot redefine to {label!s} (level={label.level})"
            )
        self.labels[label.name] = label
        return label

    def flows_to(self, src: Label, dst: Label) -> bool:
        return src.level_value <= dst.level_value

    def least_upper_bound(self, labels: Iterable[Label]) -> Label | None:
        labels = list(labels)
        if not labels:
            return None
        return max(labels, key=lambda l: (l.level_value, l.name))

    def __contains__(self, name: object) -> bool:
        """Convenience: name-in-lattice checks for a registered label name."""
        return isinstance(name, str) and name in self.labels
