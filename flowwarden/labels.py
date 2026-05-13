"""Label model and lattice.

A Label is a named taint tag with optional level and arbitrary
attributes (role, tenant, …). LabelSet is an immutable frozenset
that supports lattice meet/join and the predicate matching used by
the policy DSL.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .errors import InvalidLabelName, LabelError, FlowwardenError  # noqa: F401


_LEVELS = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
    "secret": 4,
}

#: Total order of confidentiality levels, lowest to highest.
LEVEL_ORDER: list[str] = ["public", "internal", "confidential", "restricted", "secret"]


def level_rank(level: str) -> int:
    """Return the integer rank for a level name (0 = least restrictive).

    Raises ``ValueError`` for unknown level strings.
    """
    try:
        return _LEVELS[level]
    except KeyError:
        raise ValueError(
            f"Unknown level {level!r}; valid levels are {LEVEL_ORDER}"
        ) from None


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
        if not self.name or not self.name.strip():
            raise InvalidLabelName(self.name)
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

    def level_lt(self, other: "Label") -> bool:
        """Return True iff self is strictly less restrictive than other."""
        return self.level_value < other.level_value

    def level_le(self, other: "Label") -> bool:
        """Return True iff self is at most as restrictive as other."""
        return self.level_value <= other.level_value

    def _sort_key(self) -> tuple[int, str, str, str]:
        return (self.level_value, self.name, self.role or "", str(self.attrs))

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Label):
            return NotImplemented  # type: ignore[return-value]
        return self._sort_key() < other._sort_key()

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Label):
            return NotImplemented  # type: ignore[return-value]
        return self._sort_key() <= other._sort_key()

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Label):
            return NotImplemented  # type: ignore[return-value]
        return self._sort_key() > other._sort_key()

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Label):
            return NotImplemented  # type: ignore[return-value]
        return self._sort_key() >= other._sort_key()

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

    def join(self, a: Label, b: Label) -> Label:
        """Least upper bound of two labels (the more restrictive one)."""
        return max([a, b], key=lambda l: (l.level_value, l.name, l.role or "", str(l.attrs)))

    def meet(self, a: Label, b: Label) -> Label:
        """Greatest lower bound of two labels (the less restrictive one)."""
        return min([a, b], key=lambda l: (l.level_value, l.name, l.role or "", str(l.attrs)))

    def least_upper_bound(self, labels: Iterable[Label]) -> Label | None:
        labels = list(labels)
        if not labels:
            return None
        return max(labels, key=lambda l: (l.level_value, l.name))

    def greatest_lower_bound(self, labels: Iterable[Label]) -> Label | None:
        """Return the label with the lowest level_value (greatest lower bound)."""
        lst = list(labels)
        if not lst:
            return None
        return min(lst, key=lambda l: (l.level_value, l.name))

    def __contains__(self, name: object) -> bool:
        """Convenience: name-in-lattice checks for a registered label name."""
        return isinstance(name, str) and name in self.labels
