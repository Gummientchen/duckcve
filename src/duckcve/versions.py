"""Version ranges: parsing them from advisory sources and checking a running version against them.

Advisory sources describe affected versions in different, often hand-typed ways
(``<= 2026.8.6``, ``>= v3.7.0, <= v3.7.20``, ``3.0 - 3.3.2`` with an en dash, OSV events,
NVD cpeMatch fields).
They are all turned into an :class:`AffectedSpec`: a list of intervals, any of which makes a
version affected. Every comparison that cannot be done reliably yields ``unclear`` instead of
guessing, because a wrong ``no`` would hide a real problem.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cmp_to_key
from typing import Any, Literal

from packaging.version import InvalidVersion, Version

Op = Literal["<", "<=", ">", ">=", "==", "major"]
"""``major`` limits an interval to one or more major versions: ``"3"`` or ``"0-1"``."""
_OPS: tuple[Op, ...] = ("<=", ">=", "==", "<", ">")


class Verdict(StrEnum):
    YES = "yes"
    NO = "no"
    UNCLEAR = "unclear"


@dataclass(frozen=True)
class Interval:
    """All constraints must hold. No constraints means "every version"."""

    constraints: tuple[tuple[Op, str], ...] = ()


@dataclass
class AffectedSpec:
    intervals: list[Interval] = field(default_factory=list)
    fixed: list[str] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    """Range texts that could not be parsed. Any of them makes a "no" answer unreliable."""

    def to_json(self) -> dict[str, Any]:
        return {
            "intervals": [[list(c) for c in i.constraints] for i in self.intervals],
            "fixed": self.fixed,
            "unparsed": self.unparsed,
        }

    @classmethod
    def from_json(cls, data: dict[str, Any] | None) -> AffectedSpec:
        if not data:
            return cls()
        return cls(
            intervals=[
                Interval(tuple((op, v) for op, v in interval))
                for interval in data.get("intervals", [])
            ],
            fixed=list(data.get("fixed", [])),
            unparsed=list(data.get("unparsed", [])),
        )


# --- comparing versions -----------------------------------------------------------------------

_NUMERIC_TOKENS = re.compile(r"\d+")
_ONLY_NUMBERS_AND_SEPARATORS = re.compile(r"^[\d._\-]+$")


def _clean(version: str) -> str:
    version = version.strip()
    if version[:1] in ("v", "V") and version[1:2].isdigit():
        version = version[1:]
    # Build metadata / distro suffixes ("12.4+deb13") do not change what upstream code runs.
    return version.split("+", 1)[0].strip()


def _pep440(version: str) -> Version | None:
    try:
        return Version(version)
    except InvalidVersion:
        return None


def _numeric(version: str) -> tuple[int, ...] | None:
    if not _ONLY_NUMBERS_AND_SEPARATORS.match(version):
        return None
    return tuple(int(t) for t in _NUMERIC_TOKENS.findall(version))


def compare(a: str, b: str) -> int | None:
    """-1, 0 or 1 like ``cmp(a, b)``, or ``None`` when the two cannot be compared reliably."""
    a, b = _clean(a), _clean(b)
    if not a or not b:
        return None
    pa, pb = _pep440(a), _pep440(b)
    if pa is not None and pb is not None:
        return (pa > pb) - (pa < pb)
    na, nb = _numeric(a), _numeric(b)
    if na is not None and nb is not None:
        return _cmp_tuples(na, nb)
    if a.lower() == b.lower():
        return 0
    return _compare_release_then_suffix(a, b)


def _cmp_tuples(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    width = max(len(a), len(b))
    a, b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    return (a > b) - (a < b)


_RELEASE = re.compile(r"^(\d+(?:\.\d+)*)(.*)$")
_PRERELEASE_SUFFIX = re.compile(r"^[-.]?[a-zA-Z]")


def _compare_release_then_suffix(a: str, b: str) -> int | None:
    """Semver-like fallback for suffixes PEP 440 doesn't know (``3.7.0-ea.1``).

    If the numeric release parts differ, they decide. If they are equal, a release beats a
    pre-release suffix (``3.7.0`` > ``3.7.0-ea.1``); two different unknown suffixes are unclear.
    """
    ma, mb = _RELEASE.match(a), _RELEASE.match(b)
    if not ma or not mb:
        return None
    ra = tuple(int(x) for x in ma.group(1).split("."))
    rb = tuple(int(x) for x in mb.group(1).split("."))
    by_release = _cmp_tuples(ra, rb)
    if by_release:
        return by_release
    sa, sb = ma.group(2), mb.group(2)
    if not sa and _PRERELEASE_SUFFIX.match(sb):
        return 1
    if not sb and _PRERELEASE_SUFFIX.match(sa):
        return -1
    return None


def _major(version: str) -> int | None:
    match = _RELEASE.match(_clean(version))
    return int(match.group(1).split(".")[0]) if match else None


def sort_versions(versions: Iterable[str]) -> list[str]:
    """Sort by version, de-duplicated ignoring a ``v`` prefix; incomparable ones keep text order."""
    unique: dict[str, str] = {}
    for version in versions:
        unique.setdefault(_clean(version), _clean(version))

    def cmp(a: str, b: str) -> int:
        result = compare(a, b)
        return result if result is not None else (a > b) - (a < b)

    return sorted(unique.values(), key=cmp_to_key(cmp))


def recommended_fix(version: str | None, fixed: Sequence[str]) -> str | None:
    """The fix to update to: the lowest fixed version above ``version``, same major if possible.

    For PostgreSQL 18.1 with fixes 14.25, 15.20, 16.16, 17.12 and 18.7 this is 18.7.
    """
    if not version:
        return None
    above = [v for v in sort_versions(fixed) if compare(v, version) == 1]
    major = _major(version)
    same_major = [v for v in above if _major(v) == major]
    candidates = same_major or above
    return candidates[0] if candidates else None


def _holds(version: str, op: Op, bound: str) -> bool | None:
    if op == "major":
        major = _major(version)
        if major is None:
            return None
        low, _, high = bound.partition("-")
        return int(low) <= major <= int(high or low)
    result = compare(version, bound)
    if result is None:
        return None
    return {
        "<": result < 0,
        "<=": result <= 0,
        ">": result > 0,
        ">=": result >= 0,
        "==": result == 0,
    }[op]


def evaluate(spec: AffectedSpec, version: str | None) -> Verdict:
    if not version:
        return Verdict.UNCLEAR
    if not spec.intervals:
        return Verdict.UNCLEAR
    unclear = bool(spec.unparsed)
    for interval in spec.intervals:
        results = [_holds(version, op, bound) for op, bound in interval.constraints]
        if False in results:
            continue
        if None in results:
            unclear = True
            continue
        return Verdict.YES
    return Verdict.UNCLEAR if unclear else Verdict.NO


def combine(verdicts: Iterable[Verdict]) -> Verdict:
    """Combine the answers of several sources for one advisory.

    A definite answer beats ``unclear``: if the maintainers' range says "not affected" and NVD's
    data can't be parsed, the answer is "no". Any "yes" wins.
    """
    seen = set(verdicts)
    if Verdict.YES in seen:
        return Verdict.YES
    if Verdict.NO in seen:
        return Verdict.NO
    return Verdict.UNCLEAR


# --- parsing ranges ---------------------------------------------------------------------------

# "1.0 - 1.2", "1.0..1.2" and en/em dash ranges (\u2013, \u2014), as typed in some advisories.
_DASH_RANGE = re.compile(
    r"^\s*v?([0-9][^\s\u2013\u2014]*)\s*(?:\u2013|\u2014|\s-\s|\.\.)\s*v?([0-9]\S*)\s*$"
)
_CONSTRAINT = re.compile(r"^\s*(<=|>=|==|=|<|>)?\s*(\S+)\s*$")


def parse_range_text(text: str) -> Interval | None:
    """Parse a GitHub-style range: ``< 1.2``, ``>= 1.0, < 1.2``, ``1.0 - 1.2``, ``= 1.1``."""
    text = text.strip()
    if not text:
        return None
    dash = _DASH_RANGE.match(text)
    if dash:
        return Interval(((">=", dash.group(1)), ("<=", dash.group(2))))
    constraints: list[tuple[Op, str]] = []
    for part in text.split(","):
        match = _CONSTRAINT.match(part)
        if not match:
            return None
        raw_op, value = match.groups()
        op: Op = "==" if raw_op in (None, "=", "==") else raw_op  # type: ignore[assignment]
        if not any(ch.isdigit() for ch in value):
            return None
        constraints.append((op, value))
    return Interval(tuple(constraints))


def split_versions(text: str | None) -> list[str]:
    """``"3.1.2, 3.2.0"`` → ``["3.1.2", "3.2.0"]``."""
    if not text:
        return []
    return [v.strip() for v in text.split(",") if v.strip()]


def spec_from_ranges(
    ranges: Iterable[tuple[str | None, str | None]],
    extra: Sequence[tuple[tuple[Op, str], ...]] | None = None,
) -> AffectedSpec:
    """Build a spec from ``(vulnerable_range, patched_versions)`` pairs (GitHub advisories).

    ``extra`` optionally adds constraints to each pair's interval, e.g. its major version.
    """
    spec = AffectedSpec()
    for index, (vulnerable, patched) in enumerate(ranges):
        interval = parse_range_text(vulnerable or "")
        if interval is None:
            spec.unparsed.append(vulnerable or "")
        else:
            more = extra[index] if extra else ()
            more += _upper_bound_from_patched(interval, split_versions(patched))
            spec.intervals.append(Interval(interval.constraints + more))
        spec.fixed.extend(v for v in split_versions(patched) if v not in spec.fixed)
    return spec


def _upper_bound_from_patched(interval: Interval, patched: list[str]) -> tuple[tuple[Op, str], ...]:
    """Close an open-ended range with its first patched version.

    Maintainers sometimes type only ``>= 2.0.0`` and list the fix (``2.20.9``) separately.
    Read literally, every later version would be affected. The first patched version above the
    lower bound is the end of the range, which is also how GitHub's Dependabot reads it.
    """
    if not patched or any(op in ("<", "<=", "==") for op, _ in interval.constraints):
        return ()
    lower = [bound for op, bound in interval.constraints if op in (">", ">=")]
    candidates = [v for v in sort_versions(patched) if not lower or compare(v, lower[0]) in (1, 0)]
    return (("<", candidates[0]),) if candidates else ()
