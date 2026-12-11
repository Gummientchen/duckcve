"""Version ranges: parsing them from advisory sources and checking a running version against them.

Advisory sources describe affected versions in different, often hand-typed ways
(``<= 2026.8.6``, ``>= v3.7.0, <= v3.7.20``, ``3.0 - 3.3.2`` with an en dash, OSV events,
NVD cpeMatch fields).
They are all turned into an :class:`AffectedSpec`: a list of intervals, any of which makes a
version affected. Every comparison that cannot be done reliably yields ``unclear`` instead of
guessing, because a wrong ``no`` would hide a real problem.
"""

import re
import unicodedata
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


def _other_scheme(version: str, bound: str) -> bool:
    """``r22`` (NGINX Plus) next to ``1.30.8``: a different product line in the same CPE."""
    bound = bound[1:] if bound[:1] in "vV" and bound[1:2].isdigit() else bound
    return version.lstrip("vV")[:1].isdigit() and bound[:1].isalpha()


def _open_ended(interval: Interval) -> bool:
    return not any(op in ("<", "<=", "==", "major") for op, _ in interval.constraints)


def assess(spec: AffectedSpec, version: str | None) -> tuple[Verdict, bool]:
    """The verdict for one source, and whether a ``yes`` rests only on an open-ended range.

    An open-ended range (``>= 7.0.0`` with no fix listed) is weak evidence: it often means the
    maintainers just hadn't released a fix when they wrote the advisory.
    """
    if not version:
        return Verdict.UNCLEAR, False
    unclear = bool(spec.unparsed)
    weak_yes = False
    for interval in spec.intervals:
        if not interval.constraints:
            unclear = True  # "every version", with no fix known: says nothing about this one
            continue
        if any(_other_scheme(version, b) for op, b in interval.constraints if op != "major"):
            continue
        results = [_holds(version, op, bound) for op, bound in interval.constraints]
        if False in results:
            continue
        if None in results:
            unclear = True
            continue
        if not _open_ended(interval):
            return Verdict.YES, False
        weak_yes = True
    if weak_yes:
        return Verdict.YES, True
    return (Verdict.UNCLEAR if unclear else Verdict.NO), False


def evaluate(spec: AffectedSpec, version: str | None) -> Verdict:
    return assess(spec, version)[0]


def combine(verdicts: Iterable[Verdict | tuple[Verdict, bool]]) -> Verdict:
    """Combine the answers of several sources for one advisory.

    A definite ``yes`` wins. Otherwise a definite "not affected" beats both ``unclear`` and a
    ``yes`` that rests on an open-ended range: when GitHub says ``>= 7.0.0`` (fix "TBD") and NVD
    lists the fixed release of every branch, NVD is right about 7.4.11.
    """
    strong_yes = weak_yes = no = False
    for item in verdicts:
        verdict, weak = item if isinstance(item, tuple) else (item, False)
        if verdict is Verdict.YES and not weak:
            strong_yes = True
        elif verdict is Verdict.YES:
            weak_yes = True
        elif verdict is Verdict.NO:
            no = True
    if strong_yes:
        return Verdict.YES
    if no:
        return Verdict.NO
    return Verdict.YES if weak_yes else Verdict.UNCLEAR


# --- parsing ranges ---------------------------------------------------------------------------

# "1.0 - 1.2", "1.0..1.2" and en/em dash ranges (\u2013, \u2014), as typed in some advisories.
_DASH_RANGE = re.compile(
    r"^\s*v?([0-9][^\s\u2013\u2014]*)\s*(?:\u2013|\u2014|\s-\s|\.\.)\s*v?([0-9]\S*)\s*$"
)
_CONSTRAINT = re.compile(r"^\s*(<=|>=|==|=|<|>)?\s*(\S+)\s*$")
_VERSION = r"v?([0-9][0-9A-Za-z.+~-]*)"
_BELOW = re.compile(
    rf"^\s*{_VERSION}\s+(?:and|or)\s+(?:below|earlier|lower|older|prior)\s*$", re.IGNORECASE
)
_ABOVE = re.compile(
    rf"^\s*{_VERSION}\s+(?:and|or)\s+(?:above|later|newer|higher)\s*$|^\s*{_VERSION}\+\s*$",
    re.IGNORECASE,
)
_BEFORE = re.compile(rf"^\s*(?:before|prior to)\s+{_VERSION}\s*$", re.IGNORECASE)
_ALL = re.compile(r"^\s*(?:all|all versions|any|any version|\*)\s*$", re.IGNORECASE)
_NOTE = re.compile(r"\([^)]*\)")


def _phrase(text: str) -> tuple[tuple[Op, str], ...] | None:
    """One worded constraint: ``1.2 and below``, ``1.2 or later``, ``before 1.2``, ``all``."""
    if _ALL.match(text):
        return ()
    if match := _BELOW.match(text):
        return (("<=", match.group(1)),)
    if match := _ABOVE.match(text):
        return ((">=", match.group(1) or match.group(2)),)
    if match := _BEFORE.match(text):
        return (("<", match.group(1)),)
    return None


def _branch(version: str) -> str:
    """``8.0.5`` → ``8.0.dev0``: the start of the release line a maintainer means by "8.0.5 and
    below", including its pre-releases (``8.0.0-rc.1``)."""
    line = version.lstrip("vV").split(".")[:2]
    return ".".join(part.split("-")[0] for part in line) + ".dev0"


_NONE = re.compile(r"^\s*(?:n/?a|none|not affected|-)\s*$", re.IGNORECASE)
_PLAIN_VERSION = re.compile(r"^[vV]?[0-9][0-9A-Za-z.+~_-]*$")
_WILDCARD = re.compile(r"\.[xX](?:\.|$)")
_TIGHT_RANGE = re.compile(r"^v?\d+(?:\.\d+)+-v?\d+(?:\.\d+)+$")
_OP_VERSION = re.compile(r"(<=|>=|==|=|<|>)\s*(v?[0-9][^\s,<>=]*)")


def _item(text: str) -> tuple[tuple[Op, str], ...] | None:
    """One comma-separated part: a phrase, ``1.0 - 1.2``, ``>= 2.1.0 < 2.2.9`` or ``1.6.0``."""
    phrase = _phrase(text)
    if phrase is not None:
        return phrase
    if dash := _DASH_RANGE.match(text):
        return ((">=", dash.group(1)), ("<=", dash.group(2)))
    pairs = _OP_VERSION.findall(text)
    if pairs and _OP_VERSION.sub("", text).strip() == "":
        return tuple(("==" if op in ("=", "==") else op, v) for op, v in pairs)
    if re.fullmatch(r"\s*v?[0-9][0-9A-Za-z.+~-]*\s*", text):
        return (("==", text.strip()),)
    return None


def _readable(interval: Interval) -> bool:
    """Whether every bound is a plain version.

    ``2025.1.4<`` (typed backwards), ``1.2.x`` or ``2.0-2.5`` would otherwise be compared as
    if they were one exact version, which never matches: a silent, wrong "not affected".
    """
    return all(
        _PLAIN_VERSION.match(bound)
        and not _WILDCARD.search(bound)
        and not _TIGHT_RANGE.match(bound)
        for _, bound in interval.constraints
    )


def is_plain_version(text: str) -> bool:
    """``1.4.2`` or ``v3.0.0-rc1``, but not ``1.4.x``, ``publication`` or ``1.4.2 LTS``."""
    return _readable(Interval((("==", text),)))


def _has_upper(constraints: tuple[tuple[Op, str], ...]) -> bool:
    return any(op in ("<", "<=", "==") for op, _ in constraints)


def parse_range_texts(text: str) -> list[Interval] | None:
    """Parse a vulnerable-version range into intervals; ``None`` if it can't be read."""
    intervals = _parse_range_texts(text)
    if intervals is None or not all(_readable(i) for i in intervals):
        return None
    return intervals


def _parse_range_texts(text: str) -> list[Interval] | None:
    """The intervals as typed; their bounds still need checking.

    The usual GitHub form is one range: ``>= 1.0, < 1.2``. Some maintainers list one range per
    release line instead, and then the commas mean "or":
    ``<= 1.2.7, <= 1.3.2``, ``>= 2.0.0 < 2.0.13, >= 2.1.0 < 2.2.9``, ``7.2.10 and below, 8.0.5 and
    below``. A bare upper bound in such a list covers its own release line only: ``<= 1.3.2``
    there means 1.3.0 to 1.3.2, not everything below. ``N/A`` means nothing is affected.
    """
    text = unicodedata.normalize("NFKC", text).replace("\u2264", "<=").replace("\u2265", ">=")
    text = _NOTE.sub(" ", text).strip()
    if _NONE.match(text):
        return []
    parts = [p.strip() for p in text.split(",") if p.strip()]
    items = [_item(p) for p in parts]
    if not parts or any(i is None for i in items):
        single = parse_range_text(text)
        return [single] if single else None
    constraint_sets = [i for i in items if i is not None]
    if len(constraint_sets) > 1 and sum(_has_upper(c) for c in constraint_sets) > 1:
        bare = [c for c in constraint_sets if all(op in ("<", "<=") for op, _ in c)]
        lowest = sort_versions([c[0][1] for c in bare])[:1]
        intervals = []
        for c in constraint_sets:
            if c in bare and c[0][1] not in lowest:
                c = ((">=", _branch(c[0][1])), *c)
            intervals.append(Interval(c))
        return intervals
    return [Interval(tuple(con for c in constraint_sets for con in c))]


def parse_range_text(text: str) -> Interval | None:
    """Parse a GitHub-style range: ``< 1.2``, ``>= 1.0, < 1.2``, ``1.0 - 1.2``, ``= 1.1``."""
    text = _NOTE.sub(" ", text).strip()
    if not text:
        return None
    phrase = _phrase(text)
    if phrase is not None:
        return Interval(phrase)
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
    """``"3.1.2, 3.2.0"`` → ``["3.1.2", "3.2.0"]``; ``"8.1.4 and above"`` → ``["8.1.4"]``.

    Placeholders such as ``TBD`` are dropped.
    """
    if not text:
        return []
    versions = []
    for part in unicodedata.normalize("NFKC", text).split(","):
        match = re.match(r"^\s*(?:>=?\s*)?v?([0-9][0-9A-Za-z.+~-]*)", part)
        if match:
            versions.append(match.group(1).rstrip(".-"))
    return versions


def named_majors(vulnerable: str | None, patched: str | None) -> set[int]:
    """The major versions that a vulnerable range's bounds and its patched versions mention."""
    intervals = parse_range_texts(vulnerable or "") or []
    versions = [bound for i in intervals for _, bound in i.constraints] + split_versions(patched)
    return {major for v in versions if (major := _major(v)) is not None}


def spec_from_ranges(
    ranges: Iterable[tuple[str | None, str | None]],
    extra: Sequence[tuple[tuple[Op, str], ...]] | None = None,
    packages: Sequence[str | None] | None = None,
) -> AffectedSpec:
    """Build a spec from ``(vulnerable_range, patched_versions)`` pairs (GitHub advisories).

    ``extra`` optionally adds constraints to each pair's interval, e.g. its major version.
    ``packages`` optionally names each pair's package: pairs of the same one are read together.
    """
    spec = AffectedSpec()
    ranges = list(ranges)
    if packages:
        ranges = _read_together(ranges, packages)
    for index, (vulnerable, patched) in enumerate(ranges):
        intervals = parse_range_texts(vulnerable or "")
        fixes = split_versions(patched)
        if intervals is None and fixes:
            # Free text ("through current master", "0.54.1 through 0.55.7 (latest)") with a
            # fix: read it as "everything before the fix" of each release line.
            intervals = [Interval(())]
        if intervals is None:
            spec.unparsed.append(vulnerable or "")
        else:
            more = extra[index] if extra else ()
            for interval in intervals:
                for closed in _close_with_patched(interval, fixes):
                    spec.intervals.append(Interval(closed.constraints + more))
        spec.fixed.extend(v for v in fixes if v not in spec.fixed)
    return spec


def _read_together(
    ranges: list[tuple[str | None, str | None]], packages: Sequence[str | None]
) -> list[tuple[str | None, str | None]]:
    """Make ranges precise that are only clear next to the same package's other entries.

    - ``>= 2.39.0`` without a fix, next to an entry fixed in 2.45.2, ends at 2.45.2. Only the
      package's highest fix counts: a release line below it may still be unfixed.
    - ``< 26.0.0`` next to ``< 25.0.5`` starts after the 25.0 line, as 25.0.5 is fixed. Lines
      without an entry (25.1) stay affected.
    """
    parsed = [parse_range_texts(vulnerable or "") for vulnerable, _ in ranges]
    uppers: dict[str, list[str]] = {}
    line_fixes: dict[str, list[str]] = {}
    fixes: dict[str, list[str]] = {}
    for package, (_, patched), intervals in zip(packages, ranges, parsed, strict=True):
        if package:
            fixes.setdefault(package, []).extend(split_versions(patched))
            if bound := _bare_upper(intervals):
                uppers.setdefault(package, []).append(bound)
            if fix := _line_fix(intervals, patched):
                line_fixes.setdefault(package, []).append(fix)

    result = []
    for package, (vulnerable, patched), intervals in zip(packages, ranges, parsed, strict=True):
        if package and intervals and len(intervals) == 1:
            constraints = intervals[0].constraints
            if bound := _bare_upper(intervals):
                starts = [
                    start
                    for other in line_fixes.get(package, [])
                    if (start := _next_branch(other)) and compare(start, bound) == -1
                ]
                fix = _line_fix(intervals, patched)
                if fix and any(compare(other, bound) == 1 for other in uppers[package]):
                    # The entry for the later line no longer covers the gap up to the fix.
                    constraints = (("<", fix),)
                if starts:
                    constraints = ((">=", sort_versions(starts)[-1]), *constraints)
                vulnerable = _text(*constraints)
            elif constraints and _open_ended(intervals[0]) and not split_versions(patched):
                highest = sort_versions(fixes[package])[-1:]
                if highest and all(compare(highest[0], low) == 1 for _, low in constraints):
                    vulnerable = _text(*constraints, ("<", highest[0]))
        result.append((vulnerable, patched))
    return result


def _text(*constraints: tuple[Op, str]) -> str:
    return ", ".join(f"{op} {bound}" for op, bound in constraints)


def _bare_upper(intervals: list[Interval] | None) -> str | None:
    """The bound of a range that is nothing but ``< x`` or ``<= x``."""
    if not intervals or len(intervals) != 1 or len(intervals[0].constraints) != 1:
        return None
    op, bound = intervals[0].constraints[0]
    return bound if op in ("<", "<=") else None


def _line_fix(intervals: list[Interval] | None, patched: str | None) -> str | None:
    """Where a bare upper bound's own release line is fixed, if the entry says so.

    The listed fix counts before the bound, as they don't always agree: ``< 2023.4.2`` with
    2023.4.3 as its fix leaves 2023.4.2 affected. ``<= 2.0.5`` without a fix names none.
    """
    bound = _bare_upper(intervals)
    if not intervals or not bound:
        return None
    same_line = [
        fix
        for fix in split_versions(patched)
        if _next_branch(fix) == _next_branch(bound) and compare(fix, bound) == 1
    ]
    if same_line:
        return sort_versions(same_line)[0]
    return bound if intervals[0].constraints[0][0] == "<" else None


def _next_branch(version: str) -> str | None:
    """``25.0.5`` → ``25.1.dev0``: the first version after its release line."""
    match = _RELEASE.match(_clean(version))
    if not match:
        return None
    line = [int(part) for part in match.group(1).split(".")[:2]]
    line[-1] += 1
    return ".".join(map(str, line)) + ".dev0"


def _close_with_patched(interval: Interval, patched: list[str]) -> list[Interval]:
    """Close an open-ended range with its patched versions, one release line each.

    Maintainers sometimes type only ``>= 2.0.0`` (or "All versions") and list the fixes
    separately. Read literally, every later version would be affected. With fixes ``6.2.20,
    7.2.11, 7.4.6`` the affected versions are: below 6.2.20, 7.2.x below 7.2.11, 7.4.x below
    7.4.6. A version above every fix is not affected; Dependabot reads ranges the same way.
    """
    if not patched or not _open_ended(interval):
        return [interval]
    lower = [bound for op, bound in interval.constraints if op in (">", ">=")]
    fixes = [v for v in sort_versions(patched) if not lower or compare(v, lower[0]) in (1, 0)]
    if not fixes:
        return [interval]
    closed = [Interval((*interval.constraints, ("<", fixes[0])))]
    for fix in fixes[1:]:
        closed.append(Interval((*interval.constraints, (">=", _branch(fix)), ("<", fix))))
    return closed
