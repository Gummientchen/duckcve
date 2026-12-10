import pytest

from duckcve.versions import (
    AffectedSpec,
    Verdict,
    combine,
    compare,
    evaluate,
    recommended_fix,
    sort_versions,
    spec_from_ranges,
)


def check(range_text: str, version: str | None, patched: str | None = None) -> Verdict:
    return evaluate(spec_from_ranges([(range_text, patched)]), version)


@pytest.mark.parametrize(
    ("range_text", "version", "expected"),
    [
        ("<= 2026.8.6", "2026.11.0", Verdict.NO),
        ("<= 2026.8.6", "2026.8.6", Verdict.YES),
        (">= v3.8.0-rc.1, <= v3.8.0", "3.8.1", Verdict.NO),
        (">= v3.8.0-rc.1, <= v3.8.0", "3.8.0", Verdict.YES),
        (">= v3.8.0-rc.1, <= v3.8.0", "v3.8.0-rc.2", Verdict.YES),
        (">= v2.11.46, <= v2.11.64", "2.11.60", Verdict.YES),
        ("3.0\u20133.3.2", "3.5.1", Verdict.NO),  # en dash, as typed in a real advisory
        ("3.0\u20133.3.2", "3.2", Verdict.YES),
        ("< 12.0", "12.4+deb13", Verdict.NO),  # distro suffix is ignored
        ("<12.0", "10.11.11", Verdict.YES),
        ("<= 12.0-RC5", "12.0rc3", Verdict.YES),
        ("< v2.20.11", "2.20.11", Verdict.NO),
        ("= 1.4.2", "1.4.2", Verdict.YES),
        ("< 1.0.4", "V1.0.3.28_20240101", Verdict.YES),  # firmware-style, numbers only
        ("< 2.0", "build-abc", Verdict.UNCLEAR),
        ("", "1.0", Verdict.UNCLEAR),
        ("all versions", "1.0", Verdict.UNCLEAR),
        ("< 2.0", None, Verdict.UNCLEAR),
    ],
)
def test_github_style_ranges(range_text: str, version: str | None, expected: Verdict) -> None:
    assert check(range_text, version) == expected


def test_compare_mixed_schemes_is_unclear() -> None:
    assert compare("1.0", "release-x") is None
    assert compare("1.10", "1.9") == 1
    assert compare("v2.0", "2.0.0") == 0


def test_unparsed_part_makes_no_unreliable() -> None:
    spec = spec_from_ranges([("< 1.0", None), ("??", None)])
    assert evaluate(spec, "2.0") == Verdict.UNCLEAR
    assert evaluate(spec, "0.5") == Verdict.YES


def test_patched_versions_are_collected() -> None:
    spec = spec_from_ranges([("< 3.1.2", "3.1.2, 3.2.0"), ("< 2.9", "3.1.2")])
    assert spec.fixed == ["3.1.2", "3.2.0"]


def test_combine_prefers_definite_answers() -> None:
    assert combine([Verdict.UNCLEAR, Verdict.NO]) == Verdict.NO
    assert combine([Verdict.NO, Verdict.YES]) == Verdict.YES
    assert combine([Verdict.UNCLEAR]) == Verdict.UNCLEAR
    assert combine([]) == Verdict.UNCLEAR


def test_spec_json_round_trip() -> None:
    spec = spec_from_ranges([(">= 1.0, < 1.2", "1.2"), ("garbage", None)])
    again = AffectedSpec.from_json(spec.to_json())
    assert again == spec


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("3.8.1", "v3.7.0-ea.1", 1),  # unknown pre-release tag, but the release part decides
        ("3.7.0", "3.7.0-ea.1", 1),
        ("3.7.0-ea.1", "3.7.0", -1),
        ("3.7.0-ea.1", "3.7.0-ea.2", None),  # same release, two unknown tags
    ],
)
def test_compare_unknown_prerelease_tags(a: str, b: str, expected: int | None) -> None:
    assert compare(a, b) == expected


def test_major_constraint_limits_upper_bound_only_ranges() -> None:
    # Traefik-style: one advisory, one range per Go module major line.
    spec = spec_from_ranges(
        [("<= v1.7.34", None), ("<= v2.11.8", "v2.11.9"), ("<= v3.1.2", "v3.1.3")],
        [(("major", "0-1"),), (("major", "2"),), (("major", "3"),)],
    )
    assert evaluate(spec, "2.11.60") == Verdict.NO
    assert evaluate(spec, "2.11.8") == Verdict.YES
    assert evaluate(spec, "3.1.2") == Verdict.YES
    assert evaluate(spec, "3.8.1") == Verdict.NO
    assert evaluate(spec, "1.7.0") == Verdict.YES


def test_sort_versions_dedupes_v_prefix() -> None:
    assert sort_versions(["v2.11.9", "3.1.3", "2.11.9", "2.11.10"]) == [
        "2.11.9",
        "2.11.10",
        "3.1.3",
    ]


@pytest.mark.parametrize(
    ("version", "fixed", "expected"),
    [
        ("18.1", ["14.25", "15.20", "16.16", "17.12", "18.7"], "18.7"),
        ("2.11.20", ["2.11.24", "3.3.6"], "2.11.24"),
        ("2.11.30", ["2.11.24", "3.3.6"], "3.3.6"),  # no fix left on 2.x: next major
        ("5.0", ["4.2.1"], None),
        (None, ["1.0"], None),
    ],
)
def test_recommended_fix(version: str | None, fixed: list[str], expected: str | None) -> None:
    assert recommended_fix(version, fixed) == expected


def test_open_ended_range_is_closed_by_patched_version() -> None:
    # Real advisory: affected ">= 2.0.0", patched "v2.20.9".
    spec = spec_from_ranges([(">= 2.0.0", "v2.20.9")])
    assert evaluate(spec, "2.20.8") == Verdict.YES
    assert evaluate(spec, "3.5.1") == Verdict.NO
    # Without a patched version the range stays open.
    assert evaluate(spec_from_ranges([(">= 2.0.0", None)]), "3.5.1") == Verdict.YES
