"""Domain logic shared by the API and (later) the web UI."""

from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from duckcve.models import Advisory, Finding, Installation, KevEntry, Tag
from duckcve.schemas import (
    AdvisoryBrief,
    AdvisoryOut,
    AdvisoryRecordOut,
    FindingOut,
    ImpactOut,
    ImpactPath,
    InstallationOut,
    InstallationRef,
)
from duckcve.versions import recommended_fix


class DomainError(ValueError):
    """A request that is well-formed but not allowed (unknown id, cycle, ...)."""


def get_or_create_tags(session: Session, names: Iterable[str]) -> list[Tag]:
    wanted = sorted(set(names))
    if not wanted:
        return []
    existing = {t.name: t for t in session.scalars(select(Tag).where(Tag.name.in_(wanted)))}
    tags = []
    for name in wanted:
        tag = existing.get(name)
        if tag is None:
            tag = Tag(name=name)
            session.add(tag)
        tags.append(tag)
    return tags


def _reaches(start: Installation, target_id: int) -> bool:
    """True if ``target_id`` is reachable from ``start`` by following ``uses`` edges."""
    stack, seen = [start], set()
    while stack:
        node = stack.pop()
        if node.id == target_id:
            return True
        if node.id in seen:
            continue
        seen.add(node.id)
        stack.extend(node.uses)
    return False


def set_uses(session: Session, installation: Installation, ids: Iterable[int]) -> None:
    """Replace what ``installation`` uses. Rejects unknown ids, self-references and cycles."""
    wanted = sorted(set(ids))
    deps = list(session.scalars(select(Installation).where(Installation.id.in_(wanted))))
    missing = set(wanted) - {d.id for d in deps}
    if missing:
        raise DomainError(f"unknown installation id(s) in 'uses': {sorted(missing)}")
    if installation.id is not None:
        for dep in deps:
            if dep.id == installation.id:
                raise DomainError("an installation cannot use itself")
            if _reaches(dep, installation.id):
                raise DomainError(
                    f"'{dep.label}' already (indirectly) uses '{installation.label}'; "
                    "this link would create a cycle"
                )
    installation.uses = deps


def set_version(installation: Installation, version: str | None, actor: str) -> None:
    if version != installation.version:
        installation.version = version
        installation.version_updated_at = datetime.now(UTC)
        installation.version_updated_by = actor


def ref(installation: Installation) -> InstallationRef:
    return InstallationRef(
        id=installation.id,
        label=installation.label,
        product=installation.product.name,
        version=installation.version,
    )


def installation_out(installation: Installation) -> InstallationOut:
    return InstallationOut(
        id=installation.id,
        label=installation.label,
        product_id=installation.product_id,
        product=installation.product.name,
        version=installation.version,
        version_updated_at=installation.version_updated_at,
        version_updated_by=installation.version_updated_by,
        enabled=installation.enabled,
        notes=installation.notes,
        tags=sorted(t.name for t in installation.tags),
        uses=[ref(i) for i in sorted(installation.uses, key=lambda i: i.label)],
        used_by=[ref(i) for i in sorted(installation.used_by, key=lambda i: i.label)],
        created_at=installation.created_at,
        updated_at=installation.updated_at,
    )


def impact(installation: Installation) -> ImpactOut:
    """Every path from ``installation`` up its ``used_by`` links to a top-level installation.

    A top-level installation is one that nothing else uses. An installation that nothing uses
    is its own (single) top. Paths are listed top first, which is how notifications show them:
    ``paperless-ngx 3.5.1 ← django 5.2.4``.
    """
    paths: list[list[Installation]] = []

    def walk(node: Installation, trail: list[Installation]) -> None:
        trail = [node, *trail]
        if not node.used_by:
            paths.append(trail)
            return
        for parent in node.used_by:
            if parent in trail:  # defensive: cycles are rejected on write
                continue
            walk(parent, trail)

    walk(installation, [])
    result = [
        ImpactPath(
            top=ref(p[0]),
            path=[ref(i) for i in p],
            tags=sorted({t.name for i in p for t in i.tags}),
        )
        for p in paths
    ]
    result.sort(key=lambda p: [r.label for r in p.path])
    return ImpactOut(installation=ref(installation), paths=result)


# --- advisories and findings ------------------------------------------------------------------


def kev_lookup(session: Session, advisories: Iterable[Advisory]) -> dict[str, KevEntry]:
    cves = {a.alias for adv in advisories for a in adv.aliases if a.alias.startswith("CVE-")}
    if not cves:
        return {}
    return {k.cve_id: k for k in session.scalars(select(KevEntry).where(KevEntry.cve_id.in_(cves)))}


def advisory_brief(advisory: Advisory, kev: dict[str, KevEntry]) -> AdvisoryBrief:
    entries = [kev[a.alias] for a in advisory.aliases if a.alias in kev]
    return AdvisoryBrief(
        key=advisory.key,
        aliases=sorted(a.alias for a in advisory.aliases),
        title=advisory.title,
        severity=advisory.severity,
        score=advisory.score,
        kev=bool(entries),
        known_ransomware=any(e.known_ransomware for e in entries),
        epss=advisory.epss,
        epss_percentile=advisory.epss_percentile,
        published=advisory.published,
        modified=advisory.modified,
        urls=sorted({r.url for r in advisory.records if r.url}),
    )


def advisory_out(advisory: Advisory, kev: dict[str, KevEntry]) -> AdvisoryOut:
    brief = advisory_brief(advisory, kev)
    return AdvisoryOut(
        **brief.model_dump(),
        summary=advisory.summary,
        records=[
            AdvisoryRecordOut(
                source=r.source,
                source_id=r.source_id,
                product=r.product.name,
                url=r.url,
                severity=r.severity,
                score=r.score,
                affected=r.affected,
                published=r.published,
                modified=r.modified,
            )
            for r in sorted(advisory.records, key=lambda r: (r.source, r.source_id))
        ],
    )


def finding_out(finding: Finding, kev: dict[str, KevEntry]) -> FindingOut:
    return FindingOut(
        id=finding.id,
        state=finding.state,
        affected=finding.affected,
        evaluated_version=finding.evaluated_version,
        fixed_versions=finding.fixed_versions,
        fix_version=recommended_fix(finding.evaluated_version, finding.fixed_versions),
        baseline=finding.baseline,
        first_seen=finding.first_seen,
        state_changed_at=finding.state_changed_at,
        state_changed_by=finding.state_changed_by,
        installation=ref(finding.installation),
        advisory=advisory_brief(finding.advisory, kev),
        impact=impact(finding.installation).paths,
    )
