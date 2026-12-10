"""Deciding, per installation, which advisories affect it."""

from collections import defaultdict
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from duckcve.models import AdvisoryRecord, Finding, FindingState, Installation
from duckcve.versions import AffectedSpec, Verdict, combine, evaluate, sort_versions

_OPEN = (FindingState.NEW, FindingState.ACKNOWLEDGED)


def evaluate_installation(
    session: Session, installation: Installation, *, baseline: bool, actor: str = "system"
) -> None:
    """Create, update, resolve or reopen the installation's findings.

    Installations without a version get no findings: every advisory would be "unclear".
    Findings are only created for ``yes`` and ``unclear``; a ``no`` resolves open findings.
    """
    if not installation.enabled or not installation.version:
        return
    version = installation.version
    now = datetime.now(UTC)

    by_advisory: dict[int, list[AdvisoryRecord]] = defaultdict(list)
    for record in session.scalars(
        select(AdvisoryRecord).where(AdvisoryRecord.product_id == installation.product_id)
    ):
        by_advisory[record.advisory_id].append(record)

    existing = {
        f.advisory_id: f
        for f in session.scalars(select(Finding).where(Finding.installation_id == installation.id))
    }

    for advisory_id, records in by_advisory.items():
        specs = [AffectedSpec.from_json(r.affected) for r in records]
        verdict = combine(evaluate(spec, version) for spec in specs)
        fixed = sort_versions(v for spec in specs for v in spec.fixed)
        finding = existing.get(advisory_id)

        if verdict is Verdict.NO:
            if finding is not None:
                _set_verdict(finding, verdict, version, fixed)
                if finding.state in _OPEN:
                    _set_state(finding, FindingState.RESOLVED, actor, now)
            continue

        if finding is None:
            session.add(
                Finding(
                    installation_id=installation.id,
                    advisory_id=advisory_id,
                    affected=verdict.value,
                    evaluated_version=version,
                    fixed_versions=fixed,
                    state=FindingState.NEW,
                    state_changed_by=actor,
                    baseline=baseline,
                )
            )
            continue

        reopen = finding.state == FindingState.RESOLVED or (
            finding.state == FindingState.NOT_AFFECTED and finding.evaluated_version != version
        )
        _set_verdict(finding, verdict, version, fixed)
        if reopen:
            _set_state(finding, FindingState.NEW, actor, now)
            finding.baseline = False
            finding.notified_at = None
            finding.digested_at = None

    for advisory_id, finding in existing.items():
        if advisory_id not in by_advisory and finding.state in _OPEN:
            finding.affected = Verdict.NO.value
            _set_state(finding, FindingState.RESOLVED, actor, now)


def _set_verdict(finding: Finding, verdict: Verdict, version: str, fixed: list[str]) -> None:
    finding.affected = verdict.value
    finding.evaluated_version = version
    finding.fixed_versions = fixed


def _set_state(finding: Finding, state: FindingState, actor: str, now: datetime) -> None:
    finding.state = state
    finding.state_changed_by = actor
    finding.state_changed_at = now
