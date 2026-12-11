"""Which findings matter, and which are urgent enough for an immediate alert.

A finding is **important** when it is open, ``yes`` or ``unclear``, and high/critical (the
configured minimum), known exploited (CISA KEV), or likely to be exploited (EPSS threshold).
It is **urgent** when it is important and critical or known exploited: those are alerted
immediately; the rest go into the daily digest.

Old CVEs without version data are the exception, see :func:`_old_without_versions`.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, and_, select
from sqlalchemy.orm import Session

from duckcve.models import Finding, FindingState, Installation, KevEntry, Severity, Source
from duckcve.runtime_settings import RuntimeSettings
from duckcve.schemas import FindingOut
from duckcve.services import finding_out, kev_lookup
from duckcve.versions import AffectedSpec

OPEN_STATES = (FindingState.NEW, FindingState.ACKNOWLEDGED)
OLD = timedelta(days=2 * 365)


@dataclass
class Assessed:
    finding: Finding
    out: FindingOut
    tags: set[str]
    important: bool
    urgent: bool
    public: bool

    def rank(self) -> tuple[bool, bool, bool, bool, float, float]:
        advisory = self.out.advisory
        return (
            not advisory.kev,
            not self.urgent,
            not self.public,
            self.out.affected != "yes",
            -(advisory.score or 0.0),
            -(advisory.epss or 0.0),
        )


def is_open() -> ColumnElement[bool]:
    """Query condition: new or acknowledged, on an enabled installation.

    A disabled installation (an uninstalled app) keeps its findings for when it comes back, but
    they don't count until then.
    """
    return and_(
        Finding.state.in_(OPEN_STATES), Finding.installation.has(Installation.enabled.is_(True))
    )


def _old_without_versions(finding: Finding) -> bool:
    """NVD names the product but no version at all, and the CVE is more than two years old.

    Such a finding is ``unclear`` for every version, forever: a Chrome bug from 2013 would stay
    on the overview of an up-to-date Chrome. A recent one may just be waiting for NVD's analysis.
    """
    published = finding.advisory.published
    if finding.affected != "unclear" or published is None or datetime.now(UTC) - published < OLD:
        return False
    product_id = finding.installation.product_id
    records = [r for r in finding.advisory.records if r.product_id == product_id]
    return bool(records) and all(
        r.source == Source.NVD
        and not any(i.constraints for i in AffectedSpec.from_json(r.affected).intervals)
        for r in records
    )


def assess(finding: Finding, kev: dict[str, KevEntry], rs: RuntimeSettings) -> Assessed:
    out = finding_out(finding, kev)
    advisory = out.advisory
    tags = {t for path in out.impact for t in path.tags}
    severe = Severity(advisory.severity).rank >= rs.min_severity.rank
    likely = advisory.epss is not None and advisory.epss >= rs.epss_threshold
    important = (
        finding.state in OPEN_STATES
        and out.affected in ("yes", "unclear")
        and (advisory.kev or ((severe or likely) and not _old_without_versions(finding)))
    )
    urgent = important and (advisory.kev or advisory.severity == Severity.CRITICAL)
    return Assessed(finding, out, tags, important, urgent, rs.public_tag in tags)


def important_findings(session: Session, rs: RuntimeSettings) -> list[Assessed]:
    findings = list(session.scalars(select(Finding).where(is_open()).order_by(Finding.id)).unique())
    kev = kev_lookup(session, [f.advisory for f in findings])
    assessed = [assess(f, kev, rs) for f in findings]
    return sorted((a for a in assessed if a.important), key=Assessed.rank)
