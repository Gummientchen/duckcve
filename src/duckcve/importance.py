"""Which findings matter, and which are urgent enough for an immediate alert.

A finding is **important** when it is open, ``yes`` or ``unclear``, and high/critical (the
configured minimum), known exploited (CISA KEV), or likely to be exploited (EPSS threshold).
It is **urgent** when it is important and critical or known exploited: those are alerted
immediately; the rest go into the daily digest.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from duckcve.models import Finding, FindingState, KevEntry, Severity
from duckcve.runtime_settings import RuntimeSettings
from duckcve.schemas import FindingOut
from duckcve.services import finding_out, kev_lookup

OPEN_STATES = (FindingState.NEW, FindingState.ACKNOWLEDGED)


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


def assess(finding: Finding, kev: dict[str, KevEntry], rs: RuntimeSettings) -> Assessed:
    out = finding_out(finding, kev)
    advisory = out.advisory
    tags = {t for path in out.impact for t in path.tags}
    severe = Severity(advisory.severity).rank >= rs.min_severity.rank
    likely = advisory.epss is not None and advisory.epss >= rs.epss_threshold
    important = (
        finding.state in OPEN_STATES
        and out.affected in ("yes", "unclear")
        and (severe or advisory.kev or likely)
    )
    urgent = important and (advisory.kev or advisory.severity == Severity.CRITICAL)
    return Assessed(finding, out, tags, important, urgent, rs.public_tag in tags)


def important_findings(session: Session, rs: RuntimeSettings) -> list[Assessed]:
    findings = list(session.scalars(select(Finding).where(Finding.state.in_(OPEN_STATES))).unique())
    kev = kev_lookup(session, [f.advisory for f in findings])
    assessed = [assess(f, kev, rs) for f in findings]
    return sorted((a for a in assessed if a.important), key=Assessed.rank)
