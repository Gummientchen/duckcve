"""Notifications through Apprise: immediate alerts and the daily digest.

Every message carries what's needed to judge urgency without opening the app: the impact chain
(``paperless-ngx 3.5.1 ← django 5.2.4``), the tags along it, severity, KEV, EPSS, and the version
to update to.
"""

import logging
from collections import defaultdict
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

import apprise
from sqlalchemy import select
from sqlalchemy.orm import Session

from duckcve.config import Settings
from duckcve.importance import Assessed, important_findings
from duckcve.models import NotificationTarget, Severity
from duckcve.runtime_settings import RuntimeSettings

log = logging.getLogger("duckcve.notify")

DIGEST_LIMIT = 25
"""Findings listed in one digest message; the rest are counted. Keeps chat messages readable."""


# --- delivery ---------------------------------------------------------------------------------


def apprise_deliver(url: str, title: str, body: str) -> str | None:
    """Send one message. Returns ``None`` on success, else an error text."""
    sender = apprise.Apprise()
    if not sender.add(url):
        return "invalid Apprise URL"
    with apprise.LogCapture(level=apprise.logging.WARNING) as captured:  # type: ignore[no-untyped-call]
        ok = sender.notify(title=title, body=body, body_format=apprise.NotifyFormat.MARKDOWN)
    if ok:
        return None
    text = captured.getvalue().strip().splitlines()
    return (text[-1] if text else "delivery failed")[:500]


deliver: Callable[[str, str, str], str | None] = apprise_deliver
"""Replaced in tests."""


def valid_url(url: str) -> bool:
    return apprise.Apprise().add(url)


def masked_url(url: str) -> str:
    """The URL with tokens and passwords hidden, as Apprise prints it."""
    plugin = apprise.Apprise.instantiate(url)
    if not plugin:
        return url.split("://", 1)[0] + "://…"
    masked: str = plugin.url(privacy=True)  # type: ignore[no-untyped-call]
    return masked


def _send(target: NotificationTarget, title: str, body: str) -> bool:
    error = deliver(target.apprise_url, title, body)
    if error is None:
        target.last_sent_at = datetime.now(UTC)
        target.last_error = None
        return True
    log.warning("notification target '%s' failed: %s", target.name, error)
    target.last_error = error
    return False


def send_test(target: NotificationTarget) -> str | None:
    title = "duckCVE test message"
    body = f"Notifications to **{target.name}** work."
    return None if _send(target, title, body) else target.last_error


# --- rules ------------------------------------------------------------------------------------


def accepts(target: NotificationTarget, item: Assessed) -> bool:
    advisory = item.out.advisory
    if target.kev_only and not advisory.kev:
        return False
    if target.only_affected and item.out.affected != "yes":
        return False
    if target.tags and not item.tags & set(target.tags):
        return False
    severity = Severity(advisory.severity)
    return advisory.kev or severity.rank >= Severity(target.min_severity).rank


# --- formatting -------------------------------------------------------------------------------


def chain(item: Assessed) -> str:
    """``paperless-ngx 3.5.1 ← django 5.2.4``, one line per top-level installation."""
    lines = []
    for path in item.out.impact:
        lines.append(" ← ".join(f"{r.label} {r.version or '?'}".strip() for r in path.path))
    return "; ".join(lines)


def _facts(item: Assessed) -> str:
    advisory = item.out.advisory
    parts = [advisory.severity + (f" {advisory.score:.1f}" if advisory.score is not None else "")]
    if advisory.kev:
        parts.append("known exploited" + (" (ransomware)" if advisory.known_ransomware else ""))
    if advisory.epss is not None:
        parts.append(f"EPSS {advisory.epss:.0%}")
    return " · ".join(parts)


def _fix(item: Assessed) -> str:
    inst = item.out.installation
    if item.out.fix_version:
        return f"update {inst.label} {inst.version} → {item.out.fix_version}"
    if item.out.fixed_versions:
        return f"fixed in {', '.join(item.out.fixed_versions)}; none above {inst.version}"
    return "no fixed version known yet"


def _link(item: Assessed, base_url: str | None) -> str:
    if base_url:
        return f"{base_url.rstrip('/')}/findings/{item.out.id}"  # the web page, not the API
    return item.out.advisory.urls[0] if item.out.advisory.urls else ""


def format_alert(item: Assessed, base_url: str | None = None) -> tuple[str, str]:
    advisory = item.out.advisory
    label = "Known exploited" if advisory.kev else advisory.severity.capitalize()
    title = f"{label}: {advisory.key} in {item.out.impact[0].top.label}"
    lines = [
        f"**{chain(item)}**",
        advisory.title or "",
        _facts(item),
        "Fix: " + _fix(item),
    ]
    if item.tags:
        lines.append("Tags: " + ", ".join(sorted(item.tags)))
    if item.out.affected == "unclear":
        lines.append("Version check unclear: please verify manually.")
    link = _link(item, base_url)
    if link:
        lines.append(link)
    return title, "\n".join(line for line in lines if line)


def format_digest(items: Sequence[Assessed], base_url: str | None = None) -> tuple[str, str]:
    title = f"duckCVE digest: {len(items)} new finding{'s' if len(items) != 1 else ''}"
    by_top: dict[str, list[Assessed]] = defaultdict(list)
    for item in items[:DIGEST_LIMIT]:
        by_top[item.out.impact[0].top.label].append(item)
    blocks = []
    for top, group in by_top.items():
        tags = sorted({t for item in group for t in item.tags})
        lines = [f"**{top}**" + (f" ({', '.join(tags)})" if tags else "")]
        for item in group:
            unclear = " (unclear)" if item.out.affected == "unclear" else ""
            lines.append(
                f"- {item.out.advisory.key}{unclear}: {_facts(item)} · {chain(item)} · {_fix(item)}"
            )
        blocks.append("\n".join(lines))
    if len(items) > DIGEST_LIMIT:
        blocks.append(f"…and {len(items) - DIGEST_LIMIT} more.")
    if base_url:
        blocks.append(f"All findings: {base_url.rstrip('/')}/findings")
    return title, "\n\n".join(blocks)


# --- sending ----------------------------------------------------------------------------------


def send_alerts(session: Session, settings: Settings, rs: RuntimeSettings) -> int:
    """Immediate alerts for urgent findings not alerted yet. Returns the number delivered."""
    pending = [
        a
        for a in important_findings(session, rs)
        if a.urgent and not a.finding.baseline and a.finding.notified_at is None
    ]
    return _dispatch(session, pending, rs, immediate=True, base_url=settings.base_url)


def send_digest(session: Session, settings: Settings, rs: RuntimeSettings) -> int:
    """One message per target with important findings that were neither alerted nor digested."""
    pending = [
        a
        for a in important_findings(session, rs)
        if not a.finding.baseline
        and a.finding.notified_at is None
        and a.finding.digested_at is None
        and not a.urgent
    ]
    return _dispatch(session, pending, rs, immediate=False, base_url=settings.base_url)


def _dispatch(
    session: Session,
    pending: list[Assessed],
    rs: RuntimeSettings,
    *,
    immediate: bool,
    base_url: str | None,
) -> int:
    if not pending:
        return 0
    targets = [
        t
        for t in session.scalars(select(NotificationTarget).where(NotificationTarget.enabled))
        if (t.immediate if immediate else t.digest)
    ]
    if not targets:
        return 0  # kept pending: a target added later still gets them

    delivered: set[int] = set()
    offered: set[int] = set()
    for target in targets:
        mine = [a for a in pending if accepts(target, a)]
        offered.update(a.finding.id for a in mine)
        if not mine:
            continue
        if immediate:
            for item in mine:
                if _send(target, *format_alert(item, base_url)):
                    delivered.add(item.finding.id)
        elif _send(target, *format_digest(mine, base_url)):
            delivered.update(a.finding.id for a in mine)

    now = datetime.now(UTC)
    for item in pending:
        # Delivered somewhere, or no target wants it: done. Failed everywhere: retry next time.
        if item.finding.id in delivered or item.finding.id not in offered:
            if immediate:
                item.finding.notified_at = now
            else:
                item.finding.digested_at = now
    session.commit()
    return len(delivered)
