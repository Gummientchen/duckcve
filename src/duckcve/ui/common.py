"""Shared pieces of the web UI: templates, CSRF protection, form parsing, redirects."""

import hmac
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlsplit, urlunsplit

from fastapi import HTTPException, Request, status
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError

from duckcve import __version__

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")


def _without_options(url: str) -> str:
    """The Apprise URL without its query: Apprise appends a long list of default options."""
    return url.split("?", 1)[0]


CSRF_COOKIE = "duckcve_csrf"
CSRF_FIELD = "csrf"


# --- template helpers -------------------------------------------------------------------------


def _ago(moment: datetime | None) -> str:
    if moment is None:
        return "never"
    seconds = int((datetime.now(UTC) - moment).total_seconds())
    future = seconds < 0
    seconds = abs(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if seconds >= size:
            text = f"{seconds // size} {unit}"
            return f"in {text}" if future else f"{text} ago"
    return "just now"


def _when(moment: datetime | None) -> str:
    return moment.strftime("%Y-%m-%d %H:%M UTC") if moment else "\u2013"


def _pct(value: float | None) -> str:
    if value is None:
        return "\u2013"
    return f"{value:.1%}" if value < 0.1 else f"{value:.0%}"


def _ranges(affected: dict[str, Any] | None) -> str:
    """``>= 2.0, < 2.5 | == 3.1`` from stored affected-version data."""
    if not affected:
        return "\u2013"
    parts = [", ".join(f"{op} {v}" for op, v in i) for i in affected.get("intervals") or []]
    unparsed = affected.get("unparsed") or []
    parts += [str(u) for u in (unparsed if isinstance(unparsed, list) else [unparsed])]
    return " | ".join(parts) or "\u2013"


templates.env.filters["ago"] = _ago
templates.env.filters["ranges"] = _ranges
templates.env.filters["when"] = _when
templates.env.filters["pct"] = _pct
templates.env.filters["without_options"] = _without_options
templates.env.globals["version"] = __version__


def render(
    request: Request, name: str, context: dict[str, Any], status_code: int = 200
) -> Response:
    token = request.cookies.get(CSRF_COOKIE) or secrets.token_urlsafe(32)
    principal = getattr(request.state, "principal", None)
    response = templates.TemplateResponse(
        request,
        name,
        {
            **context,
            "csrf": token,
            "user": principal.name.removeprefix("user:") if principal else None,
            "ok": request.query_params.get("ok"),
            "flash_error": request.query_params.get("error"),
            "path": request.url.path,
        },
        status_code=status_code,
    )
    if request.cookies.get(CSRF_COOKIE) != token:
        response.set_cookie(
            CSRF_COOKIE,
            token,
            httponly=True,
            samesite="strict",
            secure=_is_https(request),
            path="/",
        )
    return response


def _is_https(request: Request) -> bool:
    base_url = request.app.state.settings.base_url
    return bool(base_url and base_url.startswith("https://"))


def see_other(url: str, *, ok: str | None = None, error: str | None = None) -> RedirectResponse:
    """Redirect to a local URL, replacing any earlier ``ok``/``error`` message in its query."""
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query) if k not in ("ok", "error")]
    query += [(k, v) for k, v in (("ok", ok), ("error", error)) if v]
    target = urlunsplit(("", "", parts.path or "/", urlencode(query), ""))
    return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)


def local_path(url: str | None, default: str) -> str:
    """``url`` if it is a path on this site, else ``default`` (no open redirects)."""
    if not url or not url.startswith("/") or url.startswith("//") or "\\" in url:
        return default
    return url


# --- forms and CSRF ---------------------------------------------------------------------------


class Form:
    """Submitted form values; empty fields read as ``None``."""

    def __init__(self, data: list[tuple[str, str]]) -> None:
        self._data = data

    def get(self, name: str) -> str | None:
        for key, value in self._data:
            if key == name:
                value = value.strip()
                return value or None
        return None

    def getlist(self, name: str) -> list[str]:
        return [v.strip() for k, v in self._data if k == name and v.strip()]

    def flag(self, name: str) -> bool:
        return self.get(name) in ("on", "true", "1")

    def words(self, name: str) -> list[str]:
        """Comma- or space-separated list, e.g. tags."""
        raw = self.get(name) or ""
        return [w for w in raw.replace(",", " ").split() if w]

    def values(self) -> dict[str, str]:
        return {k: v for k, v in self._data if k != CSRF_FIELD}


async def checked_form(request: Request) -> Form:
    """Parse a POSTed form after checking origin and CSRF token. Use for every UI POST."""
    origin = request.headers.get("origin")
    if origin and origin != "null" and urlparse(origin).netloc != request.headers.get("host"):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "cross-origin form submission")
    form = await request.form()
    data = [(k, v) for k, v in form.multi_items() if isinstance(v, str)]
    sent = next((v for k, v in data if k == CSRF_FIELD), "")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if not sent or not cookie or not hmac.compare_digest(sent, cookie):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "form expired or invalid; reload the page and try again"
        )
    return Form(data)


def error_text(exc: Exception) -> str:
    """Readable message from a validation error or HTTP error raised by the API layer."""
    if isinstance(exc, ValidationError):
        parts = []
        for error in exc.errors():
            location = ".".join(str(p) for p in error["loc"] if p != "body")
            message = error["msg"].removeprefix("Value error, ")
            parts.append(f"{location}: {message}" if location else message)
        return "; ".join(parts)
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    return str(exc)


SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}
