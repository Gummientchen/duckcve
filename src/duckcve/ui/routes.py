"""Web UI pages.

Every write goes through the same functions as the API, so validation and side effects
(re-evaluating findings, rescheduling) are identical. Forms are protected by a CSRF token and an
origin check (:func:`checked_form`); the user comes from forward auth (:func:`require_user`).
"""

from collections import Counter
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import ValidationError
from sqlalchemy import func, select

from duckcve import runtime_settings
from duckcve.api import findings as findings_api
from duckcve.api import installations as installations_api
from duckcve.api import notifications as notifications_api
from duckcve.api import products as products_api
from duckcve.api import runs as runs_api
from duckcve.api import settings as settings_api
from duckcve.auth import Principal, SessionDep, hash_token, new_token, require_user
from duckcve.importance import important_findings
from duckcve.models import (
    ApiToken,
    Finding,
    Installation,
    KevEntry,
    NotificationTarget,
    Product,
    ProductKind,
    Run,
    Severity,
)
from duckcve.schemas import (
    FindingUpdate,
    InstallationCreate,
    InstallationUpdate,
    ProductCreate,
    ProductUpdate,
    RunOut,
    SettingsUpdate,
    TargetCreate,
    TargetUpdate,
    TokenOut,
)
from duckcve.services import impact
from duckcve.ui.common import checked_form, error_text, local_path, render, see_other


def _user(request: Request, principal: Annotated[Principal, Depends(require_user)]) -> Principal:
    request.state.principal = principal
    return principal


UiUser = Annotated[Principal, Depends(_user)]
router = APIRouter(include_in_schema=False, dependencies=[Depends(_user)])

FAILURES = (HTTPException, ValidationError)


def _not_found(what: str) -> HTTPException:
    return HTTPException(404, f"{what} not found")


# --- overview and findings ----------------------------------------------------------------------


@router.get("/")
def overview(request: Request, session: SessionDep) -> Response:
    rs = runtime_settings.load(session)
    important = important_findings(session, rs)
    last_run = session.scalar(select(Run).order_by(Run.id.desc()).limit(1))
    scheduler = getattr(request.app.state, "scheduler", None)
    counts = {
        "important": len(important),
        "urgent": sum(a.urgent for a in important),
        "kev": sum(a.out.advisory.kev for a in important),
        "open": session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.state.in_(["new", "acknowledged"]))
        ),
        "installations": session.scalar(select(func.count()).select_from(Installation)),
        "products": session.scalar(select(func.count()).select_from(Product)),
    }
    return render(
        request,
        "overview.html",
        {
            "items": important,
            "counts": counts,
            "last_run": last_run,
            "next_fetch": (scheduler.next_runs().get("fetch") if scheduler else None),
            "settings": rs,
            "kev_loaded": session.scalar(select(func.count()).select_from(KevEntry)),
            "rate_limited": last_run is not None
            and any("rate limit" in (s.get("error") or "") for s in last_run.results),
        },
    )


@router.get("/findings")
def findings(
    request: Request,
    session: SessionDep,
    state: findings_api.StateFilter = "open",
    tag: str | None = None,
    installation_id: int | None = None,
) -> Response:
    items = findings_api.list_findings(
        session, state=state, installation_id=installation_id, tag=tag or None
    )
    severity_order = {s.value: s.rank for s in Severity}
    items.sort(
        key=lambda f: (
            not f.advisory.kev,
            -severity_order.get(f.advisory.severity, 0),
            -(f.advisory.score or 0),
        )
    )
    return render(
        request,
        "findings.html",
        {
            "items": items,
            "state": state,
            "tag": tag,
            "installation_id": installation_id,
            "by_state": Counter(f.state for f in items),
        },
    )


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: int, request: Request, session: SessionDep) -> Response:
    finding = findings_api.get_finding(finding_id, session)
    from duckcve.api import advisories as advisories_api

    advisory = advisories_api.get_advisory(finding.advisory.key, session)
    return render(request, "finding.html", {"f": finding, "advisory": advisory})


@router.post("/findings/{finding_id}/state")
async def finding_state(
    finding_id: int, request: Request, session: SessionDep, user: UiUser
) -> Response:
    form = await checked_form(request)
    back = local_path(form.get("back"), f"/findings/{finding_id}")
    try:
        body = FindingUpdate(state=form.get("state") or "")
        findings_api.update_finding(finding_id, body, session, user)
    except FAILURES as exc:
        return see_other(back, error=error_text(exc))
    return see_other(back, ok=f"Finding marked {body.state.replace('_', ' ')}.")


# --- products -----------------------------------------------------------------------------------


def _product_fields(form: Any) -> dict[str, Any]:
    return {
        "name": form.get("name"),
        "vendor": form.get("vendor"),
        "kind": form.get("kind") or ProductKind.APP.value,
        "homepage": form.get("homepage"),
        "notes": form.get("notes"),
        "github_repo": form.get("github_repo"),
        "nvd_cpe": form.get("nvd_cpe"),
        "osv_package": form.get("osv_package"),
        "keywords": [k.strip() for k in (form.get("keywords") or "").splitlines() if k.strip()],
    }


def _products_page(request: Request, session: SessionDep, **extra: Any) -> Response:
    products = products_api.list_products(session)
    used = Counter(session.scalars(select(Installation.product_id)))
    last_fetched = dict(session.execute(select(Product.id, Product.last_fetched_at)).all())
    return render(
        request,
        "products.html",
        {
            "products": products,
            "used": used,
            "last_fetched": last_fetched,
            "kinds": list(ProductKind),
            **extra,
        },
        status_code=422 if extra.get("error") else 200,
    )


@router.get("/products")
def products(request: Request, session: SessionDep) -> Response:
    return _products_page(request, session)


@router.post("/products")
async def product_create(request: Request, session: SessionDep) -> Response:
    form = await checked_form(request)
    try:
        created = products_api.create_product(
            ProductCreate.model_validate(_product_fields(form)), session
        )
    except FAILURES as exc:
        return _products_page(request, session, error=error_text(exc), form=form.values())
    return see_other(f"/products/{created.id}", ok=f"Product {created.name} added.")


def _product_page(request: Request, session: SessionDep, product_id: int, **extra: Any) -> Response:
    product = products_api.get_product(product_id, session)
    installs = installations_api.list_installations(session, product_id=product_id)
    return render(
        request,
        "product.html",
        {"p": product, "installs": installs, "kinds": list(ProductKind), **extra},
        status_code=422 if extra.get("error") else 200,
    )


@router.get("/products/{product_id}")
def product_detail(product_id: int, request: Request, session: SessionDep) -> Response:
    return _product_page(request, session, product_id)


@router.post("/products/{product_id}")
async def product_update(product_id: int, request: Request, session: SessionDep) -> Response:
    form = await checked_form(request)
    fields = _product_fields(form)
    fields["keywords"] = fields["keywords"] or None
    try:
        products_api.update_product(product_id, ProductUpdate.model_validate(fields), session)
    except FAILURES as exc:
        session.rollback()
        return _product_page(request, session, product_id, error=error_text(exc))
    return see_other(f"/products/{product_id}", ok="Saved.")


@router.post("/products/{product_id}/delete")
async def product_delete(product_id: int, request: Request, session: SessionDep) -> Response:
    await checked_form(request)
    try:
        products_api.delete_product(product_id, session)
    except FAILURES as exc:
        return see_other(f"/products/{product_id}", error=error_text(exc))
    return see_other("/products", ok="Product deleted.")


@router.post("/products/{product_id}/fetch")
async def product_fetch(
    product_id: int, request: Request, session: SessionDep, user: UiUser
) -> Response:
    await checked_form(request)
    from duckcve.schemas import RunCreate

    try:
        run = runs_api.create_run(request, user, session, RunCreate(product_ids=[product_id]))
    except FAILURES as exc:
        return see_other(f"/products/{product_id}", error=error_text(exc))
    return see_other(f"/runs/{run.id}", ok="Fetch started.")


# --- installations ------------------------------------------------------------------------------


def _installation_fields(form: Any) -> dict[str, Any]:
    return {
        "product_id": form.get("product_id"),
        "label": form.get("label"),
        "version": form.get("version"),
        "uses": [int(i) for i in form.getlist("uses") if i.isdigit()],
        "tags": form.words("tags"),
        "enabled": form.flag("enabled"),
        "notes": form.get("notes"),
    }


def _installation_choices(session: SessionDep) -> dict[str, Any]:
    return {
        "all_products": session.scalars(select(Product).order_by(Product.name)).all(),
        "all_installations": session.scalars(
            select(Installation).order_by(Installation.label)
        ).all(),
    }


def _installations_page(request: Request, session: SessionDep, **extra: Any) -> Response:
    tag = request.query_params.get("tag") or None
    installs = installations_api.list_installations(session, tag=tag)
    open_counts = Counter(
        session.scalars(
            select(Finding.installation_id).where(Finding.state.in_(["new", "acknowledged"]))
        )
    )
    return render(
        request,
        "installations.html",
        {
            "installs": installs,
            "open_counts": open_counts,
            "tag": tag,
            **_installation_choices(session),
            **extra,
        },
        status_code=422 if extra.get("error") else 200,
    )


@router.get("/installations")
def installations(request: Request, session: SessionDep) -> Response:
    return _installations_page(request, session)


@router.post("/installations")
async def installation_create(request: Request, session: SessionDep, user: UiUser) -> Response:
    form = await checked_form(request)
    try:
        created = installations_api.create_installation(
            InstallationCreate.model_validate(_installation_fields(form)), session, user
        )
    except FAILURES as exc:
        session.rollback()
        return _installations_page(
            request,
            session,
            error=error_text(exc),
            form=form.values(),
            form_uses=form.getlist("uses"),
        )
    return see_other(f"/installations/{created.id}", ok=f"Installation {created.label} added.")


def _installation_page(
    request: Request, session: SessionDep, installation_id: int, **extra: Any
) -> Response:
    inst = installations_api.get_installation(installation_id, session)
    model = session.get(Installation, installation_id)
    if model is None:
        raise _not_found("installation")
    found = findings_api.list_findings(session, state="all", installation_id=installation_id)
    return render(
        request,
        "installation.html",
        {
            "i": inst,
            "impact": impact(model),
            "findings": found,
            **_installation_choices(session),
            **extra,
        },
        status_code=422 if extra.get("error") else 200,
    )


@router.get("/installations/{installation_id}")
def installation_detail(installation_id: int, request: Request, session: SessionDep) -> Response:
    return _installation_page(request, session, installation_id)


@router.post("/installations/{installation_id}")
async def installation_update(
    installation_id: int, request: Request, session: SessionDep, user: UiUser
) -> Response:
    form = await checked_form(request)
    try:
        installations_api.update_installation(
            installation_id,
            InstallationUpdate.model_validate(_installation_fields(form)),
            session,
            user,
        )
    except FAILURES as exc:
        session.rollback()
        return _installation_page(request, session, installation_id, error=error_text(exc))
    return see_other(f"/installations/{installation_id}", ok="Saved.")


@router.post("/installations/{installation_id}/version")
async def installation_version(
    installation_id: int, request: Request, session: SessionDep, user: UiUser
) -> Response:
    """Quick version change from the list page."""
    form = await checked_form(request)
    try:
        updated = installations_api.update_installation(
            installation_id,
            InstallationUpdate.model_validate({"version": form.get("version")}),
            session,
            user,
        )
    except FAILURES as exc:
        session.rollback()
        return see_other("/installations", error=error_text(exc))
    return see_other(
        "/installations", ok=f"{updated.label} is now at {updated.version or 'no version'}."
    )


@router.post("/installations/{installation_id}/delete")
async def installation_delete(
    installation_id: int, request: Request, session: SessionDep
) -> Response:
    await checked_form(request)
    try:
        installations_api.delete_installation(installation_id, session)
    except FAILURES as exc:
        return see_other(f"/installations/{installation_id}", error=error_text(exc))
    return see_other("/installations", ok="Installation deleted.")


# --- notifications ------------------------------------------------------------------------------


def _target_fields(form: Any) -> dict[str, Any]:
    return {
        "name": form.get("name"),
        "apprise_url": form.get("apprise_url"),
        "enabled": form.flag("enabled"),
        "min_severity": form.get("min_severity") or Severity.HIGH.value,
        "only_affected": form.flag("only_affected"),
        "kev_only": form.flag("kev_only"),
        "tags": form.words("tags"),
        "immediate": form.flag("immediate"),
        "digest": form.flag("digest"),
    }


def _notifications_page(request: Request, session: SessionDep, **extra: Any) -> Response:
    return render(
        request,
        "notifications.html",
        {
            "targets": notifications_api.list_targets(session),
            "severities": [s for s in Severity if s != Severity.UNKNOWN],
            **extra,
        },
        status_code=422 if extra.get("error") else 200,
    )


@router.get("/notifications")
def notifications(request: Request, session: SessionDep) -> Response:
    return _notifications_page(request, session)


@router.post("/notifications")
async def target_create(request: Request, session: SessionDep) -> Response:
    form = await checked_form(request)
    try:
        created = notifications_api.create_target(
            TargetCreate.model_validate(_target_fields(form)), session
        )
    except FAILURES as exc:
        session.rollback()
        values = form.values()
        values.pop("apprise_url", None)  # don't echo the secret back into the page
        return _notifications_page(request, session, error=error_text(exc), form=values)
    return see_other("/notifications", ok=f"Target {created.name} added. Send a test message.")


@router.get("/notifications/{target_id}")
def target_detail(target_id: int, request: Request, session: SessionDep) -> Response:
    target = notifications_api.get_target(target_id, session)
    return render(
        request,
        "target.html",
        {"t": target, "severities": [s for s in Severity if s != Severity.UNKNOWN]},
    )


@router.post("/notifications/{target_id}")
async def target_update(target_id: int, request: Request, session: SessionDep) -> Response:
    form = await checked_form(request)
    fields = _target_fields(form)
    if not fields["apprise_url"]:
        del fields["apprise_url"]  # empty means: keep the stored URL
    try:
        notifications_api.update_target(target_id, TargetUpdate.model_validate(fields), session)
    except FAILURES as exc:
        session.rollback()
        return see_other(f"/notifications/{target_id}", error=error_text(exc))
    return see_other("/notifications", ok="Saved.")


@router.post("/notifications/{target_id}/test")
async def target_test(target_id: int, request: Request, session: SessionDep) -> Response:
    await checked_form(request)
    result = notifications_api.test_target(target_id, session)
    if result.ok:
        return see_other("/notifications", ok="Test message sent.")
    return see_other("/notifications", error=f"Test failed: {result.error}")


@router.post("/notifications/{target_id}/delete")
async def target_delete(target_id: int, request: Request, session: SessionDep) -> Response:
    await checked_form(request)
    notifications_api.delete_target(target_id, session)
    return see_other("/notifications", ok="Target deleted.")


@router.post("/digest")
async def digest_now(request: Request, session: SessionDep) -> Response:
    await checked_form(request)
    result = settings_api.send_digest_now(request, session)
    return see_other("/notifications", ok=f"Digest sent to {result.delivered} target(s).")


# --- runs ---------------------------------------------------------------------------------------


@router.get("/runs")
def runs(request: Request, session: SessionDep) -> Response:
    return render(request, "runs.html", {"runs": runs_api.list_runs(session, limit=50)})


@router.get("/runs/{run_id}")
def run_detail(run_id: int, request: Request, session: SessionDep) -> Response:
    run: RunOut = runs_api.get_run(run_id, session)
    return render(request, "run.html", {"run": run})


@router.post("/runs")
async def run_start(request: Request, session: SessionDep, user: UiUser) -> Response:
    await checked_form(request)
    try:
        run = runs_api.create_run(request, user, session, None)
    except FAILURES as exc:
        return see_other("/runs", error=error_text(exc))
    return see_other(f"/runs/{run.id}", ok="Fetch started.")


# --- settings and tokens ------------------------------------------------------------------------


def _settings_page(request: Request, session: SessionDep, **extra: Any) -> Response:
    tokens = [
        TokenOut.model_validate(t)
        for t in session.scalars(select(ApiToken).order_by(ApiToken.name))
    ]
    return render(
        request,
        "settings.html",
        {
            "s": settings_api.get_settings(request, session),
            "tokens": tokens,
            "severities": [s for s in Severity if s != Severity.UNKNOWN],
            "github_repos": session.scalar(
                select(func.count()).select_from(Product).where(Product.github_repo.is_not(None))
            ),
            "has_github_token": request.app.state.settings.github_token is not None,
            "has_nvd_key": request.app.state.settings.nvd_api_key is not None,
            **extra,
        },
        status_code=422 if extra.get("error") else 200,
    )


@router.get("/settings")
def settings_page(request: Request, session: SessionDep) -> Response:
    return _settings_page(request, session)


@router.post("/settings")
async def settings_update(request: Request, session: SessionDep) -> Response:
    form = await checked_form(request)
    try:
        body = SettingsUpdate.model_validate(
            {k: form.get(k) for k in SettingsUpdate.model_fields if form.get(k) is not None}
        )
        settings_api.update_settings(request, body, session)
    except FAILURES as exc:
        return _settings_page(request, session, error=error_text(exc))
    return see_other("/settings", ok="Settings saved; the schedule is updated.")


@router.post("/tokens")
async def token_create(request: Request, session: SessionDep, user: UiUser) -> Response:
    form = await checked_form(request)
    name = form.get("name")
    if not name or len(name) > 100:
        return _settings_page(request, session, error="token name: 1 to 100 characters")
    if session.scalar(select(ApiToken).where(ApiToken.name == name)) is not None:
        return _settings_page(request, session, error=f"a token named '{name}' exists")
    token = new_token()
    session.add(
        ApiToken(name=name, token_hash=hash_token(token), prefix=token[:9], created_by=user.name)
    )
    session.commit()
    # Rendered directly (no redirect) so the secret never lands in a URL or history entry.
    response = _settings_page(request, session, new_token=token, new_token_name=name)
    response.headers["Cache-Control"] = "no-store"
    return response


@router.post("/tokens/{token_id}/delete")
async def token_delete(token_id: int, request: Request, session: SessionDep) -> Response:
    await checked_form(request)
    token = session.get(ApiToken, token_id)
    if token is None:
        raise _not_found("token")
    session.delete(token)
    session.commit()
    return see_other("/settings", ok=f"Token {token.name} revoked.")


# --- about --------------------------------------------------------------------------------------


@router.get("/about")
def about(request: Request, session: SessionDep) -> Response:
    targets = session.scalar(select(func.count()).select_from(NotificationTarget))
    return render(request, "about.html", {"targets": targets})
