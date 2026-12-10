"""REST API, version 1. Every route requires an API token."""

from fastapi import APIRouter, Depends

from duckcve.api import (
    advisories,
    findings,
    installations,
    notifications,
    products,
    runs,
    settings,
    tags,
)
from duckcve.auth import require_token

router = APIRouter(prefix="/api/v1", dependencies=[Depends(require_token)])
router.include_router(products.router)
router.include_router(installations.router)
router.include_router(tags.router)
router.include_router(advisories.router)
router.include_router(findings.router)
router.include_router(runs.router)
router.include_router(notifications.router)
router.include_router(settings.router)
