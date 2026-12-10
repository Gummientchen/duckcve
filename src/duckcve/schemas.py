"""API request and response models."""

import re
from datetime import datetime
from typing import Annotated, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from duckcve.models import ProductKind, Severity

_GITHUB_REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_CPE_PREFIX = re.compile(r"^cpe:2\.3:[aho]:[^:]+:[^:]+(?::.*)?$")
_OSV_PACKAGE = re.compile(r"^[^/]+/.+$")
_TAG = re.compile(r"^[a-z0-9][a-z0-9:._/-]{0,99}$")


def _github_repo(value: str) -> str:
    if not _GITHUB_REPO.match(value):
        raise ValueError("must look like 'owner/repo'")
    return value


def _cpe(value: str) -> str:
    if not _CPE_PREFIX.match(value):
        raise ValueError("must be a CPE 2.3 name like 'cpe:2.3:a:vendor:product'")
    return value


def _osv_package(value: str) -> str:
    if not _OSV_PACKAGE.match(value):
        raise ValueError("must look like 'Ecosystem/name', e.g. 'PyPI/django'")
    return value


def _tag(value: str) -> str:
    value = value.strip().lower()
    if not _TAG.match(value):
        raise ValueError(
            "tags are lowercase letters, digits and ':._/-', starting with a letter or digit"
        )
    return value


GitHubRepo = Annotated[str, AfterValidator(_github_repo)]
Cpe = Annotated[str, AfterValidator(_cpe)]
OsvPackage = Annotated[str, AfterValidator(_osv_package)]
TagName = Annotated[str, AfterValidator(_tag)]
Name = Annotated[str, Field(min_length=1, max_length=200)]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# --- products ---------------------------------------------------------------------------------


class _ProductSources(_Strict):
    github_repo: GitHubRepo | None = None
    nvd_cpe: Cpe | None = None
    osv_package: OsvPackage | None = None
    keywords: list[Annotated[str, Field(min_length=2, max_length=100)]] | None = None


class ProductCreate(_ProductSources):
    name: Name
    vendor: Annotated[str, Field(max_length=200)] | None = None
    kind: ProductKind = ProductKind.APP
    homepage: Annotated[str, Field(max_length=500)] | None = None
    notes: str | None = None

    @model_validator(mode="after")
    def _needs_a_source(self) -> Self:
        if not (self.github_repo or self.nvd_cpe or self.osv_package or self.keywords):
            raise ValueError(
                "a product needs at least one advisory source: "
                "github_repo, nvd_cpe, osv_package or keywords"
            )
        return self


class ProductUpdate(_ProductSources):
    name: Name | None = None
    vendor: Annotated[str, Field(max_length=200)] | None = None
    kind: ProductKind | None = None
    homepage: Annotated[str, Field(max_length=500)] | None = None
    notes: str | None = None


class ProductOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    vendor: str | None
    kind: ProductKind
    github_repo: str | None
    nvd_cpe: str | None
    osv_package: str | None
    keywords: list[str]
    homepage: str | None
    notes: str | None
    created_at: datetime
    updated_at: datetime


# --- installations ----------------------------------------------------------------------------


class InstallationCreate(_Strict):
    product_id: int
    label: Name
    version: Annotated[str, Field(min_length=1, max_length=100)] | None = None
    uses: list[int] = Field(default_factory=list, description="ids of installations this one uses")
    tags: list[TagName] = Field(default_factory=list)
    enabled: bool = True
    notes: str | None = None


class InstallationUpdate(_Strict):
    """Partial update. Lists (``uses``, ``tags``) replace the current list when given."""

    product_id: int | None = None
    label: Name | None = None
    version: Annotated[str, Field(min_length=1, max_length=100)] | None = None
    uses: list[int] | None = None
    tags: list[TagName] | None = None
    enabled: bool | None = None
    notes: str | None = None


class InstallationRef(BaseModel):
    id: int
    label: str
    product: str
    version: str | None


class InstallationOut(BaseModel):
    id: int
    label: str
    product_id: int
    product: str
    version: str | None
    version_updated_at: datetime | None
    version_updated_by: str | None
    enabled: bool
    notes: str | None
    tags: list[str]
    uses: list[InstallationRef]
    used_by: list[InstallationRef]
    created_at: datetime
    updated_at: datetime


class ImpactPath(BaseModel):
    """One path from the installation up to a top-level installation that is put at risk."""

    top: InstallationRef
    path: list[InstallationRef] = Field(
        description="from the top-level installation down to the queried one"
    )
    tags: list[str] = Field(description="union of the tags of every installation on the path")


class ImpactOut(BaseModel):
    installation: InstallationRef
    paths: list[ImpactPath]


class TagOut(BaseModel):
    name: str
    installations: int


# --- tokens -----------------------------------------------------------------------------------


class TokenCreate(_Strict):
    name: Annotated[str, Field(min_length=1, max_length=100)]


class TokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    prefix: str
    created_at: datetime
    created_by: str | None
    last_used_at: datetime | None


class TokenCreated(TokenOut):
    token: str = Field(description="the secret token; shown only once")


# --- advisories and findings ------------------------------------------------------------------


class AdvisoryRecordOut(BaseModel):
    source: str
    source_id: str
    product: str
    url: str | None
    severity: str
    score: float | None
    affected: dict[str, object]
    published: datetime | None
    modified: datetime | None


class AdvisoryBrief(BaseModel):
    key: str
    aliases: list[str]
    title: str | None
    severity: str
    score: float | None
    kev: bool = Field(description="listed in CISA's Known Exploited Vulnerabilities catalog")
    known_ransomware: bool
    epss: float | None = Field(description="probability of exploitation in the next 30 days")
    epss_percentile: float | None
    published: datetime | None
    modified: datetime | None
    urls: list[str]


class AdvisoryOut(AdvisoryBrief):
    summary: str | None
    records: list[AdvisoryRecordOut]


class FindingOut(BaseModel):
    id: int
    state: str
    affected: str = Field(description="yes, no or unclear")
    evaluated_version: str | None
    fixed_versions: list[str]
    fix_version: str | None = Field(
        description="the version to update to: lowest fix above the running one, same major if any"
    )
    baseline: bool = Field(description="found during the product's first fetch; not notified")
    first_seen: datetime
    state_changed_at: datetime
    state_changed_by: str | None
    installation: InstallationRef
    advisory: AdvisoryBrief
    impact: list[ImpactPath]


class FindingUpdate(_Strict):
    state: Annotated[str, Field(pattern="^(new|acknowledged|not_affected)$")]


class RunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    trigger: str
    status: str
    started_at: datetime
    finished_at: datetime | None
    results: list[dict[str, object]]


class RunCreate(_Strict):
    product_ids: list[int] | None = Field(
        default=None, description="only fetch these products; all when omitted"
    )


# --- notifications, settings, overview --------------------------------------------------------


class _TargetFields(_Strict):
    enabled: bool | None = None
    min_severity: Severity | None = None
    only_affected: bool | None = None
    kev_only: bool | None = None
    tags: list[TagName] | None = None
    immediate: bool | None = Field(default=None, description="receive immediate alerts")
    digest: bool | None = Field(default=None, description="receive the daily digest")


class TargetCreate(_TargetFields):
    name: Annotated[str, Field(min_length=1, max_length=100)]
    apprise_url: Annotated[
        str,
        Field(
            min_length=4,
            description="Apprise URL, e.g. discord://webhook_id/webhook_token or mailtos://...",
        ),
    ]


class TargetUpdate(_TargetFields):
    name: Annotated[str, Field(min_length=1, max_length=100)] | None = None
    apprise_url: Annotated[str, Field(min_length=4)] | None = None


class TargetOut(BaseModel):
    id: int
    name: str
    url: str = Field(description="the Apprise URL with secrets hidden")
    enabled: bool
    min_severity: Severity
    only_affected: bool
    kev_only: bool
    tags: list[str]
    immediate: bool
    digest: bool
    last_sent_at: datetime | None
    last_error: str | None


class TestResult(BaseModel):
    ok: bool
    error: str | None


class SettingsOut(BaseModel):
    fetch_cron: str
    digest_cron: str
    timezone: str
    min_severity: Severity
    epss_threshold: float
    public_tag: str
    next_fetch: datetime | None = Field(description="null when the scheduler is off")
    next_digest: datetime | None


class SettingsUpdate(_Strict):
    fetch_cron: str | None = None
    digest_cron: str | None = None
    timezone: str | None = None
    min_severity: Severity | None = None
    epss_threshold: Annotated[float, Field(ge=0, le=1)] | None = None
    public_tag: TagName | None = None


class OverviewItem(FindingOut):
    urgent: bool = Field(description="critical or known exploited: alerted immediately")
    public: bool = Field(description="an installation on the impact chain carries the public tag")


class SendResult(BaseModel):
    delivered: int
