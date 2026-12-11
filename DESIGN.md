# duckCVE: design

A small self-hosted app that watches CVEs and security advisories for the software you run,
and tells you when one actually matters, and to what.

It is meant as a light alternative to running OpenCVE yourself (Airflow, Postgres, Redis and tens of GB of
local CVE data): one container, one SQLite file, and the public advisory APIs.

Status: everything below is built, in the web UI and the API.

## Goals

- Watch **anything**: self-hosted apps, libraries, databases, firmware, desktop software.
- Know **where** each watched thing is used, so a CVE in a library points at the app it puts at risk.
- One **overview** of the findings that matter, not a feed of everything.
- **Notifications** through Apprise (Discord, email, ...) that carry enough context to judge urgency
  without opening the app.
- Everything is editable in the **web UI** and through a documented **API**, so scripts and agents can keep
  versions current after updates.
- **Starts empty.** No built-in product list; every instance adds its own products.

## Non-goals (first version)

- No scanning: no image or library scanner (Trivy-style), no auto-detection of running versions.
  Products and versions are entered in the UI or through the API.
- No OS package tracking; distributions' own update tooling covers that.
- No user management. Access to the UI is decided by the reverse proxy in front of it.

## Decisions

| Topic | Decision |
|---|---|
| Running versions | Entered in the UI or through the API. |
| UI auth | No login of its own. Runs behind a reverse proxy with forward auth (authentik, Authelia, oauth2-proxy, ...). See "Security". |
| API auth | API tokens (`Authorization: Bearer ...`), managed in the UI. The API path can be routed without forward auth. |
| Exposure | Meant for internal networks. |
| Alerts | Critical and known-exploited (CISA KEV) findings go out immediately; all other important findings go into one daily digest. |
| Notifications | Apprise library inside the app; targets managed in the UI, stored masked, with a "send test" button. |
| Schedule | Cron expressions, editable in the UI, plus "run now" and a run history. |

## Data model

The key split is **Product** (what the software is) versus **Installation** (where it runs, at which version).
One product can be installed several times at different versions. Example: Postgres 15 under app A and
Postgres 16 under apps B and C. A CVE that only affects Postgres `< 16` must point at app A's database,
not at "Postgres" in general.

### Product
What a thing is, and how to find advisories for it. Every source is optional; a product needs at least one.

- name, vendor, kind (`app`, `library`, `database`, `firmware`, `os`, `other`)
- `github_repo` (e.g. `owner/repo`): GitHub security advisories
- `nvd_cpe` (e.g. `cpe:2.3:a:vendor:product`): NIST NVD
- `osv_package` (ecosystem + name, e.g. `PyPI/django`): OSV.dev, for libraries
- `keywords`: fallback NVD keyword search when there is no CPE (firmware, niche software)
- notes, homepage link

### Installation
One place where a product runs.

- product, label (e.g. "paperless DB"), **version**, version_updated_at, version_updated_by (`ui`, `api:<token name>`)
- **used_by**: optional links to other installations. Example: the `django 5.2.4` installation is used by the
  `paperless-ngx 3.5.1` installation. This is the "where is it used" chain; the overview and every notification
  show it as `paperless-ngx 3.5.1 ← django 5.2.4`. Cycles are rejected.
- **tags**: free-form labels for grouping, filtering and ranking, e.g. `host:server1`, `stack:media`,
  `exposure:public`, `critical`. Tags answer "show me everything on host X"; `used_by` answers
  "which app does this library put at risk". Both are needed.
- enabled (stop watching without deleting)

Tags on an installation also apply, for ranking, to everything it uses: a library used by an
`exposure:public` app counts as public.

### Advisory
One vulnerability, merged across sources by its aliases (CVE, GHSA, OSV ids).

- ids/aliases, title, summary, severity + CVSS score, published, modified
- affected ranges and fixed versions per product
- KEV flag, EPSS score
- source links

### Finding
An advisory applied to one installation. Only created when the answer is `yes` or `unclear`,
and only for installations with a version (without one, every advisory would be `unclear`).
When several sources disagree, a definite answer beats `unclear`, and any `yes` wins.
Findings from a product's first fetch, a new installation, or an installation's first version are
marked `baseline` and will not be notified.

- affected: `yes` / `no` / `unclear` (the version could not be compared, e.g. firmware version strings)
- state: `new` → `acknowledged` → `resolved`, or `not_affected` (set by hand after checking)
- auto-resolves when the installation's version moves past the fixed version
- notified_at (immediate alert and/or digest)

### Other
- NotificationTarget: name, Apprise URL (secret, stored masked), rules (minimum severity, only affected,
  KEV only, tag filter), enabled
- Settings: fetch cron, digest cron, importance thresholds
- Run: started, finished, per-source result and errors
- ApiToken: name, hash (the token itself is shown once), created, last used

## "Important"

A finding shows on the overview, and counts for alerts, when:

1. it belongs to an enabled installation,
2. affected is `yes` or `unclear`, and
3. severity is high or critical, **or** it is on the KEV list, **or** its EPSS score is above the threshold.

Exception: an `unclear` finding whose only source is an NVD entry without any version, for a CVE published
more than two years ago, counts only when it is on the KEV list. No update could ever resolve it.

Ranking within the overview: KEV first, then exposure (`exposure:public` on the installation or anything
up its `used_by` chain), then CVSS, then EPSS. Thresholds and the exposure tag name are settings.

## Notifications

Every message must let the reader judge urgency without opening the app:

- CVE/GHSA id with link, title, severity + CVSS, KEV flag, EPSS score
- the **impact chain**: the top-level installations at risk, e.g. `paperless-ngx 3.5.1 ← django 5.2.4`
- the installations' tags (so `exposure:public` is visible)
- affected range, the running version and the fixed version ("update django to ≥ 5.2.5")
- `unclear` findings say so explicitly

The daily digest groups findings by top-level installation, most urgent first.

## Data sources

All are JSON APIs; no web scraping.

| Source | Use | Notes |
|---|---|---|
| GitHub security advisories (`/repos/{repo}/security-advisories`) | main source for projects on GitHub | fast, published by the maintainers, has version ranges (hand-typed, sometimes messy) |
| NIST NVD API 2.0 | products without GitHub, firmware, anything with a CPE | slow: in a Dec 2026 spot check it was months behind GitHub for one project. Date-range queries returned 404 in a quick test; query per CPE and diff against stored data. Optional NVD API key raises the rate limit. |
| OSV.dev | libraries (PyPI, npm, Go, ...) | aggregates GHSA and others per package |
| CISA KEV | known-exploited flag | one JSON file, refreshed daily |
| FIRST EPSS | exploit probability | daily scores per CVE |

The "add product" form searches NVD's CPE dictionary and GitHub so users don't need to know ID formats.
Fetchers respect rate limits and back off; a failing source is reported in the run history and does not
stop the others.

## Security

The app holds notification secrets (Apprise URLs) and API tokens, so the UI must never be open by accident.

- `DUCKCVE_AUTH_MODE`, required, no default:
  - `proxy`: UI requests must carry the user header set by the forward-auth proxy (configurable, e.g.
    `X-authentik-username`, `Remote-User`) **and** come from a trusted proxy address (configurable CIDRs).
    Anything else gets 401. The proxy **must overwrite** a client-supplied copy of that header
    (authentik's `authResponseHeaders` and Authelia do).
  - `none`: no UI auth at all, for local testing. Logged loudly at startup.
- API: tokens only, hashed at rest, compared in constant time.
- Secrets (Apprise URLs, NVD/GitHub API keys) are never returned in full by the API or shown in the UI.
- No outbound requests except to the configured sources and notification targets.
- Web UI forms: CSRF token (double-submit cookie, `SameSite=Strict`) plus an `Origin` check. Strict
  Content-Security-Policy (`'self'` only, no inline scripts or styles), `X-Frame-Options: DENY`,
  `nosniff`. Redirect targets are checked to be local paths. New API tokens are shown once, in the
  response body, never in a URL.

## Tech

- Python, FastAPI (API + OpenAPI docs), server-rendered pages with Jinja and plain HTML forms (no JS framework, no build step),
  SQLite on one volume with migrations (Alembic), APScheduler with cron triggers, Apprise as a library.
- One container image, published to GHCR by GitHub Actions on version tags (SemVer), never `latest` only.
- Example `compose.yaml` in the repo; deployment specifics of any one homelab stay out of this repo.

## Repository practices (public repo)

- Layout: `src/duckcve/` (package), `tests/`, `docs/`, `pyproject.toml`, `compose.yaml`, `Dockerfile`.
- Tooling: ruff (lint + format), mypy or pyright, pytest; the same checks run in CI on every push and PR.
- Dependencies pinned with a lock file; Dependabot or Renovate for updates; base image pinned by digest.
- Files: `README.md`, `LICENSE`, `SECURITY.md` (how to report vulnerabilities), `CHANGELOG.md`,
  later `CONTRIBUTING.md`.
- No secrets, hostnames or personal data in the repo; test fixtures use made-up products and recorded
  API responses.
- Commits use the maintainer's GitHub no-reply address.
- License: MIT. Dependencies must have permissive licenses (MIT, BSD, Apache-2.0, ISC, 0BSD, PSF);
  no GPL/AGPL dependencies, so the image can be shipped under MIT without conditions. CI checks this.
- The UI's about page and the README carry the data attributions: the NVD notice ("This product uses the
  NVD API but is not endorsed or certified by the NVD"), and CC BY 4.0 credit for the GitHub Advisory Database.

