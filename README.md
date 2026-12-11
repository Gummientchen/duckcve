# duckCVE

Self-hosted CVE and security advisory watcher for the software you run.

You list the products you use and the versions you run; duckCVE checks public advisory sources
(GitHub security advisories, NIST NVD, OSV.dev, CISA KEV, EPSS) on a schedule, shows the findings that
actually affect you, and sends notifications through [Apprise](https://github.com/caronc/apprise)
(Discord, email and many more).

> **Status:** early development, not released yet. The web UI and the API cover everything:
> products, installations, advisory fetching, findings, notifications and the schedule.
> See [DESIGN.md](DESIGN.md).

## Features

- Web UI and REST API for products, installations, findings, notification targets and the schedule
- "Where is it used" links: a CVE in a library shows which of your apps it puts at risk
- Tags for grouping and ranking (e.g. `exposure:public`)
- Immediate alerts for critical and known-exploited vulnerabilities, a daily digest for the rest
- One container, SQLite, no external database

## Running it

### Locally, for development

Needs [uv](https://docs.astral.sh/uv/).

```sh
uv sync
DUCKCVE_AUTH_MODE=none DUCKCVE_DATABASE_URL=sqlite:///data/dev.db uv run duckcve serve --host 127.0.0.1
```

Then open http://127.0.0.1:8000 for the web UI, or http://127.0.0.1:8000/api/docs for the API.
`DUCKCVE_AUTH_MODE=none` turns off all authentication; use it only on your own machine.

Checks: `uv run ruff format --check . && uv run ruff check . && uv run mypy && uv run pytest`

### With Docker

See [compose.yaml](compose.yaml). duckCVE expects a reverse proxy with forward auth in front of the
web UI and API tokens for `/api`:

| Variable | Meaning |
|---|---|
| `DUCKCVE_AUTH_MODE` | Required. `proxy` or `none` (testing only). |
| `DUCKCVE_PROXY_USER_HEADER` | Header carrying the user name set by the proxy. Default `Remote-User`. |
| `DUCKCVE_TRUSTED_PROXIES` | Comma-separated CIDRs the proxy connects from. The header is ignored from anywhere else. |
| `DUCKCVE_DATABASE_URL` | Default `sqlite:////data/duckcve.db`. |
| `DUCKCVE_GITHUB_TOKEN` | **Strongly recommended.** See [API keys](#api-keys-for-the-data-sources). |
| `DUCKCVE_NVD_API_KEY` | Recommended. See [API keys](#api-keys-for-the-data-sources). |
| `DUCKCVE_KEYWORD_LOOKBACK_DAYS` | How far back NVD keyword searches look. Default 365. |
| `DUCKCVE_BASE_URL` | Optional public URL of this instance, for links in notifications. |
| `DUCKCVE_SCHEDULER_ENABLED` | Run fetches and digests on schedule. Default `true`. |

The schedule and the importance thresholds are changed at runtime through `PATCH /api/v1/settings`
(defaults: fetch at 05:00, digest at 07:00, UTC).

The proxy must overwrite any client-supplied copy of the user header. Route `/api` without forward
auth; it only accepts API tokens.

### API keys for the data sources

duckCVE works without any keys, but set both. They are free and need no permissions.

**GitHub token (strongly recommended).** Without a token, GitHub allows only **60 requests per
hour** from your IP address, shared with everything else on it. Each watched GitHub repository costs
at least one request per fetch, so with a few dozen repositories a second fetch within the hour (a
"Fetch now" after the scheduled one, a more frequent schedule) runs out. The products that didn't
fit are marked failed for that run and keep their previous results until the next one. With a
token the limit is 5,000 per hour.

Create a [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new):
resource owner your account, repository access **"Public repositories"**, no permissions, and an
expiry date you will remember to renew. It can only read public data, so it is harmless if it
leaks.

**NVD API key (recommended).** [Request one](https://nvd.nist.gov/developers/request-an-api-key)
by email. Without a key NVD allows 5 requests per 30 seconds, so duckCVE waits 6.5 seconds
between requests; with a key it waits 0.7 seconds. A key makes fetches with many NVD products
(CPEs or keywords) much faster; NVD works without one.

Keep both out of `compose.yaml`, for example in an env file next to it (see the example):

```sh
# duckcve.env (chmod 600)
DUCKCVE_GITHUB_TOKEN=github_pat_...
DUCKCVE_NVD_API_KEY=...
```

The **Settings** page shows whether each key is set, and the log warns at startup when the GitHub
token is missing.

### API tokens

Create an API token for scripts:

```sh
docker compose exec duckcve duckcve token create my-script
```

### Windows PCs

[clients/windows](clients/windows/README.md) has a script that reports the Windows build and app
versions of a PC every day.

## How it works

1. Add a **product** with at least one source: a GitHub repo, an NVD CPE name
   (`cpe:2.3:a:vendor:product`), an OSV package (`PyPI/django`) or keywords.
2. Add an **installation** of it with the version you run. Link it to what uses it
   (`paperless` uses `django`) and tag it (`exposure:public`).
3. A **run** (`POST /api/v1/runs` or `duckcve fetch`) reads every source, merges reports of the
   same vulnerability by their ids (CVE, GHSA, OSV), and checks each installation's version against
   the affected ranges. Matches become **findings**: `yes`, or `unclear` when the version can't be
   compared. Findings resolve themselves when you update past the fixed version.
4. CISA's known-exploited list and FIRST's EPSS scores are added to every finding.

The first run for a product, and the first version set on an installation, only record what is
already known (`baseline: true`); notifications only cover what is new.

## Notifications

A finding is **important** when it is high or critical, known exploited (CISA KEV), or has an
EPSS score of 10 % or more. Important findings that are **critical or known exploited** are sent
immediately after the run that found them; the others go into one daily digest.
CVEs older than two years that NVD lists without any version are not important unless known
exploited: they stay `unclear` whatever you update to. They are still listed as findings.
`GET /api/v1/overview` lists the important open findings, most urgent first.

Add a target with any [Apprise URL](https://github.com/caronc/apprise/wiki) (Discord, email,
ntfy, Matrix, Telegram, ...), then send a test message:

```sh
curl -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "discord", "apprise_url": "discord://WEBHOOK_ID/WEBHOOK_TOKEN"}' \
  http://127.0.0.1:8000/api/v1/notification-targets
curl -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8000/api/v1/notification-targets/1/test
```

Each target can filter by minimum severity, known-exploited only, affected only (no `unclear`),
and tags (e.g. only `exposure:public`), and can opt out of alerts or the digest.
Apprise URLs contain secrets: the API only shows them masked, and the database volume should be
protected like any other secret store.

Every message names the impact chain, the tags along it, severity, KEV, EPSS and the version to
update to, for example:

> **Critical: CVE-2026-1234 in paperless**
> **paperless 3.5.1 ← django 5.2.4**
> SQL injection in QuerySet.annotate
> critical 9.8 · known exploited · EPSS 42%
> Fix: update django 5.2.4 → 5.2.17
> Tags: exposure:public

## Releases

See [CHANGELOG.md](CHANGELOG.md) and the [GitHub releases](https://github.com/Gummientchen/duckcve/releases).
Pin the image to a version; read the changelog before updating. To release: add a section for the
version to `CHANGELOG.md`, set `version` in `pyproject.toml`, commit, and push a tag `vX.Y.Z`. The
release workflow builds the image and publishes the GitHub release with that section as its notes.

## Data sources and attribution

duckCVE fetches data at runtime; it does not ship any of it.

- This product uses the NVD API but is not endorsed or certified by the NVD.
- [GitHub Advisory Database](https://github.com/github/advisory-database), licensed under CC BY 4.0.
- [OSV.dev](https://osv.dev), with data under the licenses of its individual sources.
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [EPSS](https://www.first.org/epss/) by FIRST.

## License

[MIT](LICENSE).

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
