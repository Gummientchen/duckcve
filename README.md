# duckCVE

Self-hosted CVE and security advisory watcher for the software you run.

You list the products you use and the versions you run; duckCVE checks public advisory sources
(GitHub security advisories, NIST NVD, OSV.dev, CISA KEV, EPSS) on a schedule, shows the findings that
actually affect you, and sends notifications through [Apprise](https://github.com/caronc/apprise)
(Discord, email and many more).

> **Status:** early development. The API for products, installations and tags works; advisory
> fetching, notifications and the web UI are not built yet. See [DESIGN.md](DESIGN.md).

## Planned features

- Web UI and REST API for products, installations, notification targets and schedules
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

Then open http://127.0.0.1:8000/api/docs. `DUCKCVE_AUTH_MODE=none` turns off all authentication;
use it only on your own machine.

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

The proxy must overwrite any client-supplied copy of the user header. Route `/api` without forward
auth; it only accepts API tokens.

Create an API token:

```sh
docker compose exec duckcve duckcve token create my-script
```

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
