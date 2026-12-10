# cve-watch

Self-hosted CVE and security advisory watcher for the software you run.

You list the products you use and the versions you run; cve-watch checks public advisory sources
(GitHub security advisories, NIST NVD, OSV.dev, CISA KEV, EPSS) on a schedule, shows the findings that
actually affect you, and sends notifications through [Apprise](https://github.com/caronc/apprise)
(Discord, email and many more).

> **Status:** design phase. Nothing is usable yet. See [DESIGN.md](DESIGN.md).

## Planned features

- Web UI and REST API for products, installations, notification targets and schedules
- "Where is it used" links: a CVE in a library shows which of your apps it puts at risk
- Tags for grouping and ranking (e.g. `exposure:public`)
- Immediate alerts for critical and known-exploited vulnerabilities, a daily digest for the rest
- One container, SQLite, no external database

## Data sources and attribution

cve-watch fetches data at runtime; it does not ship any of it.

- This product uses the NVD API but is not endorsed or certified by the NVD.
- [GitHub Advisory Database](https://github.com/github/advisory-database), licensed under CC BY 4.0.
- [OSV.dev](https://osv.dev), with data under the licenses of its individual sources.
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).
- [EPSS](https://www.first.org/epss/) by FIRST.

## License

[MIT](LICENSE).

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
