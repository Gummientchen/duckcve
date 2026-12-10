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

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.
