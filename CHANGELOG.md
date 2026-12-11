# Changelog

All notable changes to duckCVE. Versions follow [Semantic Versioning](https://semver.org/);
before 1.0, a minor version may change the API or the database schema (migrations run at start).

Each release publishes the image `ghcr.io/gummientchen/duckcve:<version>` for amd64 and arm64.
The section of a release below is also its release note on GitHub.

## [0.2.2] - 2026-12-12

### Changed

- When NVD matches a product without any version, duckCVE now uses the version range that the vendor gave
  with the CVE, if it is for the same product and can be read. Such findings were always `unclear`, e.g. a
  Microsoft Edge CVE that was fixed many releases ago.

## [0.2.1] - 2026-12-12

### Fixed

- GitHub advisories for Go projects that publish version 2 and later without the `/vN` module suffix
  (Portainer, Moby, containerd) were read as "not affected" for every version from 2.0 on. The next run
  corrects stored advisories and adds the missing findings. They count as new, so they can trigger alerts.
- GitHub advisories with several entries for one package: an entry without a fix (`>= 2.39.0`) now ends at
  the package's highest fix, and `< 26.0.0` next to `< 25.0.5` no longer matches the fixed 25.0.9.
- Acknowledging, reopening or dismissing a finding scrolled the page back to the top, and could move the
  finding to another place on the overview. Both now stay where they were.

## [0.2.0] - 2026-12-11

### Added

- `clients/windows`: a PowerShell script that reports a PC's Windows build and app versions to duckCVE
  every day.

### Changed

- CVEs older than two years that NVD lists without any version no longer show on the overview or in
  notifications, unless they are known exploited. They are still listed as `unclear` findings.

### Fixed

- Products watched by keywords never got any findings: matches without version data were read as "not
  affected" instead of unclear. The same went for GitHub and OSV advisories that list no versions.
- Findings of disabled installations still counted as open and showed on the overview and in
  notifications. They are kept, but only count again once the installation is enabled.
- Some hand-typed version ranges in GitHub advisories (`2025.1.4<`, `1.2.x`, `2.0-2.5`) were read as
  one exact version, so every installation came out as "not affected". They now count as "everything
  before the fix", or as unclear when no fix is listed. `≤` and `≥` are understood.

## [0.1.4] - 2026-12-10

### Fixed

- Alerts linked to the finding in the API (`/api/v1/findings/{id}`), a leftover from before the web UI.
  They now link to its web page (`/findings/{id}`). Behind a proxy that keeps `/api` out of forward
  auth, the old link returned 401.

### Changed

- The digest ends with a link to all findings, when `DUCKCVE_BASE_URL` is set.

## [0.1.3] - 2026-12-10

### Fixed

- The notification table showed the full Apprise URL with all of Apprise's default options, which
  pushed the Test and Delete buttons off screen. It now shows the URL without its options; the
  target's own page still shows them. Action buttons no longer wrap or get cut off.

## [0.1.2] - 2026-12-10

### Fixed

- Behind a TLS-terminating reverse proxy, the web UI had no styling: the stylesheet and script were
  linked with absolute `http://` URLs, which browsers block on an HTTPS page. They are now linked by
  path.

## [0.1.1] - 2026-12-10

### Changed

- The image runs on Python 3.15.0 (was 3.14.11) and is built with uv 0.13.14.

## [0.1.0] - 2026-12-10

First release.

- Watch products through the GitHub Advisory Database, NVD (CPE or keyword), and OSV, with CISA KEV
  and FIRST EPSS for exploitation data.
- Installations with versions set by hand or through the API, "uses" links between them (for
  example an app and its database), and tags.
- Findings with a version check (affected, not affected, unclear), states (new, acknowledged,
  not affected, resolved) and an overview of what needs attention.
- Notifications through Apprise: immediate alerts for critical and known-exploited findings, a daily
  digest for the rest; rules per target.
- Web UI behind a forward-auth reverse proxy; REST API with tokens; cron schedule and thresholds
  editable at runtime.

[0.2.2]: https://github.com/Gummientchen/duckcve/releases/tag/v0.2.2
[0.2.1]: https://github.com/Gummientchen/duckcve/releases/tag/v0.2.1
[0.2.0]: https://github.com/Gummientchen/duckcve/releases/tag/v0.2.0
[0.1.4]: https://github.com/Gummientchen/duckcve/releases/tag/v0.1.4
[0.1.3]: https://github.com/Gummientchen/duckcve/releases/tag/v0.1.3
[0.1.2]: https://github.com/Gummientchen/duckcve/releases/tag/v0.1.2
[0.1.1]: https://github.com/Gummientchen/duckcve/releases/tag/v0.1.1
[0.1.0]: https://github.com/Gummientchen/duckcve/releases/tag/v0.1.0
