"""Fake advisory APIs for tests: an httpx2 MockTransport that routes by URL."""

import json
from dataclasses import dataclass, field
from typing import Any

import httpx2


@dataclass
class FakeApis:
    github: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    osv: dict[tuple[str, str], list[dict[str, Any]]] = field(default_factory=dict)
    nvd_cpe: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    nvd_keyword: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    kev: list[dict[str, Any]] = field(default_factory=list)
    epss: dict[str, float] = field(default_factory=dict)
    fail: set[str] = field(default_factory=set)
    """Hosts that answer with HTTP 500."""
    requests: list[httpx2.Request] = field(default_factory=list)

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        host, path = request.url.host, request.url.path
        if host in self.fail:
            return httpx2.Response(500)
        if host == "api.github.com" and path.endswith("/security-advisories"):
            repo = path.removeprefix("/repos/").removesuffix("/security-advisories")
            return httpx2.Response(200, json=self.github.get(repo, []))
        if host == "api.osv.dev":
            body = json.loads(request.content)
            key = (body["package"]["ecosystem"], body["package"]["name"])
            return httpx2.Response(200, json={"vulns": self.osv.get(key, [])})
        if host == "services.nvd.nist.gov":
            cpe = request.url.params.get("virtualMatchString", "")
            word = request.url.params.get("keywordSearch", "")
            found = self.nvd_cpe.get(cpe, []) + self.nvd_keyword.get(word, [])
            items = [{"cve": c} for c in found]
            return httpx2.Response(
                200,
                json={
                    "resultsPerPage": len(items),
                    "totalResults": len(items),
                    "vulnerabilities": items,
                },
            )
        if host == "www.cisa.gov":
            return httpx2.Response(200, json={"vulnerabilities": self.kev})
        if host == "api.first.org":
            wanted = request.url.params.get("cve", "").split(",")
            data = [
                {"cve": c, "epss": str(self.epss[c]), "percentile": "0.9"}
                for c in wanted
                if c in self.epss
            ]
            return httpx2.Response(200, json={"data": data})
        return httpx2.Response(404)

    def client(self) -> httpx2.Client:
        return httpx2.Client(transport=httpx2.MockTransport(self.handler))


def ghsa(
    ghsa_id: str,
    vulnerable: str,
    patched: str | None = None,
    *,
    cve_id: str | None = None,
    severity: str = "high",
    score: float | None = 7.5,
) -> dict[str, Any]:
    return {
        "ghsa_id": ghsa_id,
        "cve_id": cve_id,
        "summary": f"Problem {ghsa_id}",
        "description": "Details.",
        "severity": severity,
        "cvss_severities": {"cvss_v3": {"score": score}, "cvss_v4": {"score": None}},
        "html_url": f"https://github.com/example/advisories/{ghsa_id}",
        "published_at": "2026-11-25T10:00:00Z",
        "updated_at": "2026-11-26T10:00:00Z",
        "state": "published",
        "withdrawn_at": None,
        "vulnerabilities": [
            {
                "package": {"name": "x"},
                "vulnerable_version_range": vulnerable,
                "patched_versions": patched,
            }
        ],
    }
