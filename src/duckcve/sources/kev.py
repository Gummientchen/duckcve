"""CISA Known Exploited Vulnerabilities catalog."""

from dataclasses import dataclass

import httpx2

from duckcve.sources import request_json

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@dataclass(frozen=True)
class KevItem:
    cve_id: str
    name: str | None
    date_added: str | None
    known_ransomware: bool


def fetch(client: httpx2.Client) -> list[KevItem]:
    data, _ = request_json(client, "GET", URL)
    return [
        KevItem(
            cve_id=item["cveID"],
            name=item.get("vulnerabilityName"),
            date_added=item.get("dateAdded"),
            known_ransomware=(item.get("knownRansomwareCampaignUse") or "").lower() == "known",
        )
        for item in data.get("vulnerabilities") or []
        if item.get("cveID")
    ]
