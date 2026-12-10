"""FIRST EPSS: the daily probability that a CVE will be exploited in the next 30 days."""

from collections.abc import Iterable

import httpx2

from duckcve.sources import request_json

API = "https://api.first.org/data/v1/epss"
BATCH = 100


def fetch(client: httpx2.Client, cve_ids: Iterable[str]) -> dict[str, tuple[float, float]]:
    """``{cve_id: (epss, percentile)}`` for the CVEs FIRST knows."""
    ids = sorted({c for c in cve_ids if c.startswith("CVE-")})
    scores: dict[str, tuple[float, float]] = {}
    for i in range(0, len(ids), BATCH):
        batch = ids[i : i + BATCH]
        data, _ = request_json(
            client, "GET", API, params={"cve": ",".join(batch), "limit": len(batch)}
        )
        for row in data.get("data") or []:
            try:
                scores[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
            except KeyError, TypeError, ValueError:
                continue
    return scores
