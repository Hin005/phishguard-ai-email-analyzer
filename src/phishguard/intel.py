from __future__ import annotations

import csv
from pathlib import Path


class ThreatIntel:
    def __init__(self, domains: set[str] | None = None, urls: set[str] | None = None) -> None:
        self.domains = domains or set()
        self.urls = urls or set()

    @classmethod
    def from_csv(cls, path: str | Path | None) -> "ThreatIntel":
        if path is None:
            return cls()

        intel_path = Path(path)
        if not intel_path.exists():
            raise FileNotFoundError(intel_path)

        domains: set[str] = set()
        urls: set[str] = set()

        with intel_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                indicator_type = (row.get("type") or "").strip().lower()
                value = (row.get("value") or "").strip().lower()
                if not value:
                    continue
                if indicator_type == "domain":
                    domains.add(value)
                elif indicator_type == "url":
                    urls.add(value)

        return cls(domains=domains, urls=urls)

    def match_domain(self, domain: str) -> bool:
        return domain.lower() in self.domains

    def match_url(self, url: str) -> bool:
        return url.lower() in self.urls
