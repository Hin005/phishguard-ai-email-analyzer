from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class AttachmentInfo:
    filename: str
    content_type: str
    size: int


@dataclass(frozen=True)
class EmailMessageData:
    path: str
    subject: str
    sender: str
    reply_to: str
    recipients: list[str]
    date: str
    message_id: str
    authentication_results: str
    text: str
    html: str
    attachments: list[AttachmentInfo] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class UrlFinding:
    url: str
    domain: str
    scheme: str
    is_ip_host: bool
    is_shortener: bool


@dataclass(frozen=True)
class Signal:
    signal_id: str
    title: str
    weight: int
    severity: str
    evidence: str
    recommendation: str


@dataclass(frozen=True)
class EmailAnalysis:
    file: str
    verdict: str
    risk_score: int
    subject: str
    sender: str
    reply_to: str
    url_count: int
    attachment_count: int
    extracted_urls: list[UrlFinding]
    signals: list[Signal]
    analyzed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["analyzed_at"] = self.analyzed_at.isoformat()
        return data
