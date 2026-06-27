from __future__ import annotations

from pathlib import Path

from phishguard.features import (
    authentication_failures,
    brand_impersonation,
    extract_urls,
    has_domain_mismatch,
    registered_domain,
    reply_to_domain,
    risky_attachments,
    sender_domain,
    suspicious_keyword_hits,
)
from phishguard.intel import ThreatIntel
from phishguard.models import EmailAnalysis, EmailMessageData, Signal
from phishguard.parser import load_email_directory


def analyze_path(path: str | Path, intel: ThreatIntel | None = None) -> list[EmailAnalysis]:
    threat_intel = intel or ThreatIntel()
    return [analyze_email(message, threat_intel) for message in load_email_directory(path)]


def analyze_email(email_data: EmailMessageData, intel: ThreatIntel | None = None) -> EmailAnalysis:
    threat_intel = intel or ThreatIntel()
    urls = extract_urls(email_data)
    signals: list[Signal] = []

    _add_authentication_signals(email_data, signals)
    _add_url_signals(urls, threat_intel, signals)
    _add_sender_signals(email_data, urls, signals)
    _add_content_signals(email_data, urls, signals)
    _add_attachment_signals(email_data, signals)

    score = min(100, sum(signal.weight for signal in signals))
    verdict = verdict_from_score(score)

    return EmailAnalysis(
        file=email_data.path,
        verdict=verdict,
        risk_score=score,
        subject=email_data.subject,
        sender=email_data.sender,
        reply_to=email_data.reply_to,
        url_count=len(urls),
        attachment_count=len(email_data.attachments),
        extracted_urls=urls,
        signals=signals,
    )


def verdict_from_score(score: int) -> str:
    if score >= 80:
        return "malicious"
    if score >= 55:
        return "suspicious"
    if score >= 25:
        return "needs_review"
    return "benign"


def severity_from_weight(weight: int) -> str:
    if weight >= 30:
        return "critical"
    if weight >= 20:
        return "high"
    if weight >= 10:
        return "medium"
    return "low"


def make_signal(
    signal_id: str,
    title: str,
    weight: int,
    evidence: str,
    recommendation: str,
) -> Signal:
    return Signal(
        signal_id=signal_id,
        title=title,
        weight=weight,
        severity=severity_from_weight(weight),
        evidence=evidence,
        recommendation=recommendation,
    )


def _add_authentication_signals(email_data: EmailMessageData, signals: list[Signal]) -> None:
    failures = authentication_failures(email_data)
    if not failures:
        return
    signals.append(
        make_signal(
            "MAIL-001",
            "Email authentication failure",
            25,
            f"Authentication-Results contains failures for: {', '.join(failures)}.",
            "Quarantine the message and validate whether SPF, DKIM, and DMARC are correctly configured.",
        )
    )


def _add_url_signals(urls, intel: ThreatIntel, signals: list[Signal]) -> None:
    intel_hits = []
    ip_urls = []
    shorteners = []
    http_urls = []

    for item in urls:
        domain = registered_domain(item.domain)
        if intel.match_domain(domain) or intel.match_url(item.url):
            intel_hits.append(item.url)
        if item.is_ip_host:
            ip_urls.append(item.url)
        if item.is_shortener:
            shorteners.append(item.url)
        if item.scheme == "http":
            http_urls.append(item.url)

    if intel_hits:
        signals.append(
            make_signal(
                "MAIL-002",
                "Threat intelligence indicator matched",
                35,
                f"Matched known suspicious indicators: {', '.join(intel_hits[:3])}.",
                "Block the indicator, search mailbox telemetry for related messages, and notify affected users.",
            )
        )
    if ip_urls:
        signals.append(
            make_signal(
                "MAIL-003",
                "URL uses raw IP address",
                20,
                f"Found URL host using an IP address: {ip_urls[0]}.",
                "Treat raw-IP links as suspicious and inspect network logs before allowing access.",
            )
        )
    if shorteners:
        signals.append(
            make_signal(
                "MAIL-004",
                "URL shortener detected",
                12,
                f"Found shortened URL: {shorteners[0]}.",
                "Expand shortened links in a sandbox before opening them.",
            )
        )
    if http_urls:
        signals.append(
            make_signal(
                "MAIL-005",
                "Insecure HTTP link",
                8,
                f"Found non-HTTPS link: {http_urls[0]}.",
                "Prefer HTTPS links and verify whether the destination is legitimate.",
            )
        )


def _add_sender_signals(email_data: EmailMessageData, urls, signals: list[Signal]) -> None:
    sender = registered_domain(sender_domain(email_data))
    reply_to = registered_domain(reply_to_domain(email_data))
    if sender and reply_to and sender != reply_to:
        signals.append(
            make_signal(
                "MAIL-006",
                "Reply-To domain differs from sender",
                18,
                f"Sender domain is {sender}, but Reply-To domain is {reply_to}.",
                "Verify whether the Reply-To address belongs to an approved sender workflow.",
            )
        )

    if has_domain_mismatch(email_data, urls):
        signals.append(
            make_signal(
                "MAIL-007",
                "Multiple external link domains",
                10,
                "Message contains links to multiple domains that differ from the sender domain.",
                "Check whether the message is using redirect chains or unrelated infrastructure.",
            )
        )


def _add_content_signals(email_data: EmailMessageData, urls, signals: list[Signal]) -> None:
    impersonation = brand_impersonation(email_data, urls)
    if impersonation:
        brand, candidate = impersonation
        signals.append(
            make_signal(
                "MAIL-008",
                "Possible brand impersonation",
                28,
                f"Message references {brand}, but uses lookalike domain {candidate}.",
                "Compare the sender and link domains with the real brand domain before user interaction.",
            )
        )

    keywords = suspicious_keyword_hits(email_data)
    if len(keywords) >= 3:
        signals.append(
            make_signal(
                "MAIL-009",
                "Social engineering language",
                10,
                f"Found urgency or credential-themed terms: {', '.join(keywords[:6])}.",
                "Review the message body for pressure tactics and credential-harvesting language.",
            )
        )


def _add_attachment_signals(email_data: EmailMessageData, signals: list[Signal]) -> None:
    risky = risky_attachments(email_data)
    if not risky:
        return
    signals.append(
        make_signal(
            "MAIL-010",
            "Risky attachment type",
            22,
            f"Found risky attachment(s): {', '.join(risky[:3])}.",
            "Do not open the attachment on a workstation; detonate it in a malware-analysis sandbox.",
        )
    )
