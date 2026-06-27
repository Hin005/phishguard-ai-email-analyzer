from __future__ import annotations

import html
import ipaddress
import re
from email.utils import parseaddr
from urllib.parse import urlparse

from phishguard.models import EmailMessageData, UrlFinding


URL_RE = re.compile(r"https?://[^\s<>'\")]+", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^[a-z0-9.-]+$", re.IGNORECASE)
SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}
RISKY_ATTACHMENT_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".ps1",
    ".hta",
    ".iso",
    ".img",
    ".lnk",
    ".zip",
    ".rar",
    ".7z",
}
SENSITIVE_WORDS = {
    "password",
    "verify",
    "urgent",
    "suspended",
    "invoice",
    "payment",
    "wire",
    "mfa",
    "2fa",
    "account",
    "security alert",
    "confirm",
    "login",
}
BRANDS = {
    "microsoft": {"microsoft.com", "office.com", "live.com", "outlook.com"},
    "google": {"google.com", "gmail.com"},
    "github": {"github.com"},
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com"},
}


def extract_urls(email_data: EmailMessageData) -> list[UrlFinding]:
    body = "\n".join([email_data.text, strip_html(email_data.html)])
    seen: set[str] = set()
    findings: list[UrlFinding] = []

    for match in URL_RE.finditer(body):
        url = match.group(0).rstrip(".,;]")
        if url in seen:
            continue
        seen.add(url)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().strip(".")
        findings.append(
            UrlFinding(
                url=url,
                domain=host,
                scheme=parsed.scheme.lower(),
                is_ip_host=is_ip_address(host),
                is_shortener=registered_domain(host) in SHORTENERS,
            )
        )

    return findings


def sender_domain(email_data: EmailMessageData) -> str:
    _, address = parseaddr(email_data.sender)
    return domain_from_email(address)


def reply_to_domain(email_data: EmailMessageData) -> str:
    _, address = parseaddr(email_data.reply_to)
    return domain_from_email(address)


def domain_from_email(address: str) -> str:
    if "@" not in address:
        return ""
    return address.rsplit("@", 1)[-1].lower().strip(">")


def registered_domain(domain: str) -> str:
    labels = [label for label in domain.lower().split(".") if label]
    if len(labels) < 2:
        return domain.lower()
    return ".".join(labels[-2:])


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def strip_html(value: str) -> str:
    without_tags = re.sub(r"<[^>]+>", " ", value)
    return html.unescape(without_tags)


def visible_text(email_data: EmailMessageData) -> str:
    return " ".join([email_data.subject, email_data.text, strip_html(email_data.html)]).lower()


def suspicious_keyword_hits(email_data: EmailMessageData) -> list[str]:
    text = visible_text(email_data)
    return sorted(keyword for keyword in SENSITIVE_WORDS if keyword in text)


def risky_attachments(email_data: EmailMessageData) -> list[str]:
    risky = []
    for attachment in email_data.attachments:
        name = attachment.filename.lower()
        if any(name.endswith(extension) for extension in RISKY_ATTACHMENT_EXTENSIONS):
            risky.append(attachment.filename)
    return risky


def domain_distance(left: str, right: str) -> int:
    if left == right:
        return 0
    previous = list(range(len(right) + 1))
    for index_left, char_left in enumerate(left, start=1):
        current = [index_left]
        for index_right, char_right in enumerate(right, start=1):
            insert_cost = current[index_right - 1] + 1
            delete_cost = previous[index_right] + 1
            replace_cost = previous[index_right - 1] + (char_left != char_right)
            current.append(min(insert_cost, delete_cost, replace_cost))
        previous = current
    return previous[-1]


def brand_impersonation(email_data: EmailMessageData, urls: list[UrlFinding]) -> tuple[str, str] | None:
    text = visible_text(email_data)
    sender = registered_domain(sender_domain(email_data))
    url_domains = {registered_domain(item.domain) for item in urls if item.domain}
    candidates = {sender, *url_domains}

    for brand, legitimate_domains in BRANDS.items():
        if brand not in text:
            continue
        for candidate in candidates:
            if not candidate or candidate in legitimate_domains:
                continue
            for legitimate in legitimate_domains:
                candidate_tokens = re.split(r"[-_.]", candidate.split(".", 1)[0])
                legitimate_root = legitimate.split(".", 1)[0]
                if any(domain_distance(token, legitimate_root) <= 2 for token in candidate_tokens if token):
                    return brand, candidate
    return None


def has_domain_mismatch(email_data: EmailMessageData, urls: list[UrlFinding]) -> bool:
    sender = registered_domain(sender_domain(email_data))
    if not sender:
        return False
    domains = {registered_domain(item.domain) for item in urls if item.domain}
    external_domains = {domain for domain in domains if domain and domain != sender}
    return len(external_domains) >= 2


def authentication_failures(email_data: EmailMessageData) -> list[str]:
    auth = email_data.authentication_results.lower()
    failures = []
    for mechanism in ("spf", "dkim", "dmarc"):
        if f"{mechanism}=fail" in auth or f"{mechanism}=softfail" in auth:
            failures.append(mechanism.upper())
    return failures
