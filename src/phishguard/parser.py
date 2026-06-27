from __future__ import annotations

from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import getaddresses
from pathlib import Path

from phishguard.models import AttachmentInfo, EmailMessageData


def load_email(path: str | Path) -> EmailMessageData:
    email_path = Path(path)
    with email_path.open("rb") as handle:
        message = BytesParser(policy=policy.default).parse(handle)

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []

    if message.is_multipart():
        for part in message.walk():
            _collect_part(part, text_parts, html_parts, attachments)
    else:
        _collect_part(message, text_parts, html_parts, attachments)

    headers = {key.lower(): str(value) for key, value in message.items()}

    return EmailMessageData(
        path=str(email_path),
        subject=str(message.get("subject", "")),
        sender=str(message.get("from", "")),
        reply_to=str(message.get("reply-to", "")),
        recipients=[address for _, address in getaddresses(message.get_all("to", []))],
        date=str(message.get("date", "")),
        message_id=str(message.get("message-id", "")),
        authentication_results=str(message.get("authentication-results", "")),
        text="\n".join(text_parts),
        html="\n".join(html_parts),
        attachments=attachments,
        headers=headers,
    )


def load_email_directory(path: str | Path) -> list[EmailMessageData]:
    directory = Path(path)
    if not directory.exists():
        raise FileNotFoundError(directory)
    if directory.is_file():
        return [load_email(directory)]

    messages = []
    for item in sorted(directory.rglob("*.eml")):
        messages.append(load_email(item))
    return messages


def _collect_part(
    part: Message | EmailMessage,
    text_parts: list[str],
    html_parts: list[str],
    attachments: list[AttachmentInfo],
) -> None:
    if part.is_multipart():
        return

    content_disposition = str(part.get_content_disposition() or "")
    content_type = str(part.get_content_type() or "")
    filename = part.get_filename()

    if filename or content_disposition == "attachment":
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            AttachmentInfo(
                filename=filename or "unnamed",
                content_type=content_type,
                size=len(payload),
            )
        )
        return

    if content_type == "text/plain":
        text_parts.append(_safe_content(part))
    elif content_type == "text/html":
        html_parts.append(_safe_content(part))


def _safe_content(part: Message | EmailMessage) -> str:
    try:
        content = part.get_content()
    except LookupError:
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", errors="replace")
    return str(content)
