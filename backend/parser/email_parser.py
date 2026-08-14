import email
from email import policy
from email.parser import BytesParser
from parser.authentication import parse_authentication


def parse_email(file_bytes: bytes) -> dict:
    msg = BytesParser(policy=policy.default).parsebytes(file_bytes)

    # Basic headers
    subject = str(msg.get("subject", ""))
    from_addr = str(msg.get("from", ""))
    to_addr = str(msg.get("to", ""))
    reply_to = str(msg.get("reply-to", ""))
    date = str(msg.get("date", ""))
    message_id = str(msg.get("message-id", ""))

    # Extract body
    body = ""
    html_body = ""
    attachments = []

    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            disposition = str(part.get("Content-Disposition", ""))

            if "attachment" in disposition:
                attachments.append({
                    "filename": part.get_filename(),
                    "content_type": content_type,
                    "size": len(part.get_payload(decode=True) or b"")
                })
            elif content_type == "text/plain":
                body = part.get_content()
            elif content_type == "text/html":
                html_body = part.get_content()
    else:
        body = msg.get_content()

    # Suspicious header checks
    flags = []

    # Check sender domain vs reply-to domain mismatch
    from_domain = from_addr.split("@")[-1].replace(">", "").strip() if "@" in from_addr else ""
    reply_domain = reply_to.split("@")[-1].replace(">", "").strip() if "@" in reply_to else ""

    if reply_to and from_domain and reply_domain and from_domain != reply_domain:
        flags.append({
            "type": "REPLY_TO_MISMATCH",
            "detail": f"From domain '{from_domain}' differs from Reply-To domain '{reply_domain}'",
            "severity": "HIGH"
        })

    if not message_id:
        flags.append({
            "type": "MISSING_MESSAGE_ID",
            "detail": "Email has no Message-ID header — common in spoofed emails",
            "severity": "MEDIUM"
        })

    # Urgency keywords in subject
    urgency_keywords = [
        "urgent", "immediate", "action required", "verify now",
        "suspended", "locked", "click here", "confirm your",
        "unusual activity", "unauthorized", "limited time"
    ]
    found_keywords = [kw for kw in urgency_keywords if kw.lower() in subject.lower()]
    if found_keywords:
        flags.append({
            "type": "URGENCY_KEYWORDS",
            "detail": f"Suspicious keywords in subject: {', '.join(found_keywords)}",
            "severity": "MEDIUM"
        })

    # Email authentication (SPF/DKIM/DMARC) from Authentication-Results header
    auth = parse_authentication(msg)
    flags.extend(auth["flags"])

    return {
        "headers": {
            "subject": subject,
            "from": from_addr,
            "to": to_addr,
            "reply_to": reply_to,
            "date": date,
            "message_id": message_id,
        },
        "body_text": body[:2000],  # limit for display
        "html_body": html_body[:2000],
        "attachments": attachments,
        "header_flags": flags,
        "authentication": auth,
    }