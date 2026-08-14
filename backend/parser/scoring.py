"""
Weighted, explainable phishing risk scoring.

Replaces the old flat point-accumulation model with per-category scores
(0-100 each), a declared weight per category, and a reasons list that
traces back to exactly what drove the number up.
"""

DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".js", ".vbs", ".cmd", ".bat",
    ".ps1", ".hta", ".iso", ".img", ".lnk", ".jar", ".msi",
}

# Extensions attackers commonly disguise a payload behind
# (e.g. "invoice.pdf.exe")
COMMON_DOCUMENT_EXTENSIONS = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".jpg", ".jpeg", ".png"}

CATEGORY_WEIGHTS = {
    "identity_spoofing": 0.35,
    "url_threat": 0.35,
    "attachment_risk": 0.20,
    "urgency_language": 0.10,
}

CATEGORY_LABELS = {
    "identity_spoofing": "Identity Spoofing",
    "url_threat": "URL Threat",
    "attachment_risk": "Attachment Risk",
    "urgency_language": "Urgency Language",
}


def _band(score: int) -> str:
    if score >= 70:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def _score_identity(header_flags: list) -> tuple[int, list[str]]:
    score = 0
    reasons = []
    for flag in header_flags:
        if flag["type"] == "REPLY_TO_MISMATCH":
            score = max(score, 90)
            reasons.append(f"🔴 {flag['detail']}")
        elif flag["type"] in ("AUTH_FAIL", "DMARC_FAIL"):
            score = max(score, 85)
            reasons.append(f"🔴 {flag['detail']}")
        elif flag["type"] == "MISSING_MESSAGE_ID":
            score = max(score, 40)
            reasons.append(f"🟡 {flag['detail']}")
        elif flag["type"] == "AUTH_WEAK":
            score = max(score, 35)
            reasons.append(f"🟡 {flag['detail']}")
    return min(score, 100), reasons


def _score_urls(urls: list) -> tuple[int, list[str]]:
    if not urls:
        return 0, []

    high = [u for u in urls if u["risk"] == "HIGH"]
    medium = [u for u in urls if u["risk"] == "MEDIUM"]

    # Proportion-based rather than uncapped additive — one email with 20
    # benign links no longer maxes out the same as one with 20 malicious ones.
    weighted = (len(high) * 100 + len(medium) * 50) / len(urls)
    score = min(round(weighted), 100)

    reasons = []
    if high:
        reasons.append(f"🔴 {len(high)} high-risk URL(s) detected")
    if medium:
        reasons.append(f"🟡 {len(medium)} medium-risk URL(s) detected")
    return score, reasons


def _analyze_attachment(filename: str) -> dict:
    """Flags a single attachment's filename for extension-based risk."""
    if not filename:
        return {"filename": filename, "risk": "LOW", "flags": []}

    lower = filename.lower()
    parts = lower.split(".")
    flags = []

    ext = "." + parts[-1] if len(parts) > 1 else ""
    if ext in DANGEROUS_EXTENSIONS:
        flags.append("DANGEROUS_EXTENSION")

    # Double extension: e.g. invoice.pdf.exe — a document ext immediately
    # followed by an executable one is a classic disguise technique.
    if len(parts) >= 3:
        second_to_last = "." + parts[-2]
        if second_to_last in COMMON_DOCUMENT_EXTENSIONS and ext in DANGEROUS_EXTENSIONS:
            flags.append("DOUBLE_EXTENSION")

    if "DOUBLE_EXTENSION" in flags:
        risk = "HIGH"
    elif "DANGEROUS_EXTENSION" in flags:
        risk = "HIGH"
    else:
        risk = "LOW"

    return {"filename": filename, "risk": risk, "flags": flags}


def _score_attachments(attachments: list) -> tuple[int, list[str], list[dict]]:
    if not attachments:
        return 0, [], []

    analyzed = [_analyze_attachment(a.get("filename")) for a in attachments]
    high = [a for a in analyzed if a["risk"] == "HIGH"]

    score = 90 if high else 0
    reasons = []
    for a in high:
        why = "double extension disguising the real file type" if "DOUBLE_EXTENSION" in a["flags"] \
            else "dangerous/executable file type"
        reasons.append(f"🔴 Attachment '{a['filename']}' — {why}")

    return score, reasons, analyzed


def _score_urgency(header_flags: list) -> tuple[int, list[str]]:
    for flag in header_flags:
        if flag["type"] == "URGENCY_KEYWORDS":
            return 55, [f"🟡 {flag['detail']}"]
    return 0, []


def calculate_score(header_flags: list, urls: list, attachments: list) -> dict:
    identity_score, identity_reasons = _score_identity(header_flags)
    url_score, url_reasons = _score_urls(urls)
    attachment_score, attachment_reasons, analyzed_attachments = _score_attachments(attachments)
    urgency_score, urgency_reasons = _score_urgency(header_flags)

    categories = {
        "identity_spoofing": identity_score,
        "url_threat": url_score,
        "attachment_risk": attachment_score,
        "urgency_language": urgency_score,
    }

    weighted_average = sum(categories[k] * CATEGORY_WEIGHTS[k] for k in categories)

    # A single HIGH-band category (e.g. a disguised executable attachment)
    # shouldn't get averaged down to "safe" just because nothing else fired.
    # Floor the overall score at 60% of the single worst category.
    strongest_signal = max(categories.values()) * 0.6

    overall = min(round(max(weighted_average, strongest_signal)), 100)

    if overall >= 70:
        verdict, color = "PHISHING", "red"
    elif overall >= 40:
        verdict, color = "SUSPICIOUS", "orange"
    else:
        verdict, color = "LIKELY SAFE", "green"

    reasons = identity_reasons + url_reasons + attachment_reasons + urgency_reasons

    category_breakdown = [
        {
            "key": key,
            "label": CATEGORY_LABELS[key],
            "score": categories[key],
            "band": _band(categories[key]),
            "weight": CATEGORY_WEIGHTS[key],
        }
        for key in categories
    ]

    return {
        "score": overall,
        "verdict": verdict,
        "color": color,
        "reasons": reasons,
        "categories": category_breakdown,
        "attachment_analysis": analyzed_attachments,
    }
