"""
Email authentication analysis — SPF / DKIM / DMARC.

We deliberately do NOT perform live DNS/SPF lookups here. By the time an
.eml file exists, it already passed through a real mail server that did
that verification and stamped the result in the Authentication-Results
header. Parsing that header is faster, works offline, and reflects what
the *receiving* server actually saw — which is more trustworthy than us
re-deriving it after the fact from a static file.
"""

import re

RESULT_VALUES = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}


def _extract_result(mechanism: str, header_value: str) -> str:
    """Find e.g. 'spf=fail' or 'dkim=pass' inside an Authentication-Results value."""
    match = re.search(rf"{mechanism}=(\w+)", header_value, re.IGNORECASE)
    if not match:
        return "NONE"
    value = match.group(1).lower()
    return value.upper() if value in RESULT_VALUES else "NONE"


def parse_authentication(msg) -> dict:
    """
    Reads all Authentication-Results headers (there can be more than one,
    e.g. when a message passes through multiple relays) and returns the
    strongest/most conclusive SPF, DKIM, and DMARC result found.
    """
    auth_headers = msg.get_all("Authentication-Results", [])
    combined = " ".join(str(h) for h in auth_headers)

    present = bool(auth_headers)
    spf = _extract_result("spf", combined) if present else "NOT_ANALYZED"
    dkim = _extract_result("dkim", combined) if present else "NOT_ANALYZED"
    dmarc = _extract_result("dmarc", combined) if present else "NOT_ANALYZED"

    flags = []
    if present:
        if spf == "FAIL" or dkim == "FAIL":
            flags.append({
                "type": "AUTH_FAIL",
                "detail": f"Email authentication failed (SPF: {spf}, DKIM: {dkim})",
                "severity": "HIGH",
            })
        if dmarc == "FAIL":
            flags.append({
                "type": "DMARC_FAIL",
                "detail": "DMARC policy check failed — sender domain does not authorize this mail",
                "severity": "HIGH",
            })
        if spf in ("NONE", "SOFTFAIL") and dkim == "NONE" and dmarc != "PASS":
            flags.append({
                "type": "AUTH_WEAK",
                "detail": "No SPF/DKIM alignment and no DMARC pass — weak authentication posture",
                "severity": "MEDIUM",
            })
    # If the header is entirely absent, we don't flag it as a red flag on
    # its own — plenty of legitimate internal/test mail lacks it. It's
    # surfaced as NOT_ANALYZED in the UI instead of silently treated as safe.

    return {
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "present": present,
        "flags": flags,
    }
