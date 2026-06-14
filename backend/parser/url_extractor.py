import re
from urllib.parse import urlparse


URL_REGEX = re.compile(
    r'https?://[^\s<>"\')\]]+',
    re.IGNORECASE
)

# Common legitimate domains (whitelist to reduce noise)
TRUSTED_DOMAINS = {
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "github.com", "linkedin.com", "twitter.com", "facebook.com"
}

SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf"}


def extract_urls(text: str, html: str) -> list[dict]:
    raw_urls = set(URL_REGEX.findall(text + " " + html))
    results = []

    for url in raw_urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower().replace("www.", "")
        tld = "." + domain.split(".")[-1] if "." in domain else ""

        flags = []

        if domain not in TRUSTED_DOMAINS:
            flags.append("UNTRUSTED_DOMAIN")

        if tld in SUSPICIOUS_TLDS:
            flags.append("SUSPICIOUS_TLD")

        # Check for IP address instead of domain
        ip_pattern = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')
        if ip_pattern.match(domain):
            flags.append("IP_ADDRESS_URL")

        # Lookalike detection (e.g. paypa1.com, arnazon.com)
        lookalikes = ["paypa", "arnazon", "micosoft", "gooogle", "faceboook"]
        if any(lk in domain for lk in lookalikes):
            flags.append("LOOKALIKE_DOMAIN")

        results.append({
            "url": url,
            "domain": domain,
            "tld": tld,
            "flags": flags,
            "risk": "HIGH" if len(flags) >= 2 else "MEDIUM" if flags else "LOW"
        })

    return sorted(results, key=lambda x: len(x["flags"]), reverse=True)