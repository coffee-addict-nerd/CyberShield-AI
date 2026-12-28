"""
engine/url_analyzer.py
Static, rule-based URL analyzer using only Python standard libraries.
Never opens, pings, or downloads anything from submitted URLs.
Note: Heuristic checks highlight suspicious indicators only; they cannot
conclusively prove whether a website is safe or malicious.
"""

import ipaddress
import re
from urllib.parse import urlparse

# Common URL shortening services often used to hide real destinations
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "shorturl.at", "rb.gy", "cutt.ly", "tiny.cc", "rebrand.ly",
}

# Frequently abused / low-cost TLDs seen in phishing campaigns
SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".zip", ".mov", ".gq", ".tk", ".ml",
    ".cf", ".ga", ".work", ".rest", ".support", ".buzz", ".quest",
    ".monster", ".sbs", ".cfd", ".icu", ".shop", ".online", ".site",
}

# High-value brand/service words often misused in subdomains or fake paths
IMPERSONATED_KEYWORDS = {
    "login", "signin", "verify", "secure", "update", "account", "banking",
    "paypal", "microsoft", "google", "apple", "amazon", "netflix", "dhl",
    "fedex", "bank", "wallet", "password", "support", "helpdesk", "mcb",
    "hbl", "easypaisa", "jazzcash", "nadra", "fbr",
}

URL_REGEX = re.compile(
    r"(?i)\b((?:https?://|www\.)[^\s<>\"'\]\)]+)"
)


def defang_url(url: str) -> str:
    """Make a URL non-clickable for safe display in reports and dashboards."""
    safe = url.strip()
    safe = re.sub(r"^https://", "hxxps://", safe, flags=re.IGNORECASE)
    safe = re.sub(r"^http://", "hxxp://", safe, flags=re.IGNORECASE)
    return safe.replace(".", "[.]")


def extract_urls(text: str) -> list[str]:
    """Extract unique HTTP(S) or www. URLs from a message without visiting them."""
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    cleaned = []
    seen = set()
    for m in matches:
        url = m.rstrip(".,;:!?)\"'")
        if url.lower() not in seen:
            seen.add(url.lower())
            cleaned.append(url)
    return cleaned


def _normalize_url(raw_url: str) -> str:
    url = raw_url.strip(" \t\n\r<>`\"'[]()")
    if not url.lower().startswith(("http://", "https://")):
        return f"http://{url}"
    return url


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def analyze_url(raw_url: str) -> dict:
    """
    Perform static heuristic analysis on a single URL.
    Returns a structured dictionary with risk_score (0–100), indicators,
    parsed components, and a static-analysis disclaimer.
    """
    original = (raw_url or "").strip(" \t\n\r<>`\"'[]()")
    if not original:
        return {
            "url": "",
            "defanged_url": "",
            "valid": False,
            "error": "No URL provided.",
            "risk_score": 0,
            "indicators": [],
            "disclaimer": "Static URL analysis cannot conclusively determine if a site is safe or malicious.",
        }

    normalized = _normalize_url(original)
    try:
        parsed = urlparse(normalized)
    except ValueError as exc:
        return {
            "url": original,
            "defanged_url": defang_url(original),
            "valid": False,
            "error": f"Invalid URL format: {exc}",
            "risk_score": 0,
            "indicators": [],
            "disclaimer": "Static URL analysis cannot conclusively determine if a site is safe or malicious.",
        }

    hostname = (parsed.hostname or "").lower()
    if not hostname:
        return {
            "url": original,
            "defanged_url": defang_url(original),
            "valid": False,
            "error": "Could not extract a valid domain/host from this URL.",
            "risk_score": 0,
            "indicators": [],
            "disclaimer": "Static URL analysis cannot conclusively determine if a site is safe or malicious.",
        }

    scheme = (parsed.scheme or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    indicators = []
    score = 0

    def add_flag(severity: str, points: int, title: str, detail: str):
        nonlocal score
        score += points
        indicators.append(
            {
                "severity": severity,
                "points": points,
                "title": title,
                "detail": detail,
            }
        )

    # 1. Protocol check (HTTP vs HTTPS)
    if scheme == "http":
        add_flag(
            "medium", 12,
            "Unencrypted HTTP connection",
            "Uses HTTP instead of HTTPS. Data sent to this site is not encrypted. "
            "(Note: HTTPS alone does NOT prove a site is safe — phishing sites also use HTTPS.)",
        )

    # 2. IP-address-based URL
    if _is_ip_address(hostname):
        add_flag(
            "high", 30,
            "IP address used instead of domain name",
            f"Host '{hostname}' is a raw IP address, which legitimate services rarely use for logins.",
        )

    # 3. URL shortener
    if hostname in URL_SHORTENERS:
        add_flag(
            "medium", 18,
            "URL shortener detected",
            f"'{hostname}' hides the real destination domain until opened.",
        )

    # 4. Suspicious '@' character (hides real host before @ in legacy browsers)
    if "@" in original:
        add_flag(
            "high", 28,
            "Contains '@' symbol in URL",
            "An '@' symbol can disguise the true destination domain by making earlier text look like a site name.",
        )

    # 5. Punycode / Internationalized homograph indicator
    if "xn--" in hostname:
        add_flag(
            "high", 28,
            "Punycode (encoded international domain) detected",
            "Domains containing 'xn--' can imitate legitimate brand names using lookalike characters.",
        )

    # 6. Non-ASCII characters in hostname
    if any(ord(ch) > 127 for ch in hostname):
        add_flag(
            "high", 25,
            "Non-ASCII characters in domain",
            "Unicode lookalike characters in a domain can impersonate a trusted website.",
        )

    # 7. Unusual length
    if len(original) > 120:
        add_flag(
            "medium", 15,
            "Very long URL",
            f"URL length is {len(original)} characters. Attackers often pad URLs to hide the real domain on mobile screens.",
        )
    elif len(original) > 75:
        add_flag(
            "low", 8,
            "Long URL",
            f"URL length is {len(original)} characters, which is longer than typical clean links.",
        )

    # 8. Excessive subdomains
    labels = [part for part in hostname.split(".") if part]
    if not _is_ip_address(hostname) and len(labels) >= 4:
        add_flag(
            "medium", 18,
            "Multiple nested subdomains",
            f"Domain has {len(labels)} dot-separated parts ('{hostname}'). Phishing links often bury the real domain at the end.",
        )

    # 9. Misleading brand/security keywords in subdomain
    if not _is_ip_address(hostname) and len(labels) >= 3:
        subdomains = ".".join(labels[:-2])
        matched_kw = [kw for kw in IMPERSONATED_KEYWORDS if kw in subdomains]
        if matched_kw:
            add_flag(
                "high", 22,
                "Sensitive keyword inside subdomain",
                f"Subdomain contains {sorted(matched_kw)} while the main domain is '{'.'.join(labels[-2:])}'.",
            )

    # 10. Excessive hyphens in domain
    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        add_flag(
            "medium", 14,
            "Multiple hyphens in domain",
            f"Hostname contains {hyphen_count} hyphens, a common pattern in lookalike phishing domains.",
        )

    # 11. Suspicious TLD
    matched_tld = next((tld for tld in SUSPICIOUS_TLDS if hostname.endswith(tld)), None)
    if matched_tld:
        add_flag(
            "medium", 14,
            f"Commonly abused top-level domain ({matched_tld})",
            f"The '{matched_tld}' extension is frequently used in disposable phishing sites (though legitimate sites can also use it).",
        )

    # 12. Unusual port number
    if parsed.port and parsed.port not in (80, 443):
        add_flag(
            "medium", 15,
            f"Non-standard port ({parsed.port})",
            "Legitimate consumer websites almost always use standard port 80 (HTTP) or 443 (HTTPS).",
        )

    # 13. Credential/action keywords in path
    path_hits = [kw for kw in ("login", "verify", "password", "signin", "update-account", "urgent") if kw in path_and_query]
    if path_hits and not matched_tld and score > 0:
        add_flag(
            "low", 8,
            "Sensitive action keyword in URL path",
            f"Path/query includes {sorted(path_hits)}, which combined with other flags warrants caution.",
        )

    final_score = min(score, 100)

    return {
        "url": original,
        "defanged_url": defang_url(original),
        "valid": True,
        "scheme": scheme,
        "hostname": hostname,
        "path": parsed.path or "/",
        "risk_score": final_score,
        "indicator_count": len(indicators),
        "indicators": indicators,
        "https_note": (
            "HTTPS encrypts traffic in transit, but phishing sites also use HTTPS — do not treat it as proof of safety."
            if scheme == "https"
            else "HTTP traffic is unencrypted."
        ),
        "disclaimer": (
            "Static rule-based URL analysis checks structural indicators only and cannot "
            "conclusively determine whether a website is safe or malicious."
        ),
    }
