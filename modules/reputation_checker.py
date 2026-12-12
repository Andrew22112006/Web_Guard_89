
from urllib.parse import urlparse

# Sample suspicious domains for testing
SUSPICIOUS_DOMAINS = {
    "malware.test",
    "phishing.test",
    "fake-login.test",
    "suspicious-site.test"
}


def check_reputation(url):

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    result = {
        "hostname": hostname,
        "reputation": "Unknown",
        "is_suspicious": False,
        "message": ""
    }

    # Check exact domain and its subdomains
    matched_domain = None

    for domain in SUSPICIOUS_DOMAINS:
        if hostname == domain or hostname.endswith("." + domain):
            matched_domain = domain
            break

    if matched_domain:
        result["reputation"] = "Suspicious"
        result["is_suspicious"] = True
        result["message"] = (
            f"Domain matched sample suspicious entry: {matched_domain}"
        )

    else:
        result["reputation"] = "Not Listed"
        result["message"] = (
            "Domain was not found in the local sample list"
        )

    return result
