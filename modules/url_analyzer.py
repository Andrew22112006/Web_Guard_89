
from urllib.parse import urlparse
import ipaddress
import re


# Suspicious words commonly found in deceptive URLs
SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "secure",
    "update",
    "password",
    "banking",
    "signin",
    "confirm",
    "wallet"
]

# Common URL shortening services
SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at"
]


def normalize_url(url):
    """Add HTTPS if the user does not specify a scheme."""

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty")

    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url

    return url


def analyze_url(url):

    result = {
        "valid": False,
        "original_url": url,
        "normalized_url": None,
        "hostname": None,
        "scheme": None,
        "checks": [],
        "warnings": []
    }

    try:
        # Step 1: Normalize URL
        normalized = normalize_url(url)

        # Step 2: Parse URL
        parsed = urlparse(normalized)

        hostname = parsed.hostname

        if parsed.scheme not in ["http", "https"]:
            raise ValueError("Only HTTP and HTTPS URLs are supported")

        if not hostname:
            raise ValueError("Invalid website hostname")

        if any(char.isspace() for char in normalized):
            raise ValueError("URL contains whitespace")

        # Validate port if provided
        try:
            port = parsed.port
        except ValueError:
            raise ValueError("Invalid port number")

        # Step 3: Validate hostname format
        try:
            hostname = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Invalid hostname")

        if (
            len(hostname) > 253
            or not re.fullmatch(
                r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?",
                hostname
            )
        ):
            raise ValueError("Invalid hostname format")

        result["valid"] = True
        result["normalized_url"] = normalized
        result["hostname"] = hostname
        result["scheme"] = parsed.scheme

        # Step 4: Check HTTPS
        if parsed.scheme == "https":
            result["checks"].append({
                "name": "HTTPS",
                "status": "Positive",
                "details": "URL uses HTTPS"
            })
        else:
            result["warnings"].append("Website uses HTTP instead of HTTPS")

        # Step 5: Check IP address
        try:
            ipaddress.ip_address(hostname)
            result["warnings"].append(
                "Website uses an IP address instead of a domain name"
            )
        except ValueError:
            result["checks"].append({
                "name": "IP Address",
                "status": "Normal",
                "details": "Hostname is not an IP address"
            })

        # Step 6: Check suspicious keywords
        found_keywords = [
            word for word in SUSPICIOUS_KEYWORDS
            if word in normalized.lower()
        ]

        if found_keywords:
            result["warnings"].append(
                f"Suspicious keywords found: {', '.join(found_keywords)}"
            )
        else:
            result["checks"].append({
                "name": "Keywords",
                "status": "Normal",
                "details": "No configured suspicious keywords detected"
            })

        # Step 7: Check URL length
        if len(normalized) > 100:
            result["warnings"].append("URL is unusually long")
        else:
            result["checks"].append({
                "name": "URL Length",
                "status": "Normal",
                "details": f"URL length is {len(normalized)} characters"
            })

        # Step 8: Check number of subdomains
        try:
            ipaddress.ip_address(hostname)
            subdomains = 0
        except ValueError:
            subdomains = max(0, len(hostname.split(".")) - 2)

        if subdomains > 3:
            result["warnings"].append(
                f"Unusually high number of subdomains: {subdomains}"
            )
        else:
            result["checks"].append({
                "name": "Subdomains",
                "status": "Normal",
                "details": f"Number of subdomains: {subdomains}"
            })

        # Step 9: Check URL shorteners
        is_shortener = any(
            hostname == domain or hostname.endswith("." + domain)
            for domain in SHORTENERS
        )

        if is_shortener:
            result["warnings"].append(
                "URL belongs to a known shortening service"
            )
        else:
            result["checks"].append({
                "name": "URL Shortener",
                "status": "Normal",
                "details": "No configured URL shortener detected"
            })

        # Step 10: Check embedded credentials
        if parsed.username is not None or parsed.password is not None:
            result["warnings"].append(
                "URL contains embedded username or password information"
            )

    except (ValueError, TypeError, AttributeError) as error:
        result["error"] = str(error)

    return result
