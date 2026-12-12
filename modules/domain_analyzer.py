
import whois
from datetime import datetime, timezone


def analyze_domain(hostname):

    result = {
        "hostname": hostname,
        "registrar": None,
        "creation_date": None,
        "expiry_date": None,
        "domain_age_days": None,
        "warnings": []
    }

    try:
        domain_info = whois.whois(hostname)

        result["registrar"] = domain_info.registrar

        creation = domain_info.creation_date
        expiry = domain_info.expiration_date

        # WHOIS may return multiple dates.
        if isinstance(creation, list):
            creation = creation[0]

        if isinstance(expiry, list):
            expiry = expiry[0]

        if creation:
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)

            result["creation_date"] = creation.isoformat()

            age = datetime.now(timezone.utc) - creation
            result["domain_age_days"] = age.days

            if age.days < 180:
                result["warnings"].append(
                    "Domain was registered less than 180 days ago"
                )

        if expiry:
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)

            result["expiry_date"] = expiry.isoformat()

    except Exception as error:
        result["warnings"].append(
            f"WHOIS lookup failed: {error}"
        )

    return result
