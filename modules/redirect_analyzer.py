
import requests
from urllib.parse import urlparse
import socket
import ipaddress


def is_public_host(hostname):
    try:
        addresses = socket.getaddrinfo(hostname, None)

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False

        return True

    except (socket.gaierror, ValueError):
        return False


def analyze_redirects(url):
    result = {
        "original_url": url,
        "final_url": None,
        "redirect_count": 0,
        "redirect_chain": [],
        "warnings": [],
        "error": None
    }

    current_url = url

    try:
        for _ in range(6):

            parsed = urlparse(current_url)
            hostname = parsed.hostname

            if parsed.scheme not in ("http", "https") or not hostname:
                raise ValueError("Invalid redirect URL")

            if not is_public_host(hostname):
                raise ValueError("Non-public destination blocked")

            response = requests.get(
                current_url,
                allow_redirects=False,
                timeout=5,
                stream=True
            )

            status = response.status_code
            location = response.headers.get("Location")
            response.close()

            if status not in (301, 302, 303, 307, 308):
                result["final_url"] = current_url
                break

            if not location:
                result["final_url"] = current_url
                break

            next_url = requests.compat.urljoin(
                current_url, location
            )

            result["redirect_chain"].append({
                "from": current_url,
                "to": next_url,
                "status_code": status
            })

            result["redirect_count"] += 1
            current_url = next_url

        else:
            result["warnings"].append(
                "Maximum redirect limit reached"
            )

        if result["redirect_count"] > 3:
            result["warnings"].append(
                "Website has multiple redirects"
            )

    except requests.RequestException as error:
        result["error"] = str(error)

    except ValueError as error:
        result["error"] = str(error)

    return result
