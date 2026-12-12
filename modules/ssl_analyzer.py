
import ssl
import socket
from datetime import datetime, timezone


def analyze_ssl(hostname):

    result = {
        "hostname": hostname,
        "https_supported": False,
        "certificate_valid": False,
        "issuer": None,
        "expiry_date": None,
        "days_remaining": None,
        "warnings": []
    }

    try:
        # Create SSL context
        context = ssl.create_default_context()

        # Establish secure connection
        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                # Retrieve certificate
                certificate = secure_socket.getpeercert()

                result["https_supported"] = True
                result["certificate_valid"] = True

                # Extract issuer
                issuer = certificate.get("issuer", [])

                issuer_name = []

                for group in issuer:
                    for key, value in group:
                        if key == "organizationName":
                            issuer_name.append(value)

                result["issuer"] = ", ".join(issuer_name)

                # Extract expiry date
                expiry = certificate.get("notAfter")

                if expiry:
                    expiry_date = datetime.strptime(
                        expiry,
                        "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)

                    result["expiry_date"] = expiry_date.isoformat()

                    remaining = expiry_date - datetime.now(timezone.utc)

                    result["days_remaining"] = remaining.days

                    if remaining.days <= 30:
                        result["warnings"].append(
                            "SSL certificate expires within 30 days"
                        )

    except ssl.SSLCertVerificationError:
        result["warnings"].append(
            "SSL certificate verification failed"
        )

    except (socket.timeout, TimeoutError):
        result["warnings"].append(
            "Connection timed out"
        )

    except (socket.gaierror, ConnectionError, OSError):
        result["warnings"].append(
            "Unable to establish secure connection"
        )

    return result
