
def calculate_risk(
    url_result,
    ssl_result,
    domain_result,
    redirect_result,
    reputation_result
):

    score = 0
    reasons = []

    # 1. URL analysis
    if url_result.get("scheme") == "http":
        score += 15
        reasons.append("Website uses HTTP")

    warnings = url_result.get("warnings", [])

    if any("Suspicious keywords" in w for w in warnings):
        score += 10
        reasons.append("Suspicious keywords found in URL")

    if any("shortening service" in w for w in warnings):
        score += 10
        reasons.append("URL shortener detected")

    # 2. SSL analysis
    if not ssl_result.get("certificate_valid", False):
        score += 25
        reasons.append("SSL certificate could not be verified")

    # 3. Domain analysis
    age = domain_result.get("domain_age_days")

    if age is not None and age < 30:
        score += 15
        reasons.append("Domain is less than 30 days old")

    # 4. Redirect analysis
    if redirect_result.get("redirect_count", 0) > 3:
        score += 10
        reasons.append("Website has multiple redirects")

    # 5. Reputation analysis
    if reputation_result.get("is_suspicious", False):
        score += 40
        reasons.append("Domain matched suspicious reputation list")

    # Cap score at 100
    score = min(score, 100)

    # Determine risk level
    if score <= 20:
        risk_level = "Low Risk"
    elif score <= 50:
        risk_level = "Moderate Risk"
    elif score <= 75:
        risk_level = "High Risk"
    else:
        risk_level = "Critical Risk"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons
    }
