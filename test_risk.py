
from modules.url_analyzer import analyze_url
from modules.ssl_analyzer import analyze_ssl
from modules.domain_analyzer import analyze_domain
from modules.redirect_analyzer import analyze_redirects
from modules.reputation_checker import check_reputation
from modules.risk_engine import calculate_risk

url = "https://google.com"

# Run all analyzers
url_result = analyze_url(url)

hostname = url_result["hostname"]

ssl_result = analyze_ssl(hostname)
domain_result = analyze_domain(hostname)
redirect_result = analyze_redirects(url)
reputation_result = check_reputation(url)

# Calculate risk
risk = calculate_risk(
    url_result,
    ssl_result,
    domain_result,
    redirect_result,
    reputation_result
)

print("\n========== WEBGUARD RISK REPORT ==========")

print("Website:", url)
print("Risk Score:", risk["risk_score"], "/ 100")
print("Risk Level:", risk["risk_level"])

print("\nReasons:")

if risk["reasons"]:
    for reason in risk["reasons"]:
        print("-", reason)
else:
    print("No configured risk indicators detected")

print("==========================================")
