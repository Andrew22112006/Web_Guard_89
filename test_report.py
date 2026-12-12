
from modules.url_analyzer import analyze_url
from modules.ssl_analyzer import analyze_ssl
from modules.domain_analyzer import analyze_domain
from modules.redirect_analyzer import analyze_redirects
from modules.reputation_checker import check_reputation
from modules.risk_engine import calculate_risk
from modules.report_generator import generate_pdf_report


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

# Collect all details
details = {
    "url_analysis": url_result,
    "ssl_analysis": ssl_result,
    "domain_analysis": domain_result,
    "redirect_analysis": redirect_result,
    "reputation_analysis": reputation_result
}

# Generate PDF
pdf_bytes = generate_pdf_report(
    url,
    hostname,
    risk,
    details
)

# Save PDF for testing
with open("reports/webguard_report.pdf", "wb") as file:
    file.write(pdf_bytes)

print("PDF report generated successfully!")
print("Location: reports/webguard_report.pdf")
