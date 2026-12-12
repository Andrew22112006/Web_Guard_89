
from database.db import (
    initialize_database,
    save_scan,
    get_scan_history
)

# Create database and table
initialize_database()

# Sample risk result
risk = {
    "risk_score": 10,
    "risk_level": "Low Risk"
}

# Sample detailed information
details = {
    "ssl_valid": True,
    "redirect_count": 1,
    "reputation": "Not Listed"
}

# Save a sample scan
scan_id = save_scan(
    "https://google.com",
    "google.com",
    risk,
    details
)

print("Scan saved successfully!")
print("Scan ID:", scan_id)

# Retrieve saved scans
history = get_scan_history()

print("\n========== SCAN HISTORY ==========")

for record in history:
    print("\nID:", record["id"])
    print("Website:", record["url"])
    print("Risk Score:", record["risk_score"])
    print("Risk Level:", record["risk_level"])
    print("Date:", record["analyzed_at"])

print("==================================")
