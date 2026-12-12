
from modules.domain_analyzer import analyze_domain

websites = [
    "google.com",
    "example.com"
]

for website in websites:
    print("\nTesting:", website)

    result = analyze_domain(website)

    for key, value in result.items():
        print(key, ":", value)
