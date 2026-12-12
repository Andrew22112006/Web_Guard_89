
from modules.redirect_analyzer import analyze_redirects

websites = [
    "https://google.com",
    "http://example.com"
]

for website in websites:
    print("\nTesting:", website)

    result = analyze_redirects(website)

    for key, value in result.items():
        print(key, ":", value)
