from modules.url_analyzer import analyze_url

test_urls = [
    "https://example.com",
    "http://192.168.1.1/login",
    "https://bit.ly/abc",
    "https://secure-login.example.com"
]

for url in test_urls:

    print("\nTesting:", url)

    result = analyze_url(url)

    print("Valid:", result["valid"])
    print("Hostname:", result["hostname"])
    print("Warnings:", result["warnings"])