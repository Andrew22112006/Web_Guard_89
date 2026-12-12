from modules.ssl_analyzer import analyze_ssl

websites = [
    "example.com",
    "google.com"
]

for website in websites:

    print("\nTesting:", website)

    result = analyze_ssl(website)

    for key, value in result.items():
        print(key, ":", value)