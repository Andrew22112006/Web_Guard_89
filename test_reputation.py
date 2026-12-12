
from modules.reputation_checker import check_reputation

websites = [
    "https://google.com",
    "https://phishing.test",
    "https://login.fake-login.test"
]

for website in websites:

    print("\nTesting:", website)

    result = check_reputation(website)

    for key, value in result.items():
        print(key, ":", value)
