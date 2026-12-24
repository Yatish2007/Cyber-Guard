from bs4 import BeautifulSoup
from urllib.parse import urlparse, urljoin


def analyze_webpage(html, url=""):

    soup = BeautifulSoup(html, "html.parser")

    indicators = []
    score = 0

    forms = soup.find_all("form")
    password_fields = soup.find_all(
        "input", {"type": "password"}
    )

    page_domain = urlparse(url).hostname

    # 1. Password field detection
    if password_fields:
        indicators.append("Password input field detected")
        score += 10

    # 2. Insecure login page
    if password_fields and url.startswith("http://"):
        indicators.append("Login page uses insecure HTTP")
        score += 25

    # 3. External form destination
    for form in forms:

        action = form.get("action", "")
        password = form.find("input", {"type": "password"})

        if action and password and page_domain:

            action_url = urljoin(url, action)
            action_domain = urlparse(action_url).hostname

            if action_domain and action_domain != page_domain:
                indicators.append(
                    "Password form submits to a different domain"
                )
                score += 35

    # 4. Suspicious webpage text
    page_text = soup.get_text(" ", strip=True).lower()

    suspicious_words = [
        "verify your account",
        "account suspended",
        "urgent verification",
        "confirm your password",
        "account will be blocked"
    ]

    for word in suspicious_words:
        if word in page_text:
            indicators.append(f"Suspicious phrase: {word}")
            score += 10

    score = min(score, 100)

    return {
        "forms": len(forms),
        "password_fields": len(password_fields),
        "score": score,
        "indicators": indicators
    }