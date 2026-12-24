from bs4 import BeautifulSoup
from urllib.parse import urlparse


TRUSTED_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com"],
    "microsoft": ["microsoft.com", "live.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"]
}


def detect_brand_impersonation(html, url):

    soup = BeautifulSoup(html, "html.parser")

    domain = urlparse(url).hostname or ""

    title = soup.title.get_text().lower() if soup.title else ""

    indicators = []
    score = 0

    for brand, official_domains in TRUSTED_BRANDS.items():

        if brand in title:

            trusted = any(
                domain == official or
                domain.endswith("." + official)
                for official in official_domains
            )

            if not trusted:
                indicators.append(
                    f"Possible {brand} brand impersonation"
                )
                score += 30

    return {
        "score": min(score, 100),
        "indicators": indicators
    }