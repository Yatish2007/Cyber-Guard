from webpage_analyzer import analyze_webpage
from brand_detector import detect_brand_impersonation


def detect_phishing(html, url):

    content_result = analyze_webpage(html, url)

    brand_result = detect_brand_impersonation(html, url)

    indicators = (
        content_result["indicators"] +
        brand_result["indicators"]
    )

    score = (
        content_result["score"] +
        brand_result["score"]
    )

    score = min(score, 100)

    if score >= 70:
        risk = "High Risk"

    elif score >= 30:
        risk = "Medium Risk"

    else:
        risk = "Low Risk"

    return {
        "url": url,
        "risk": risk,
        "score": score,
        "indicators": indicators,
        "content_analysis": content_result,
        "brand_analysis": brand_result
    }