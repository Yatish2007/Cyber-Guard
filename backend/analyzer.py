HIGH_RISK = {
    "digital arrest": "The phrase 'digital arrest' is strongly associated with impersonation scams.",
    "skype call": "Scammers may use video calls to impersonate law-enforcement officials.",
    "cbi": "A claimed CBI identity should be independently verified.",
    "police": "A claimed police identity should be independently verified.",
    "customs department": "Scammers may impersonate customs officials.",
    "wire transfer": "Requests to transfer money under pressure are a serious warning sign.",
    "rbi safe account": "There is no legitimate process of transferring money to an 'RBI safe account'.",
    "deactivated today": "Urgent account-deactivation threats are commonly used in phishing.",
    "install from unknown": "Installing apps from unknown sources can expose your device to malware.",
    "apk-download": "Unexpected APK download prompts can be risky."
}
MEDIUM_RISK = ["urgent", "verify kyc", "suspended", "penalty", "warrant", "reward", "lottery", "winner", "click here", "immediately", "account blocked"]
ADVICE = [
    "Do not click suspicious links or install apps sent by unknown people.",
    "Never share OTPs, passwords, UPI PINs or banking credentials.",
    "Verify the sender using an official website or phone number you find independently.",
    "If money has been lost in India, contact your bank immediately and call 1930."
]

def analyze_text(text: str, category: str):
    if category in ("url", "phishing") and text.strip().lower().startswith(("http://", "https://")) and not any(c.isspace() for c in text.strip()):
        from phishing import scan_url
        return {**scan_url(text.strip()), "advice": ADVICE}
    if category == "url":
        from phishing import scan_url
        return {**scan_url(text.strip()), "advice": ADVICE}
    content = text.lower()
    flags = []
    score = 0
    for phrase, explanation in HIGH_RISK.items():
        if phrase in content:
            flags.append(explanation)
            score += 25
    for phrase in MEDIUM_RISK:
        if phrase in content:
            flags.append(f"Contains the pressure or persuasion phrase: '{phrase}'.")
            score += 8
    if category == "url":
        if content.startswith("http://"):
            flags.append("The URL uses HTTP rather than encrypted HTTPS.")
            score += 20
        if any(tld in content for tld in (".xyz", ".top", ".click", ".work", ".gq", ".info")):
            flags.append("The URL uses a TLD that may warrant additional scrutiny; TLD alone is not proof.")
            score += 15
    score = min(score, 100)
    level = "High" if score >= 50 else "Medium" if score >= 20 else "Low"
    if not flags:
        summary = "The basic rule engine did not find known warning phrases. This does not prove the content is safe."
    else:
        summary = "Potential warning signs were found. Treat the content cautiously and verify it independently."
    return {
        "risk_level": level,
        "score": score,
        "summary": summary,
        "flags": flags,
        "advice": ADVICE
    }
