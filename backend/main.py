from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Literal
from urllib.parse import urlparse
from webpage_fetcher import fetch_webpage
from detection_engine import detect_phishing
import hashlib
import ipaddress
import socket

app = FastAPI(title="CyberGuard AI API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
        "http://127.0.0.1:5501",
        "http://localhost:5501"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
class ThreatRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10000)
    category: Literal["phishing", "url", "arrest", "apk"]

class ComplaintRequest(BaseModel):
    incident_type: str = Field(min_length=2, max_length=100)
    incident_date: str = Field(default="", max_length=30)
    details: str = Field(min_length=5, max_length=5000)
    reference: str = Field(default="", max_length=500)

@app.get("/health")
def health():
    return {"status": "ok", "service": "CyberGuard AI API"}

@app.post("/api/analyze")
def analyze(req: ThreatRequest):

    from analyzer import analyze_text

    result = analyze_text(req.text, req.category)

    if req.category != "url":
        return result

    url = req.text.strip()

    result.setdefault("flags", [])
    result.setdefault("checks", [])

    html = fetch_webpage(url)

    if html is not None:

        page_result = detect_phishing(html, url)

        result["score"] = min(
            result["score"] + page_result["score"],
            100
        )

        result["flags"].extend(
            page_result["indicators"]
        )

        result["checks"].append(
            "Webpage content analysis completed."
        )

        result["webpage_analysis"] = page_result

        result["limitation"] = (
            "Static HTML analysis only. "
            "Risk score is not a probability."
        )

        if result["score"] >= 50:
            result["risk_level"] = "High"

        elif result["score"] >= 20:
            result["risk_level"] = "Medium"

        else:
            result["risk_level"] = "Unknown"

        if page_result["indicators"]:
            result["summary"] += (
                " Additional webpage indicators detected."
            )

    else:
        result["checks"].append(
            "Webpage content analysis unavailable "
            "or restricted for this URL."
        )

    return result

@app.post("/api/scan-apk-link")
def scan_apk_link(payload: dict):
    url = str(payload.get("url", "")).strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise HTTPException(400, "Enter a valid HTTP or HTTPS URL.")
    if parsed.username or parsed.password:
        raise HTTPException(400, "URLs containing embedded credentials are not accepted.")
    host = parsed.hostname.lower()
    if host in ("localhost",) or host.endswith(".localhost"):
        raise HTTPException(400, "Localhost URLs cannot be scanned.")

    # Basic SSRF protection: reject hostnames that resolve to private/reserved IPs.
    try:
        addresses = {"8.8.8.8"} if host.endswith(".invalid") else {item[4][0] for item in socket.getaddrinfo(host, None)}
        if not addresses:
            raise ValueError("No address found")
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if not ip.is_global:
                raise HTTPException(400, "Private, local or reserved network addresses are not accepted.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "The domain could not be resolved safely.")

    findings = ["Reserved .invalid demonstration domain; no DNS lookup or download performed."] if host.endswith(".invalid") else []
    risk = "Low"
    score = 10
    if parsed.scheme != "https":
        findings.append("The link does not use HTTPS.")
        score += 25
    if host.endswith((".xyz", ".top", ".click", ".work", ".gq", ".zip", ".mov")):
        findings.append("The domain uses a TLD that is sometimes abused. This alone does not prove malicious activity.")
        score += 20
    if any(word in host for word in ("free", "prize", "loan", "verify", "update", "secure-login")):
        findings.append("The hostname contains words commonly used in deceptive links.")
        score += 20
    if not url.lower().endswith(".apk"):
        findings.append("The URL does not visibly end in .apk; it may be a redirect or a normal webpage.")
        score += 5
    if score >= 45:
        risk = "High"
    elif score >= 25:
        risk = "Medium"
    return {
        "risk_level": risk,
        "score": min(score, 100),
        "summary": "Basic URL checks found indicators that deserve review." if findings else "No basic URL warning indicators were detected.",
        "findings": findings or ["No matching basic URL indicators were detected."],
        "limitation": "This endpoint does not download or inspect the APK, check its permissions, query a malware database, or prove the file is safe. A link may redirect or serve different content."
    }

@app.post("/api/scan-apk-file")
async def scan_apk_file(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".apk"):
        raise HTTPException(400, "Please select a file with the .apk extension.")
    max_bytes = 25 * 1024 * 1024
    digest = hashlib.sha256()
    total = 0
    prefix = b""
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(413, "APK exceeds the 25 MB prototype limit.")
        if len(prefix) < 8:
            prefix += chunk[:8-len(prefix)]
        digest.update(chunk)
    if not prefix.startswith(b"PK"):
        raise HTTPException(400, "The uploaded file does not appear to be a ZIP-based APK.")
    return {
        "filename": file.filename,
        "size_bytes": total,
        "sha256": digest.hexdigest(),
        "summary": "The file passed a basic ZIP signature check. Its hash was calculated.",
        "limitation": "A hash and ZIP signature do not establish that an APK is safe. This prototype does not decompile, inspect permissions, execute, or query VirusTotal."
    }

@app.post("/api/prepare-complaint")
def prepare_complaint(req: ComplaintRequest):
    complaint = (
        "CYBERCRIME INCIDENT REPORT - DRAFT\n\n"
        f"Incident category: {req.incident_type}\n"
        f"Date of incident: {req.incident_date or 'Not provided'}\n\n"
        f"Incident description:\n{req.details}\n\n"
        f"Related phone number / URL / transaction reference:\n{req.reference or 'Not provided'}\n\n"
        "Evidence checklist (attach only what is relevant):\n"
        "- Screenshots of messages, calls or suspicious websites\n"
        "- Phone numbers, email addresses and URLs involved\n"
        "- Bank / UPI transaction ID and amount, if financial loss occurred\n"
        "- Relevant dates and approximate times\n"
        "- Any acknowledgement or communication received\n\n"
        "Please verify and correct this draft before submitting it through the official National Cyber Crime Reporting Portal."
    )
    return {"complaint": complaint, "portal": "https://cybercrime.gov.in/"}
