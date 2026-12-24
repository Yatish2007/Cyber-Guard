"""Defensive URL analysis. Never connects to the submitted website."""
from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).resolve().parent / ".env", override=True)

import os, re, ipaddress, base64, json
from urllib.parse import urlsplit, unquote, quote
from urllib.request import Request, urlopen

BRANDS = {'paypal': ('paypal.com',), 'google': ('google.com',), 'microsoft': ('microsoft.com','live.com','office.com'), 'apple': ('apple.com','icloud.com'), 'sbi': ('sbi.co.in','onlinesbi.sbi','bank.sbi'), 'amazon': ('amazon.com','amazon.in')}

def request_json(url, headers=None, body=None):
    req = Request(url, data=json.dumps(body).encode() if body is not None else None, headers=headers or {})
    with urlopen(req, timeout=8) as response:
        return json.loads(response.read(1024*1024))

def scan_url(url):
    flags, checks = [], []
    score = 0
    def add(points, message):
        nonlocal score
        score += points
        flags.append(message)
    try:
        p = urlsplit(url.strip())
        host = (p.hostname or '').rstrip('.').encode('idna').decode().lower()
        if p.scheme not in ('http','https') or not host or any(c.isspace() for c in url) or not re.fullmatch(r'[a-z0-9.:-]+',host):
            raise ValueError()
        _ = p.port
    except (ValueError, UnicodeError):
        return {'risk_level':'Unknown','score':0,'summary':'Enter a valid HTTP or HTTPS URL. No scan performed.','flags':[], 'checks':[]}
    if p.scheme == 'http': add(15,'Unencrypted HTTP connection.')
    if p.username is not None: add(25,'Embedded user information can disguise the destination.')
    try:
        ip = ipaddress.ip_address(host)
        add(20,'URL uses an IP address rather than a domain name.')
        public = ip.is_global
    except ValueError:
        public = '.' in host and not host.endswith(('.localhost','.local','.internal','.invalid','.test','.example','.onion')) and host not in ('example.com','example.org','example.net') and not host.endswith(('.example.com','.example.org','.example.net'))
    if host.endswith(('.xyz','.top','.click','.work','.gq','.info','.zip')): add(10,'Domain extension warrants additional scrutiny.')
    if 'xn--' in host: add(15,'Internationalized hostname: check for lookalike characters.')
    if host.count('.') >= 4: add(10,'Many hostname labels can obscure the actual destination.')
    if len(url)>180: add(10,'Unusually long URL.')
    if host in ('bit.ly','tinyurl.com','t.co','is.gd'): add(15,'Shortened URL conceals the destination.')
    terms = set(re.findall(r'[a-z]+',unquote(host+p.path).lower()))
    if terms & {'login','verify','password','kyc','otp','signin','reset','credential'}: add(15,'URL contains account or credential-related terms.')
    if terms & {'urgent','winner','reward','prize','suspended','blocked'}: add(15,'URL contains pressure or reward terms.')
    for brand, domains in BRANDS.items():
        if brand in terms and not any(host==d or host.endswith('.'+d) for d in domains):
            add(30,'Possible '+brand+' brand impersonation on an unrelated domain.'); break
    confirmed = False
    # Only send public-looking URLs, without userinfo, query or fragment, to external services.
    eligible = public and p.username is None and not p.query and not p.fragment
    vt = os.getenv('VIRUSTOTAL_API_KEY')
    gsb = os.getenv('GOOGLE_SAFE_BROWSING_API_KEY')
    if not eligible: checks.append('Online reputation skipped: local/reserved URL or potentially sensitive URL components.')
    if eligible and vt:
        try:
            uid = base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
            data = request_json('https://www.virustotal.com/api/v3/urls/'+uid, {'x-apikey':vt})
            stats = data['data']['attributes']['last_analysis_stats']
            malicious, suspicious = stats.get('malicious',0),stats.get('suspicious',0)
            checks.append(f'VirusTotal: {malicious} malicious and {suspicious} suspicious vendor reports (existing record).')
            if malicious: add(60,'VirusTotal vendors reported malicious activity.'); confirmed = malicious >= 2
            elif suspicious: add(25,'VirusTotal vendors reported suspicious activity.')
        except Exception: checks.append('VirusTotal lookup unavailable or URL not previously recorded; no clean verdict inferred.')
    elif eligible: checks.append('VirusTotal not configured.')
    if eligible and gsb:
        try:
            body={'client':{'clientId':'cyberguard','clientVersion':'2.0'},'threatInfo':{'threatTypes':['SOCIAL_ENGINEERING','MALWARE','UNWANTED_SOFTWARE'],'platformTypes':['ANY_PLATFORM'],'threatEntryTypes':['URL'],'threatEntries':[{'url':url}]}}
            data=request_json('https://safebrowsing.googleapis.com/v4/threatMatches:find?key='+quote(gsb,safe=''),{'Content-Type':'application/json'},body)
            if data.get('matches'): add(85,'Google Safe Browsing reports a known threat.'); confirmed=True; checks.append('Google Safe Browsing: threat match.')
            else: checks.append('Google Safe Browsing: no known match; not proof of safety.')
        except Exception: checks.append('Google Safe Browsing lookup unavailable.')
    elif eligible: checks.append('Google Safe Browsing not configured.')
    score=min(score,100)
    level='High' if score>=50 else 'Medium' if score>=20 else 'Unknown'
    return {'risk_level':level,'score':score,'flags':flags,'checks':checks,'summary': 'Threat intelligence reports a known threat.' if confirmed else 'Potential warning signs found; phishing is not confirmed.' if flags else 'Insufficient evidence to establish safety.','limitation':'Heuristic score, not a probability. No target webpage is opened or inspected. New phishing pages may be missed.'}
