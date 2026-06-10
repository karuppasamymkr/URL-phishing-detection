"""
PhishGuard CLI – URL-Based Phishing Detection System
=====================================================
PRD v1.0  |  June 2026

Usage:
    python main.py https://example.com
    python main.py                        (interactive mode)
"""

import re
import sys
import ssl
import socket
import urllib.parse
from datetime import datetime, timezone

# ── third-party (installed via pip) ─────────────────────────────────────────
try:
    import requests
    import validators
    import tldextract
except ImportError as e:
    print(f"[ERROR] Missing dependency: {e}")
    print("  Run: python -m pip install requests validators tldextract")
    sys.exit(1)

requests.packages.urllib3.disable_warnings()  # suppress SSL warnings in output

# ════════════════════════════════════════════════════════════════════════════
#  CONSTANTS
# ════════════════════════════════════════════════════════════════════════════

# FR-7 – known URL shorteners
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "cutt.ly", "rb.gy", "short.link", "shorte.st",
    "cli.gs", "bc.vc", "trib.al", "dlvr.it",
}

# FR-2 – high-risk TLDs
SUSPICIOUS_TLDS = {
    ".zip", ".review", ".top", ".xyz", ".tk", ".ml", ".ga", ".cf",
    ".gq", ".pw", ".click", ".link", ".win", ".info", ".biz", ".online",
    ".site", ".website", ".tech", ".live",
}

# FR-10 – phishing keywords
PHISHING_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "banking", "update", "password", "authentication",
    "confirm", "webscr", "cmd=", "dispatch", "recover", "suspend",
    "alert", "validate", "unlock", "reset",
]

# FR-2 – popular brand domains for typosquatting detection
TRUSTED_DOMAINS = [
    "google", "youtube", "facebook", "twitter", "instagram", "linkedin",
    "microsoft", "apple", "amazon", "paypal", "ebay", "netflix", "github",
    "dropbox", "icloud", "outlook", "office365", "chase", "wellsfargo",
    "bankofamerica", "citibank", "usps", "fedex", "dhl",
]

# FR-9 – static mini-blacklist (offline fallback when APIs unavailable)
STATIC_BLACKLIST = {
    "paypal-secure-login.xyz", "amazon-security-alert.com",
    "apple-id-verify.tk", "secure-banking-login.info",
    "microsoft-support-alert.xyz", "ebay-login-verify.net",
    "free-lucky-draw-2024.win", "update-your-password-now.com",
    "1nstagram-login.com", "secure-paypa1.com",
}

# FR-11 – scoring weights
WEIGHTS = {
    "blacklisted":          40,
    "ip_url":               20,
    "redirect_abuse":       15,
    "url_length":           10,
    "obfuscation":          10,
    "suspicious_keywords":  15,   # 3+ keywords = clear phishing signal
    # bonus indicators (partial weights)
    "suspicious_tld":       15,   # high-risk TLD is a strong signal
    "typosquatting":        15,
    "url_shortener":         7,
    "no_https":              5,
    "ssl_invalid":           8,
}

# FR-4 – URL length thresholds
LEN_LOW    = 54
LEN_MEDIUM = 75

# FR-6 – redirect thresholds
REDIRECT_MEDIUM = 3
REDIRECT_HIGH   = 5


# ════════════════════════════════════════════════════════════════════════════
#  HELPER UTILITIES
# ════════════════════════════════════════════════════════════════════════════

def _normalize_url(url: str) -> str:
    """Auto-prepend https:// if no scheme is present."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _is_valid_url(url: str) -> bool:
    """Return True if url passes basic validators check."""
    return bool(validators.url(url))


def _is_ipv4(hostname: str) -> bool:
    pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    return bool(re.match(pattern, hostname))


def _is_ipv6(hostname: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, hostname.strip("[]"))
        return True
    except (socket.error, OSError):
        return False


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein distance between two strings."""
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j] + (ca != cb), prev[j + 1] + 1, curr[j] + 1))
        prev = curr
    return prev[-1]


# ════════════════════════════════════════════════════════════════════════════
#  ANALYSIS MODULES
# ════════════════════════════════════════════════════════════════════════════

class Finding:
    """Single analysis finding."""
    def __init__(self, key: str, safe: bool, message: str, weight: int = 0):
        self.key     = key
        self.safe    = safe          # True = good, False = risky
        self.message = message
        self.weight  = weight        # risk points added when not safe

    def icon(self) -> str:
        return "✓" if self.safe else "✗"


# ── FR-3 : IP-based URL detection ───────────────────────────────────────────

def check_ip_url(parsed) -> Finding:
    hostname = parsed.hostname or ""
    if _is_ipv4(hostname) or _is_ipv6(hostname):
        return Finding("ip_url", False,
                       f"IP-based URL detected ({hostname})",
                       WEIGHTS["ip_url"])
    return Finding("ip_url", True, "No raw IP address in hostname", 0)


# ── FR-4 : URL length ────────────────────────────────────────────────────────

def check_url_length(url: str) -> Finding:
    n = len(url)
    if n > LEN_MEDIUM:
        return Finding("url_length", False,
                       f"URL length is HIGH ({n} chars, threshold {LEN_MEDIUM})",
                       WEIGHTS["url_length"])
    if n > LEN_LOW:
        return Finding("url_length", False,
                       f"URL length is MEDIUM ({n} chars, threshold {LEN_LOW})",
                       WEIGHTS["url_length"] // 2)
    return Finding("url_length", True, f"URL length is acceptable ({n} chars)", 0)


# ── FR-5 : Obfuscation detection ─────────────────────────────────────────────

def check_obfuscation(url: str) -> Finding:
    reasons = []
    decoded = urllib.parse.unquote(url)
    if decoded != url:
        reasons.append("URL-encoded characters detected")
    if re.search(r"%[0-9a-fA-F]{2}", url):
        reasons.append("Hex-encoded segments found")
    if re.search(r"[\u0080-\uffff]", url):
        reasons.append("Unicode characters in URL")
    special_count = sum(url.count(c) for c in ["@", "//", "\\", ".."])
    if special_count > 2:
        reasons.append(f"Excessive special symbols ({special_count})")
    if reasons:
        return Finding("obfuscation", False,
                       "URL obfuscation detected: " + "; ".join(reasons),
                       WEIGHTS["obfuscation"])
    return Finding("obfuscation", True, "No URL obfuscation detected", 0)


# ── FR-6 : Redirect analysis ─────────────────────────────────────────────────

def check_redirects(url: str) -> tuple[Finding, list[str]]:
    chain = []
    try:
        resp = requests.get(
            url, allow_redirects=True,
            timeout=5, verify=False,
            headers={"User-Agent": "PhishGuard/1.0"}
        )
        # Build redirect chain
        for r in resp.history:
            chain.append(r.url)
        chain.append(resp.url)   # final destination

        hop_count = len(resp.history)
        if hop_count > REDIRECT_HIGH:
            return Finding("redirect_abuse", False,
                           f"Excessive redirects detected ({hop_count} hops)",
                           WEIGHTS["redirect_abuse"]), chain
        if hop_count > REDIRECT_MEDIUM:
            return Finding("redirect_abuse", False,
                           f"Multiple redirects detected ({hop_count} hops)",
                           WEIGHTS["redirect_abuse"] // 2), chain
        return Finding("redirect_abuse", True,
                       f"Redirect count acceptable ({hop_count} hops)", 0), chain

    except requests.exceptions.SSLError:
        return Finding("redirect_abuse", False,
                       "SSL error during redirect analysis",
                       WEIGHTS["redirect_abuse"] // 3), chain
    except requests.exceptions.ConnectionError:
        return Finding("redirect_abuse", False,
                       "URL unreachable – domain does not resolve (DNS failure)",
                       WEIGHTS["redirect_abuse"]), chain
    except requests.exceptions.Timeout:
        return Finding("redirect_abuse", False,
                       "Connection timed out during redirect analysis",
                       WEIGHTS["redirect_abuse"] // 2), chain
    except Exception as exc:
        return Finding("redirect_abuse", False,
                       f"Redirect analysis error: {exc}",
                       WEIGHTS["redirect_abuse"] // 2), chain


# ── FR-7 : URL shortener detection ───────────────────────────────────────────

def check_shortener(parsed) -> Finding:
    hostname = (parsed.hostname or "").lower().lstrip("www.")
    if hostname in SHORTENERS:
        return Finding("url_shortener", False,
                       f"URL shortening service detected ({hostname})",
                       WEIGHTS["url_shortener"])
    return Finding("url_shortener", True, "Not a known URL shortening service", 0)


# ── FR-8 : HTTPS / SSL validation ────────────────────────────────────────────

def check_ssl(parsed) -> list[Finding]:
    findings = []
    if parsed.scheme != "https":
        findings.append(Finding("no_https", False,
                                "HTTPS not enabled – connection is unencrypted",
                                WEIGHTS["no_https"]))
        return findings
    findings.append(Finding("no_https", True, "HTTPS enabled", 0))

    hostname = parsed.hostname or ""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=4) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                # Check expiry
                expire_str = cert.get("notAfter", "")
                if expire_str:
                    expire_dt = datetime.strptime(
                                    expire_str, "%b %d %H:%M:%S %Y %Z"
                                ).replace(tzinfo=timezone.utc)
                    if expire_dt < datetime.now(timezone.utc):
                        findings.append(Finding("ssl_invalid", False,
                                                "SSL certificate has EXPIRED",
                                                WEIGHTS["ssl_invalid"]))
                    else:
                        findings.append(Finding("ssl_invalid", True,
                                                f"SSL certificate valid (expires {expire_dt.date()})", 0))
                else:
                    findings.append(Finding("ssl_invalid", True, "SSL certificate present", 0))
    except ssl.SSLCertVerificationError:
        findings.append(Finding("ssl_invalid", False,
                                "SSL certificate is INVALID or self-signed",
                                WEIGHTS["ssl_invalid"]))
    except (socket.timeout, ConnectionRefusedError, OSError):
        findings.append(Finding("ssl_invalid", False,
                                "Could not verify SSL certificate (host unreachable)",
                                WEIGHTS["ssl_invalid"] // 2))
    except Exception as exc:
        findings.append(Finding("ssl_invalid", False,
                                f"SSL check error: {exc}",
                                WEIGHTS["ssl_invalid"] // 2))
    return findings


# ── FR-9 : Blacklist lookup ───────────────────────────────────────────────────

def check_blacklist(parsed) -> Finding:
    hostname = (parsed.hostname or "").lower().lstrip("www.")

    # 1. Static offline blacklist
    if hostname in STATIC_BLACKLIST:
        return Finding("blacklisted", False,
                       f"Domain found in local phishing blacklist ({hostname})",
                       WEIGHTS["blacklisted"])

    # 2. OpenPhish public feed (best-effort, no API key needed)
    try:
        resp = requests.get(
            "https://openphish.com/feed.txt",
            timeout=4,
            headers={"User-Agent": "PhishGuard/1.0"}
        )
        if resp.status_code == 200:
            feed = resp.text.lower()
            if hostname in feed or (parsed.scheme + "://" + hostname) in feed:
                return Finding("blacklisted", False,
                               f"Domain found in OpenPhish feed ({hostname})",
                               WEIGHTS["blacklisted"])
    except Exception:
        pass   # continue with other checks

    return Finding("blacklisted", True,
                   "Domain not found in checked blacklists", 0)


# ── FR-10 : Suspicious keyword detection ─────────────────────────────────────

def check_keywords(url: str) -> Finding:
    url_lower = url.lower()
    found = [kw for kw in PHISHING_KEYWORDS if kw in url_lower]
    if len(found) >= 3:
        return Finding("suspicious_keywords", False,
                       f"Multiple phishing keywords detected: {', '.join(found)}",
                       WEIGHTS["suspicious_keywords"])
    if found:
        return Finding("suspicious_keywords", False,
                       f"Phishing keyword(s) detected: {', '.join(found)}",
                       WEIGHTS["suspicious_keywords"] // 2)
    return Finding("suspicious_keywords", True,
                   "No suspicious phishing keywords found", 0)


# ── FR-2 : Domain analysis (TLD + typosquatting) ─────────────────────────────

def check_domain(parsed) -> list[Finding]:
    findings = []
    ext = tldextract.extract(parsed.geturl() if hasattr(parsed, "geturl") else
                             parsed.scheme + "://" + (parsed.hostname or ""))
    domain   = ext.domain.lower()
    suffix   = "." + ext.suffix.lower() if ext.suffix else ""
    hostname = (parsed.hostname or "").lower()

    # Suspicious TLD
    if any(hostname.endswith(t) for t in SUSPICIOUS_TLDS):
        findings.append(Finding("suspicious_tld", False,
                                f"High-risk TLD detected ({suffix})",
                                WEIGHTS["suspicious_tld"]))
    else:
        findings.append(Finding("suspicious_tld", True,
                                f"TLD appears normal ({suffix})", 0))

    # Typosquatting: Levenshtein distance ≤ 2 against trusted brands
    typo_hits = []
    for brand in TRUSTED_DOMAINS:
        dist = _levenshtein(domain, brand)
        if 0 < dist <= 2:
            typo_hits.append(brand)
    if typo_hits:
        findings.append(Finding("typosquatting", False,
                                f"Potential typosquatting detected (similar to: {', '.join(typo_hits)})",
                                WEIGHTS["typosquatting"]))
    else:
        findings.append(Finding("typosquatting", True,
                                "No typosquatting pattern detected", 0))

    return findings


# ════════════════════════════════════════════════════════════════════════════
#  FR-11 : RISK SCORING ENGINE
# ════════════════════════════════════════════════════════════════════════════

def compute_risk(findings: list[Finding]) -> tuple[int, str]:
    raw = sum(f.weight for f in findings if not f.safe)
    score = min(raw, 100)

    if score <= 25:
        classification = "SAFE"
    elif score <= 50:
        classification = "SUSPICIOUS"
    elif score <= 75:
        classification = "HIGH RISK"
    else:
        classification = "PHISHING LIKELY"

    return score, classification


# ════════════════════════════════════════════════════════════════════════════
#  FR-12 : REPORT GENERATOR
# ════════════════════════════════════════════════════════════════════════════

RISK_COLORS = {
    "SAFE":             "\033[92m",   # green
    "SUSPICIOUS":       "\033[93m",   # yellow
    "HIGH RISK":        "\033[91m",   # red
    "PHISHING LIKELY":  "\033[95m",   # magenta
}
RESET = "\033[0m"
BOLD  = "\033[1m"


def _risk_bar(score: int) -> str:
    filled = score // 5
    bar = "█" * filled + "░" * (20 - filled)
    return f"[{bar}] {score}/100"


def print_report(url: str, score: int, classification: str,
                 findings: list[Finding], redirect_chain: list[str]) -> None:
    color = RISK_COLORS.get(classification, "")
    width = 60

    print()
    print("=" * width)
    print(f"{'PHISHGUARD REPORT':^{width}}")
    print("=" * width)
    print(f"\n  URL          : {url}")
    print(f"  Risk Score   : {_risk_bar(score)}")
    print(f"  Classification: {color}{BOLD}{classification}{RESET}\n")

    print("-" * width)
    print("  Findings:")
    print("-" * width)
    for f in findings:
        print(f"  {f.icon()}  {f.message}")

    if redirect_chain and len(redirect_chain) > 1:
        print()
        print("  Redirect Chain:")
        for i, hop in enumerate(redirect_chain, 1):
            print(f"    {i} → {hop}")

    print()
    print("-" * width)
    print("  Recommendations:")
    print("-" * width)
    if classification == "SAFE":
        print("  ✓  URL appears safe. Exercise normal caution.")
    elif classification == "SUSPICIOUS":
        print("  ⚠  Proceed with caution.")
        print("  ⚠  Verify the domain independently before entering credentials.")
    else:
        print("  ✗  Do NOT visit this website.")
        print("  ✗  Block the domain on your network/firewall.")
        print("  ✗  Report to your security team or IT administrator.")
        print("  ✗  If received via email, report as phishing.")
    print("=" * width)
    print()


# ════════════════════════════════════════════════════════════════════════════
#  CORE ANALYSER  (ties all modules together)
# ════════════════════════════════════════════════════════════════════════════

def analyse(raw_url: str) -> None:
    # --- Input validation ---------------------------------------------------
    url = _normalize_url(raw_url)
    if not _is_valid_url(url):
        print(f"\n  [ERROR] '{raw_url}' is not a valid URL. Please check the format.\n")
        return

    parsed = urllib.parse.urlparse(url)
    print(f"\n  [*] Analysing: {url}")
    print("  Please wait...\n")

    findings: list[Finding] = []

    # FR-3: IP check
    findings.append(check_ip_url(parsed))

    # FR-4: URL length
    findings.append(check_url_length(url))

    # FR-5: Obfuscation
    findings.append(check_obfuscation(url))

    # FR-7: Shortener
    findings.append(check_shortener(parsed))

    # FR-8: HTTPS / SSL
    findings.extend(check_ssl(parsed))

    # FR-9: Blacklist
    findings.append(check_blacklist(parsed))

    # FR-10: Keywords
    findings.append(check_keywords(url))

    # FR-2: Domain (TLD + typosquatting)
    findings.extend(check_domain(parsed))

    # FR-6: Redirects (network call – last to avoid connection on known bad)
    redirect_finding, redirect_chain = check_redirects(url)
    findings.append(redirect_finding)

    # FR-11: Score
    score, classification = compute_risk(findings)

    # FR-12: Report
    print_report(url, score, classification, findings, redirect_chain)


# ════════════════════════════════════════════════════════════════════════════
#  DEMO  (acceptance criteria from PRD §11)
# ════════════════════════════════════════════════════════════════════════════

DEMO_URLS = [
    "https://google.com",
    "http://192.168.0.10/login",
    "https://secure-login-update-verification-bank.xyz",
    "http://paypal-secure-login.xyz/verify?user=admin",
    "https://github.com/user/repo",
]


def run_demo() -> None:
    print(f"\n{'=' * 60}")
    print(f"{'PHISHGUARD DEMO – PRD ACCEPTANCE TESTS':^60}")
    print(f"{'=' * 60}")
    for u in DEMO_URLS:
        analyse(u)
        input("  Press ENTER for next URL...")


# ════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ════════════════════════════════════════════════════════════════════════════

def main() -> None:
    banner = r"""
  ____  _     _     _      ____                     _ 
 |  _ \| |__ (_)___| |__  / ___|_   _  __ _ _ __ __| |
 | |_) | '_ \| / __| '_ \| |  _| | | |/ _` | '__/ _` |
 |  __/| | | | \__ \ | | | |_| | |_| | (_| | | | (_| |
 |_|   |_| |_|_|___/_| |_|\____|\__,_|\__,_|_|  \__,_|
   URL-Based Phishing Detection System  v1.0  June 2026
    """
    print(banner)

    # CLI argument mode
    if len(sys.argv) > 1:
        analyse(sys.argv[1])
        return

    # Interactive menu
    while True:
        print("  Options:")
        print("    1. Analyse a URL")
        print("    2. Run demo (PRD acceptance tests)")
        print("    3. Exit")
        choice = input("\n  Choice [1/2/3]: ").strip()

        if choice == "1":
            url = input("  Enter URL: ").strip()
            if url:
                analyse(url)
        elif choice == "2":
            run_demo()
        elif choice == "3":
            print("\n  Goodbye!\n")
            break
        else:
            print("  Invalid choice. Please enter 1, 2, or 3.\n")


if __name__ == "__main__":
    main()
