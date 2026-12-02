import re
from urllib.parse import urlparse

# Known safe domains (customize as needed)
TRUSTED_DOMAINS = {
    "google.com", "github.com", "microsoft.com", "linkedin.com", "virtualwork.in"
}

# Suspicious URL shorteners and risky TLDs
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
RISKY_TLDS = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".zip")

# Keyword patterns for heuristic detection
URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\baction required\b",
    r"\baccount suspended\b", r"\bverify within 24 hours\b",
    r"\bfinal warning\b", r"\bunauthorized login\b", r"\bact now\b"
]

SENSITIVE_DATA_PATTERNS = [
    r"\bpassword\b", r"\botp\b", r"\bone[- ]time password\b",
    r"\bcredit card\b", r"\bdebit card\b", r"\bcvv\b", r"\bpin\b",
    r"\bbank account\b", r"\baadhaar\b", r"\bpan card\b", r"\bupi\b",
    r"\bsocial security\b", r"\blogin credentials\b"
]


def extract_urls(text: str) -> list[str]:
    """Extract all HTTP/HTTPS URLs from the email text."""
    url_pattern = r"https?://[^\s<>\"')\]}]+"
    return re.findall(url_pattern, text, flags=re.IGNORECASE)


def analyze_links(urls: list[str]) -> tuple[int, list[str]]:
    """Evaluate extracted URLs for untrusted domains, shorteners, or IP links."""
    score = 0
    flags = []

    for url in urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower().split(":")[0]

        if not domain:
            continue

        # Check for raw IP address in URL (e.g., http://192.168.1.1/login)
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
            score += 3
            flags.append(f"Raw IP address link detected: {url}")
            continue

        # Check for URL shorteners
        if domain in SHORTENERS:
            score += 2
            flags.append(f"URL shortener detected (hides destination): {url}")

        # Check for risky top-level domains
        if domain.endswith(RISKY_TLDS):
            score += 2
            flags.append(f"High-risk domain extension detected: {domain}")

        # Check if domain is outside trusted list
        if not any(domain == td or domain.endswith("." + td) for td in TRUSTED_DOMAINS):
            score += 1
            flags.append(f"Unknown/unverified external link: {domain}")

    return score, flags


def analyze_email(subject: str, body: str) -> dict:
    """Scan email subject and body and return risk score, level, and reasons."""
    full_text = f"{subject}\n{body}"
    risk_score = 0
    reasons = []

    # 1. Check for urgent/threatening language
    urgency_hits = [
        pat.strip(r"\b") for pat in URGENCY_PATTERNS
        if re.search(pat, full_text, flags=re.IGNORECASE)
    ]
    if urgency_hits:
        risk_score += len(urgency_hits) * 2
        reasons.append(f"Urgent/coercive language detected: {', '.join(urgency_hits)}")

    # 2. Check for sensitive data prompts
    sensitive_hits = [
        pat.strip(r"\b") for pat in SENSITIVE_DATA_PATTERNS
        if re.search(pat, full_text, flags=re.IGNORECASE)
    ]
    if sensitive_hits:
        risk_score += len(sensitive_hits) * 3
        reasons.append(f"Requests sensitive information: {', '.join(sensitive_hits)}")

    # 3. Check links
    urls = extract_urls(full_text)
    link_score, link_flags = analyze_links(urls)
    risk_score += link_score
    reasons.extend(link_flags)

    # Determine overall risk classification
    if risk_score >= 6:
        risk_level = "HIGH RISK (Likely Phishing)"
    elif risk_score >= 3:
        risk_level = "SUSPICIOUS (Proceed with Caution)"
    else:
        risk_level = "SAFE (Low Risk)"

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": reasons
    }


def main():
    print("=== Email Risk Analyzer ===")
    subject = input("Enter Email Subject: ").strip()
    print("Enter Email Body (type 'END' on a new line when finished):")

    body_lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        body_lines.append(line)

    body = "\n".join(body_lines)
    result = analyze_email(subject, body)

    print("\n--- Scan Report ---")
    print(f"Risk Level : {result['risk_level']}")
    print(f"Risk Score : {result['risk_score']}")

    if result["reasons"]:
        print("Flagged Indicators:")
        for reason in result["reasons"]:
            print(f"  - {reason}")
    else:
        print("No suspicious patterns detected.")


if __name__ == "__main__":
    main()
