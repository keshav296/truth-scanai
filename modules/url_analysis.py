
import re
from urllib.parse import urlparse


def analyze_url(url):

    # Check empty input
    if not url or not url.strip():
        return {
            "risk_score": 0,
            "risk_level": "No Input",
            "indicators": [],
            "message": "Please enter a URL to analyze."
        }

    url = url.strip()

    # Add scheme if missing, for parsing only
    parsed_url = urlparse(
        url if "://" in url else "https://" + url
    )

    domain = parsed_url.netloc.lower()
    full_url = url.lower()

    indicators = []

    # Check valid URL structure
    if not domain or "." not in domain:
        return {
            "risk_score": 0,
            "risk_level": "Invalid URL",
            "indicators": [],
            "message": "Please enter a valid URL."
        }

    # Check HTTP instead of HTTPS
    if parsed_url.scheme.lower() == "http":
        indicators.append({
            "category": "Connection Security",
            "keyword": "HTTP instead of HTTPS"
        })

    # Check IP address in domain
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"

    if re.match(ip_pattern, domain.split(":")[0]):
        indicators.append({
            "category": "IP Address",
            "keyword": "URL uses an IP address"
        })

    # Check URL shorteners
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly"
    ]

    if any(shortener in domain for shortener in shorteners):
        indicators.append({
            "category": "Shortened URL",
            "keyword": "URL shortener detected"
        })

    # Check suspicious words
    suspicious_words = [
        "login",
        "verify",
        "account",
        "secure",
        "password",
        "banking",
        "free",
        "prize"
    ]

    for word in suspicious_words:
        if re.search(r"(?<!\w)" + re.escape(word) + r"(?!\w)", full_url):
            indicators.append({
                "category": "Suspicious Keyword",
                "keyword": word
            })

    # Check unusual @ symbol
    if "@" in parsed_url.netloc:
        indicators.append({
            "category": "Unusual URL Structure",
            "keyword": "@ symbol in domain section"
        })

    # Calculate heuristic risk score
    risk_score = min(len(indicators) * 20, 100)

    if risk_score >= 60:
        risk_level = "High"
    elif risk_score >= 20:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if indicators:
        message = "Potentially suspicious URL patterns were detected."
    else:
        message = "No configured suspicious patterns were detected."

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "message": message
    }
