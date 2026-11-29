
import re


def analyze_text(text):

    # Check empty input
    if not text or not text.strip():
        return {
            "risk_score": 0,
            "risk_level": "No Input",
            "indicators": [],
            "message": "Please enter some text to analyze."
        }

    # Suspicious keywords and patterns
    suspicious_patterns = {
        "Urgent language": [
            "urgent",
            "immediately",
            "act now",
            "limited time"
        ],

        "Account security": [
            "verify your account",
            "account suspended",
            "password",
            "otp"
        ],

        "Financial requests": [
            "send money",
            "bank details",
            "credit card",
            "payment required"
        ],

        "Suspicious links": [
            "click here",
            "claim your prize",
            "free gift",
            "winner"
        ]
    }

    indicators = []

    # Convert text to lowercase
    text_lower = text.lower()

    # Check suspicious patterns
    for category, keywords in suspicious_patterns.items():

        for keyword in keywords:

            pattern = r"(?<!\w)" + re.escape(keyword) + r"(?!\w)"

            if re.search(pattern, text_lower):
                indicators.append({
                    "category": category,
                    "keyword": keyword
                })

    # Calculate risk score
    risk_score = min(len(indicators) * 20, 100)

    # Determine risk level
    if risk_score >= 60:
        risk_level = "High"

    elif risk_score >= 20:
        risk_level = "Medium"

    else:
        risk_level = "Low"

    # Prepare result
    if indicators:
        message = "Suspicious indicators were found in the submitted text."
    else:
        message = "No configured suspicious patterns were detected."

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "indicators": indicators,
        "message": message
    }
