from flask import Flask, request, jsonify

app = Flask(__name__)

# -------------------------
# HOME ROUTE (Health Check)
# -------------------------
@app.route("/", methods=["GET"])
def home():
    return "Cybersecurity Awareness Backend is Running"


# -------------------------
# TEST ROUTE (Debug Check)
# -------------------------
@app.route("/test", methods=["GET"])
def test():
    return jsonify({
        "status": "API working successfully"
    })


# -------------------------
# CHAT / AWARENESS ROUTE
# -------------------------
@app.route("/chat", methods=["POST"])
def chat():
    data = request.get_json()
    user_message = data.get("message", "").lower()

    if "phishing" in user_message or "scam" in user_message:
        response = {
            "threat_type": "Phishing Attack",
            "risk_score": 90,
            "risk_level": "High",
            "reasons": [
                "Impersonation of trusted organization",
                "Urgency or fear-based language",
                "Suspicious or misleading links"
            ],
            "recommendation": (
                "Do not click any links. Verify the sender through official websites "
                "or customer support channels."
            )
        }

    elif "password" in user_message:
        response = {
            "threat_type": "Weak Password Risk",
            "risk_score": 60,
            "risk_level": "Medium",
            "reasons": [
                "Short password length",
                "Password reuse across platforms",
                "Predictable patterns or personal information"
            ],
            "recommendation": (
                "Use a strong password with at least 12 characters, including "
                "uppercase, lowercase, numbers, and special symbols."
            )
        }

    elif "link" in user_message or "url" in user_message:
        response = {
            "threat_type": "Suspicious URL",
            "risk_score": 75,
            "risk_level": "High",
            "reasons": [
                "Unknown or untrusted domain",
                "URL contains misleading keywords",
                "Missing or invalid HTTPS certificate"
            ],
            "recommendation": (
                "Avoid opening the link. Manually type the official website address "
                "in the browser to verify authenticity."
            )
        }

    elif "otp" in user_message:
        response = {
            "threat_type": "OTP Fraud",
            "risk_score": 85,
            "risk_level": "High",
            "reasons": [
                "OTP requested via call or message",
                "Social engineering attempt detected"
            ],
            "recommendation": (
                "Never share OTPs with anyone. Legitimate services will never ask "
                "for OTPs through calls or messages."
            )
        }

    else:
        response = {
            "threat_type": "General Cyber Awareness",
            "risk_score": 30,
            "risk_level": "Low",
            "reasons": [
                "No immediate threat indicators detected"
            ],
            "recommendation": (
                "You can ask about phishing, password safety, suspicious links, "
                "OTP fraud, or online scams."
            )
        }

    return jsonify(response)


# -------------------------
# URL SCANNER API (ANDROID USES THIS)
# -------------------------
@app.route("/check-url", methods=["POST"])
def check_url():
    data = request.get_json()
    url = data.get("url", "").lower()

    risk_score = 0
    reasons = []

    # Rule 1: HTTPS check
    if not url.startswith("https://"):
        risk_score += 30
        reasons.append("Website does not use HTTPS encryption")

    # Rule 2: Suspicious keywords
    suspicious_keywords = ["login", "verify", "secure", "update", "account"]
    if any(keyword in url for keyword in suspicious_keywords):
        risk_score += 30
        reasons.append("URL contains misleading security-related keywords")

    # Rule 3: IP-based URL
    if url.replace(".", "").isdigit():
        risk_score += 25
        reasons.append("URL uses an IP address instead of a domain name")

    # Rule 4: Very long URL
    if len(url) > 75:
        risk_score += 15
        reasons.append("Unusually long URL length")

    # Risk classification
    if risk_score >= 70:
        risk_level = "High"
        threat_type = "Phishing Website"
    elif risk_score >= 40:
        risk_level = "Medium"
        threat_type = "Suspicious Website"
    else:
        risk_level = "Low"
        threat_type = "Safe Website"

    return jsonify({
        "url": url,
        "threat_type": threat_type,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "reasons": reasons if reasons else ["No major threat indicators detected"],
        "recommendation": (
            "Avoid entering personal information if the risk is high. "
            "Always verify the website through official sources."
        )
    })


# -------------------------
# TEST URL ROUTE
# -------------------------
@app.route("/test-url", methods=["GET"])
def test_url():
    return jsonify({
        "hint": "Use POST /check-url with a JSON body containing a URL"
    })


# -------------------------
# APP ENTRY POINT (CRITICAL FIX)
# -------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
