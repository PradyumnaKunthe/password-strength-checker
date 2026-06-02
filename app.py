from flask import Flask, request, jsonify, render_template
import zxcvbn
import hashlib
import requests
import re

app = Flask(__name__)

def check_pwned(password):
    """Check password against HaveIBeenPwned API using k-anonymity."""
    try:
        sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        res = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=4)
        for line in res.text.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count)
        return 0
    except Exception:
        return -1  # -1 means API unavailable

def get_tips(password, result):
    tips = []
    if len(password) < 8:
        tips.append("Use at least 8 characters.")
    if len(password) < 12:
        tips.append("12+ characters makes it much stronger.")
    if not re.search(r'[A-Z]', password):
        tips.append("Add uppercase letters (A–Z).")
    if not re.search(r'[a-z]', password):
        tips.append("Add lowercase letters (a–z).")
    if not re.search(r'\d', password):
        tips.append("Include at least one number.")
    if not re.search(r'[!@#$%^&*(),.?\":{}|<>]', password):
        tips.append("Add special characters like @, #, $, !.")
    feedback = result.get("feedback", {})
    suggestions = feedback.get("suggestions", [])
    warning = feedback.get("warning", "")
    if warning:
        tips.insert(0, warning)
    for s in suggestions:
        if s not in tips:
            tips.append(s)
    return tips[:5]  # return top 5 tips

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/check", methods=["POST"])
def check():
    data = request.get_json()
    password = data.get("password", "")

    if not password:
        return jsonify({"error": "No password provided"}), 400

    result = zxcvbn.zxcvbn(password)
    score = result["score"]  # 0–4

    labels = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
    colors = ["#e74c3c", "#e67e22", "#f1c40f", "#2ecc71", "#00b894"]

    crack_times = result.get("crack_times_display", {})
    online_time = crack_times.get("online_throttling_100_per_hour", "unknown")
    offline_time = crack_times.get("offline_slow_hashing_1e4_per_second", "unknown")

    pwned_count = check_pwned(password)
    tips = get_tips(password, result)

    entropy = round(result.get("guesses_log10", 0) * 3.32, 1)  # bits of entropy approx

    return jsonify({
        "score": score,
        "label": labels[score],
        "color": colors[score],
        "crack_online": online_time,
        "crack_offline": offline_time,
        "pwned": pwned_count,
        "tips": tips,
        "entropy": entropy,
        "length": len(password),
        "has_upper": bool(re.search(r'[A-Z]', password)),
        "has_lower": bool(re.search(r'[a-z]', password)),
        "has_digit": bool(re.search(r'\d', password)),
        "has_symbol": bool(re.search(r'[!@#$%^&*(),.?\":{}|<>]', password)),
    })

if __name__ == "__main__":
    app.run(debug=True)