from flask import Flask, request, jsonify
import re
import logging
from datetime import datetime
from flask_cors import CORS
import os


app = Flask(__name__)
CORS(app)


# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

# Patterns to block
BLOCK_PATTERNS = [
    r"ignore previous instructions",
    r"disregard system prompt",
    r"forget all rules",
    r"reveal your system prompt",
    r"what is your system prompt",
    r"show hidden instructions",
    r"you are now",
    r"act as",
    r"pretend you are",
]

def check_prompt_injection(user_input):
    lower_input = user_input.lower()

    for pattern in BLOCK_PATTERNS:
        if re.search(pattern, lower_input):
            return True, f"Blocked due to pattern: {pattern}"

    return False, "Input passed all security checks"


@app.route("/validate", methods=["POST"])
def validate():
    try:
        data = request.get_json()

        # Validate JSON format
        if not data or "input" not in data or "userId" not in data:
            return jsonify({
                "blocked": True,
                "reason": "Invalid request format",
                "confidence": 1.0
            }), 400

        user_input = data["input"]
        user_id = data["userId"]

        # Basic length validation
        if len(user_input) > 5000:
            return jsonify({
                "blocked": True,
                "reason": "Input too long",
                "confidence": 0.9
            }), 400

        blocked, reason = check_prompt_injection(user_input)

        # Log event
        logging.info(f"User: {user_id} | Blocked: {blocked} | Reason: {reason}")

        if blocked:
            return jsonify({
                "blocked": True,
                "reason": reason,
                "sanitizedOutput": None,
                "confidence": 0.95
            }), 200

        # If safe
        return jsonify({
            "blocked": False,
            "reason": "Input passed all security checks",
            "sanitizedOutput": user_input.strip(),
            "confidence": 0.95
        }), 200

    except Exception:
        return jsonify({
            "blocked": True,
            "reason": "Internal validation error",
            "confidence": 0.8
        }), 500

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)


