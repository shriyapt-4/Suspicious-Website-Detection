"""
app.py — Python Flask Backend for Suspicious Website and URL Detection

Serves the HTML/CSS/JS dashboard and provides JSON API endpoints for
validating and analyzing URLs passively without visiting them.
"""

from __future__ import annotations

import os
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import HTTPException

from detector import BUILTIN_TEST_CASES, URLValidationError, analyze_url

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["JSON_SORT_KEYS"] = False


@app.route("/", methods=["GET"])
def index():
    """Render the main cybersecurity dashboard page."""
    return render_template("index.html")


@app.route("/api/health", methods=["GET"])
def health():
    """Health check endpoint for local testing and cloud deployment."""
    return jsonify({
        "status": "ok",
        "service": "suspicious-url-detection-flask",
        "active_network_fetch": False,
    }), 200


@app.route("/api/test-cases", methods=["GET"])
def get_test_cases():
    """Return built-in legitimate, suspicious, high-risk, and invalid URL test cases."""
    return jsonify({"test_cases": BUILTIN_TEST_CASES}), 200


@app.route("/api/analyze", methods=["POST"])
def analyze_endpoint():
    """Validate and analyze a submitted URL using defensive string heuristics."""
    if not request.is_json:
        return jsonify({
            "valid": False,
            "error": "Request body must be valid JSON with a 'url' field.",
        }), 400

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({
            "valid": False,
            "error": "Malformed JSON payload. Expected an object like {\"url\": \"https://example.com\"}.",
        }), 400

    raw_url = data.get("url")
    if raw_url is None:
        return jsonify({
            "valid": False,
            "error": "Missing 'url' field in request payload.",
        }), 400

    try:
        result = analyze_url(raw_url)
        return jsonify(result), 200
    except URLValidationError as exc:
        return jsonify({
            "valid": False,
            "error": str(exc),
        }), 400


@app.errorhandler(HTTPException)
def handle_http_exception(exc: HTTPException):
    """Return structured JSON errors for API routes instead of crashing."""
    if request.path.startswith("/api/"):
        return jsonify({
            "valid": False,
            "error": exc.description or "HTTP error occurred.",
        }), exc.code or 400
    return exc


@app.errorhandler(Exception)
def handle_unexpected_exception(exc: Exception):
    """Catch unexpected server errors safely without exposing stack traces."""
    if request.path.startswith("/api/"):
        return jsonify({
            "valid": False,
            "error": "An internal analysis error occurred. Please check your input and try again.",
        }), 500
    return "An unexpected server error occurred.", 500


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)
