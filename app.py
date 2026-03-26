"""
Simple Flask web interface for the PII Detection & Redaction Pipeline.
Run with: python app.py
Then open http://localhost:5000 in your browser.
"""

from flask import Flask, request, jsonify, render_template_string
import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from pii_scanner import detect_pii, redact_text, score_overall_risk, hash_content, validate_input, build_report, write_audit_log

app = Flask(__name__)

HTML = open(os.path.join(os.path.dirname(__file__), "index.html")).read()

@app.route("/")
def index():
    return render_template_string(HTML)

@app.route("/scan", methods=["POST"])
def scan():
    data = request.get_json()
    text = data.get("text", "")
    try:
        validate_input(text)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    original_hash = hash_content(text)
    findings = detect_pii(text)
    redacted = redact_text(text, findings)
    redacted_hash = hash_content(redacted)
    overall_risk = score_overall_risk(findings)
    report = build_report("web_input", original_hash, redacted_hash, findings, overall_risk)

    os.makedirs("pii_output", exist_ok=True)
    write_audit_log(report, "pii_output/audit.log")

    return jsonify({
        "report": report,
        "redacted_text": redacted,
    })

if __name__ == "__main__":
    app.run(debug=True)
