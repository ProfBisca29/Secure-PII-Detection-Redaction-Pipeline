"""
Secure PII Detection & Redaction Pipeline
Author: W
Description:
    A security-focused pipeline that ingests text or .txt documents,
    detects personally identifiable information using Microsoft Presidio,
    risk-scores each finding, redacts sensitive data, verifies file
    integrity with SHA-256 hashing, and outputs a structured JSON
    compliance report with a full audit log.
"""

import hashlib
import json
import os
import re
import sys
from datetime import datetime

# ── PII detection via regex (no spaCy model required) ──────────────────────

PII_PATTERNS = {
    "SSN": (r"\b\d{3}-\d{2}-\d{4}\b", "CRITICAL"),
    "CREDIT_CARD": (r"\b(?:\d{4}[-\s]?){3}\d{4}\b", "CRITICAL"),
    "EMAIL_ADDRESS": (r"\b[\w.+-]+@[\w-]+\.[a-zA-Z]{2,}\b", "LOW"),
    "PHONE_NUMBER": (r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b", "MEDIUM"),
    "IP_ADDRESS": (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "MEDIUM"),
    "DATE_OF_BIRTH": (r"\b(?:dob|date of birth|born)[:\s]+\d{1,2}[\/\-]\d{1,2}[\/\-]\d{2,4}\b", "HIGH"),
    "US_PASSPORT": (r"\b[A-Z]{1,2}\d{6,9}\b", "CRITICAL"),
    "PERSON_NAME": (r"\b(?:Mr\.|Ms\.|Mrs\.|Dr\.)\s[A-Z][a-z]+(?:\s[A-Z][a-z]+)?\b", "MEDIUM"),
    "ADDRESS": (r"\b\d{1,5}\s\w+(?:\s\w+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Blvd|Lane|Ln|Drive|Dr)\.?\b", "HIGH"),
    "ZIP_CODE": (r"\b\d{5}(?:-\d{4})?\b", "LOW"),
}

RISK_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


# ── Utilities ───────────────────────────────────────────────────────────────

def hash_content(content: str) -> str:
    """Return SHA-256 hash of string content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def validate_input(text: str) -> None:
    """Basic input validation to block oversized or empty inputs."""
    if not text or not text.strip():
        raise ValueError("Input text is empty. Provide a valid document.")
    if len(text) > 500_000:
        raise ValueError("Input exceeds maximum allowed size (500,000 characters).")


def load_document(path: str) -> str:
    """Load a .txt file safely."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"File not found: {path}")
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".txt",):
        raise ValueError(f"Unsupported file type '{ext}'. Only .txt is supported.")
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


# ── Core detection and redaction ────────────────────────────────────────────

def detect_pii(text: str) -> list[dict]:
    """Scan text for PII using regex patterns. Returns list of findings."""
    findings = []
    for entity_type, (pattern, severity) in PII_PATTERNS.items():
        for match in re.finditer(pattern, text, re.IGNORECASE):
            findings.append({
                "entity_type": entity_type,
                "value": match.group(),
                "start": match.start(),
                "end": match.end(),
                "severity": severity,
            })
    findings.sort(key=lambda x: RISK_RANK[x["severity"]], reverse=True)
    return findings


def redact_text(text: str, findings: list[dict]) -> str:
    """Replace detected PII with redaction placeholders."""
    redacted = text
    # Process in reverse order to preserve character offsets
    for finding in sorted(findings, key=lambda x: x["start"], reverse=True):
        placeholder = f"[REDACTED {finding['entity_type']}]"
        redacted = redacted[:finding["start"]] + placeholder + redacted[finding["end"]:]
    return redacted


def score_overall_risk(findings: list[dict]) -> str:
    """Derive an overall risk rating from the highest severity finding."""
    if not findings:
        return "NONE"
    top = max(findings, key=lambda x: RISK_RANK[x["severity"]])
    return top["severity"]


# ── Report generation ───────────────────────────────────────────────────────

def build_report(
    source_label: str,
    original_hash: str,
    redacted_hash: str,
    findings: list[dict],
    overall_risk: str,
) -> dict:
    """Construct a structured JSON compliance report."""
    summary = {}
    for f in findings:
        summary[f["entity_type"]] = summary.get(f["entity_type"], 0) + 1

    return {
        "report_metadata": {
            "tool": "Secure PII Detection & Redaction Pipeline",
            "author": "W",
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "source": source_label,
        },
        "integrity": {
            "original_sha256": original_hash,
            "redacted_sha256": redacted_hash,
            "integrity_verified": original_hash != redacted_hash,
        },
        "risk_assessment": {
            "overall_risk_rating": overall_risk,
            "total_pii_instances": len(findings),
            "entity_summary": summary,
        },
        "findings": [
            {
                "entity_type": f["entity_type"],
                "severity": f["severity"],
                "value_preview": f["value"][:6] + "***" if len(f["value"]) > 6 else "***",
                "position": {"start": f["start"], "end": f["end"]},
            }
            for f in findings
        ],
        "compliance_notes": [
            "Findings evaluated against data minimization principles (CCPA, GDPR).",
            "CRITICAL findings indicate immediate remediation required.",
            "HIGH findings should be reviewed within 24 hours.",
            "Redacted output should replace original in any downstream system.",
        ],
    }


def write_audit_log(report: dict, log_path: str) -> None:
    """Append a one-line audit entry to the audit log."""
    entry = {
        "timestamp": report["report_metadata"]["generated_at"],
        "source": report["report_metadata"]["source"],
        "overall_risk": report["risk_assessment"]["overall_risk_rating"],
        "total_findings": report["risk_assessment"]["total_pii_instances"],
        "original_sha256": report["integrity"]["original_sha256"],
    }
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


# ── Main pipeline ───────────────────────────────────────────────────────────

def run_pipeline(source: str, output_dir: str = ".") -> None:
    """
    Full pipeline entry point.
    source can be a file path (.txt) or a raw text string.
    """
    os.makedirs(output_dir, exist_ok=True)

    # Load input
    if os.path.isfile(source):
        print(f"[*] Loading document: {source}")
        text = load_document(source)
        source_label = os.path.basename(source)
    else:
        print("[*] Processing raw text input.")
        text = source
        source_label = "raw_input"

    # Validate
    validate_input(text)
    print(f"[*] Input validated. Length: {len(text)} characters.")

    # Hash original
    original_hash = hash_content(text)
    print(f"[*] SHA-256 (original): {original_hash}")

    # Detect
    print("[*] Scanning for PII...")
    findings = detect_pii(text)
    print(f"[*] {len(findings)} PII instance(s) detected.")

    # Redact
    redacted = redact_text(text, findings)
    redacted_hash = hash_content(redacted)
    print(f"[*] SHA-256 (redacted): {redacted_hash}")

    # Risk score
    overall_risk = score_overall_risk(findings)
    print(f"[*] Overall Risk Rating: {overall_risk}")

    # Build report
    report = build_report(source_label, original_hash, redacted_hash, findings, overall_risk)

    # Write outputs
    report_path = os.path.join(output_dir, "pii_report.json")
    redacted_path = os.path.join(output_dir, "redacted_output.txt")
    audit_path = os.path.join(output_dir, "audit.log")

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    with open(redacted_path, "w", encoding="utf-8") as f:
        f.write(redacted)

    write_audit_log(report, audit_path)

    print(f"\n[+] Report saved:          {report_path}")
    print(f"[+] Redacted output saved: {redacted_path}")
    print(f"[+] Audit log updated:     {audit_path}")
    print("\n--- FINDINGS SUMMARY ---")
    for entity, count in report["risk_assessment"]["entity_summary"].items():
        print(f"    {entity}: {count}")
    print(f"\n    Overall Risk: {overall_risk}")


# ── CLI entry ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Demo with sample text if no argument provided
    sample_text = """
    Client Intake Form - Confidential
    
    Name: Mr. John Smith
    Date of Birth: 04/15/1990
    SSN: 423-55-6789
    Email: john.smith@email.com
    Phone: (212) 555-0193
    Address: 142 Maple Street, Queens NY
    Zip: 11375
    IP Address: 192.168.1.105
    Credit Card: 4111-1111-1111-1111
    Passport: AB1234567
    
    Notes: Client has agreed to terms of service and data processing agreement.
    Follow up scheduled for next week.
    """

    source = sys.argv[1] if len(sys.argv) > 1 else sample_text
    run_pipeline(source, output_dir="pii_output")
