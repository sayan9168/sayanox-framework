"""
Sayanox Framework - Safe PoC Explainer & Remediation Agent (`poc`)
Strictly non-destructive defensive educator: explains Safe PoC concepts, impact,
and concrete developer/operator remediation guidance in plain language (Bengliş/English-friendly)
without generating destructive payloads, exploit chains, DoS scripts, or brute-force commands.

STRICT RULES: Non-destructive educational & remediation guidance only, offline-first, audit logged.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.audit import DEFAULT_AUDIT_LOGGER, AuditLogger


POC_KNOWLEDGE: Dict[str, Dict[str, Any]] = {
    "sqli": {
        "title": "SQL Injection (SQLi) Defensive Overview",
        "severity": "CRITICAL",
        "plain_explanation": "Occurs when untrusted user input is concatenated directly into a database query, allowing unexpected query logic.",
        "safe_canary_principle": "Test safely using benign syntax/marker probes (e.g. a single quote `'`) and inspect for database error messages without modifying data.",
        "remediation_steps": [
            "Use parameterized queries (prepared statements) in every database driver.",
            "Apply least-privilege database accounts (no DROP/ALTER grants for web apps).",
            "Validate and strictly type-check all numeric/enum parameters server-side.",
        ],
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS) Defensive Overview",
        "severity": "HIGH",
        "plain_explanation": "Occurs when untrusted input is reflected or stored in HTML/JavaScript output without proper contextual encoding.",
        "safe_canary_principle": "Use inert canary markers (e.g. `sx_canary_9271`) to verify whether special characters like `<` and `>` are properly HTML-encoded.",
        "remediation_steps": [
            "Apply contextual output encoding (HTML body, attribute, JS, URL).",
            "Deploy a strict Content-Security-Policy (remove `'unsafe-inline'` and `'unsafe-eval'`).",
            "Mark session cookies `HttpOnly; Secure; SameSite=Lax`.",
        ],
    },
    "rce": {
        "title": "Command Injection / Unsafe Execution (RCE) Defensive Overview",
        "severity": "CRITICAL",
        "plain_explanation": "Occurs when an application passes unsanitized user input into a system shell or dynamic evaluator (`eval`/`exec`).",
        "safe_canary_principle": "Never run destructive commands; verify with harmless echo/marker checks or static code inspection (`--code-review`).",
        "remediation_steps": [
            "Avoid `shell=True`, `os.system()`, `eval()`, and `exec()` completely.",
            "Use structured argv lists (`subprocess.run([...], shell=False)`) and strict allowlists.",
            "Run services under unprivileged users in isolated containers.",
        ],
    },
    "hsts": {
        "title": "HTTP Strict Transport Security (HSTS) Overview",
        "severity": "MEDIUM",
        "plain_explanation": "Without HSTS, browsers may initially connect over plain HTTP and be vulnerable to SSL-stripping downgrade.",
        "safe_canary_principle": "Inspect response headers read-only (`--http-audit` or `--header-diff`) for `Strict-Transport-Security`.",
        "remediation_steps": [
            "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses.",
            "Redirect all plain HTTP traffic (301) to HTTPS.",
        ],
    },
    "cors": {
        "title": "CORS Misconfiguration Defensive Overview",
        "severity": "HIGH",
        "plain_explanation": "Reflecting arbitrary `Origin` headers with `Access-Control-Allow-Credentials: true` allows untrusted sites to read authenticated responses.",
        "safe_canary_principle": "Send a benign `.invalid` Origin header (`--cors-audit`) and verify the server does not echo it.",
        "remediation_steps": [
            "Maintain an explicit server-side allowlist of trusted origins.",
            "Never reflect arbitrary `Origin` headers when `Access-Control-Allow-Credentials: true`.",
        ],
    },
    "tls": {
        "title": "TLS / SSL Hygiene Overview",
        "severity": "HIGH",
        "plain_explanation": "Expired certificates, self-signed certs, or deprecated TLS 1.0/1.1 protocols expose traffic to interception and downgrade.",
        "safe_canary_principle": "Perform a read-only TLS handshake (`--tls-audit`, `--tls-calendar`) to verify expiry and negotiated protocol.",
        "remediation_steps": [
            "Enable TLS 1.2 and TLS 1.3 only; disable SSLv2/SSLv3/TLSv1.0/TLSv1.1.",
            "Automate certificate renewal (e.g. Let's Encrypt + certbot timer).",
        ],
    },
}


class SafePoCExplainerAgent:
    """Offline defensive PoC & vulnerability explanation + safe remediation agent."""

    name = "poc"
    description = "Non-destructive plain-language Safe PoC & defensive remediation explainer."
    cpu_cost = "low"
    ram_mb_estimate = 8.0
    phone_safe = True
    passive_only_capable = True

    def __init__(self, audit_logger: Optional[AuditLogger] = None) -> None:
        self.audit_logger = audit_logger or DEFAULT_AUDIT_LOGGER

    def explain(self, topic_or_finding: str, finding: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        blob = (topic_or_finding or "").lower()
        if finding:
            blob += " " + f"{finding.get('id', '')} {finding.get('title', '')} {finding.get('vuln_type', '')}".lower()

        matched_key = next((k for k in POC_KNOWLEDGE if k in blob), None)
        if not matched_key:
            # Secondary keyword heuristics
            if "header" in blob or "strict-transport" in blob:
                matched_key = "hsts"
            elif "ssl" in blob or "cert" in blob:
                matched_key = "tls"

        if matched_key:
            info = POC_KNOWLEDGE[matched_key]
            self.audit_logger.record(
                event_type="poc_explained",
                mission="Safe PoC Explainer",
                target=matched_key,
                command=f"poc_explain {matched_key}",
                safety_status="SAFE_DEFENSIVE_EDUCATION",
                approved=True,
            )
            return {
                "ok": True,
                "topic": matched_key,
                "title": info["title"],
                "severity": info["severity"],
                "plain_explanation": info["plain_explanation"],
                "safe_canary_principle": info["safe_canary_principle"],
                "remediation_steps": info["remediation_steps"],
                "strict_safety_note": "Strictly non-destructive educational guidance. Only test systems you own or have written permission to assess.",
            }

        title = (finding.get("title") if finding else topic_or_finding) or "Security Finding"
        custom_remed = finding.get("remediation") if finding else "Apply defense-in-depth hardening and follow OWASP/CIS baselines."
        return {
            "ok": True,
            "topic": topic_or_finding,
            "title": f"Defensive Guidance: {title}",
            "severity": (finding.get("severity") if finding else "MEDIUM"),
            "plain_explanation": f"Hardening guidance for '{title}'. Review affected configuration, restrict exposure, and verify via read-only audits.",
            "safe_canary_principle": "Verify fixes using Sayanox read-only checks (`--header-diff`, `--lint-config`, `--compliance-audit`).",
            "remediation_steps": [custom_remed, "Document verified fix in a follow-up assessment session and confirm improvement via `--compare-sessions`."],
            "strict_safety_note": "Strictly non-destructive educational guidance.",
        }
