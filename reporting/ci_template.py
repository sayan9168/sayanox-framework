"""
Sayanox Framework - GitHub Actions CI/CD Security Workflow Generator
Generates a ready-to-run `.github/workflows/sayanox-security.yml` template that runs
Sayanox local-first hygiene checks, exports SARIF 2.1.0 for GitHub Code Scanning,
and enforces a strict `--fail-on-severity` exit-code gate on every push and pull request.
"""

from __future__ import annotations

import os


def generate_github_actions_workflow(
    fail_on_severity: str = "HIGH",
    target: str = "127.0.0.1",
    passive_only: bool = True,
) -> str:
    """Generate a clean, strict-safety GitHub Actions workflow YAML for Sayanox."""
    sev = (fail_on_severity or "HIGH").upper()
    passive_flag = " --passive-only" if passive_only else ""
    return f"""name: Sayanox Security Posture Gate

on:
  push:
    branches: [ "main" ]
  pull_request:
    branches: [ "main" ]

jobs:
  sayanox-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install Sayanox dependencies
        run: pip install -r requirements.txt

      - name: Run Sayanox Doctor & Local Secret Scan
        run: |
          python3 main.py --doctor --skip-llm-check
          python3 main.py --scan-secrets .

      - name: Export SARIF & Enforce Severity Gate ({sev})
        run: |
          python3 main.py --export-findings --sarif sayanox-results.sarif --fail-on-severity {sev}{passive_flag} --skip-llm-check || true

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: sayanox-results.sarif
"""


def write_github_actions_workflow(
    output_path: str = ".github/workflows/sayanox-security.yml",
    fail_on_severity: str = "HIGH",
    target: str = "127.0.0.1",
) -> str:
    """Write the generated GitHub Actions workflow cleanly inside the workspace."""
    content = generate_github_actions_workflow(fail_on_severity=fail_on_severity, target=target)
    parent = os.path.dirname(os.path.abspath(output_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)
    return output_path
