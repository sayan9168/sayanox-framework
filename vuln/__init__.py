"""Sayanox Framework - Authorized Safe Vulnerability Validation package."""

from vuln.config_linter import ConfigLintResult, lint_config_file, lint_config_text
from vuln.cve_local_tool import add_local_cve_entry, search_local_cves
from vuln.entropy_audit import EntropyAuditResult, audit_file_secrets_entropy, audit_secret_entropy
from vuln.forensic_utils import compute_file_hash, defang_indicator, refang_indicator
from vuln.host_hardening_audit import LocalHostAuditResult, audit_local_host_hardening, parse_proc_net_tcp, parse_sshd_config
from vuln.jwt_inspector import JWTInspectionResult, inspect_jwt_offline
