"""Sayanox Framework - Advanced Reconnaissance (OSINT) package."""

from recon.dns_deep_audit import DeepDNSAuditResult, audit_deep_dns_hygiene
from recon.http_methods_audit import HTTPMethodsAuditResult, analyze_csp_and_cookies_deep, audit_http_methods
from recon.takeover_checker import TakeoverCheckResult, check_subdomain_takeover_risks, match_takeover_fingerprint
