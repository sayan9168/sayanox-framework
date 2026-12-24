"""Sayanox Framework - Advanced Reconnaissance (OSINT) package."""

from recon.dns_deep_audit import DeepDNSAuditResult, audit_deep_dns_hygiene
from recon.email_header_audit import EmailHeaderAuditResult, audit_email_headers_file, audit_email_headers_text
from recon.header_diff import HeaderDiffResult, audit_security_header_diff, evaluate_headers_against_baseline
from recon.http_methods_audit import HTTPMethodsAuditResult, analyze_csp_and_cookies_deep, audit_http_methods
from recon.redirect_chain import RedirectChainResult, RedirectHop, trace_redirect_chain
from recon.robots_audit import RobotsAuditResult, audit_robots_txt, parse_robots_txt
from recon.takeover_checker import TakeoverCheckResult, check_subdomain_takeover_risks, match_takeover_fingerprint
from recon.tls_expiry_calendar import TLSCalendarEntry, TLSExpiryCalendarResult, build_tls_expiry_calendar
