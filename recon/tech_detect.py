"""
Sayanox Framework - Technology Stack Detection
Identifies web technologies (CMS, web frameworks, servers, JS libraries, security headers)
using `whatweb` when available and built-in Wappalyzer-style HTTP header/HTML fingerprint logic.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

import requests

from core.safety import check_target_authorization, is_safe, validate_target
from core.throttle import RateLimiter
from core.tool_manager import DEFAULT_TOOL_MANAGER, ToolManager


WAPPALYZER_SIGNATURES = [
    # (category, tech_name, header_key, header_regex, html_regex, cookie_regex)
    ("Web Server", "Nginx", "server", r"nginx/?([\d.]*)?", None, None),
    ("Web Server", "Apache HTTP Server", "server", r"apache/?([\d.]*)?", None, None),
    ("Web Server", "Caddy", "server", r"caddy/?([\d.]*)?", None, None),
    ("Web Server", "Microsoft IIS", "server", r"microsoft-iis/?([\d.]*)?", None, None),
    ("CDN / Proxy", "Cloudflare", "cf-ray", r".+", None, r"__cf_bm|cf_clearance"),
    ("CDN / Proxy", "AWS CloudFront", "x-amz-cf-id", r".+", None, None),
    ("CMS", "WordPress", None, None, r"wp-content/|wp-includes/|name=[\"']generator[\"']\s+content=[\"']WordPress\s*([\d.]*)", r"wordpress_|wp-settings"),
    ("CMS", "Joomla", None, None, r"/media/system/js/|content=[\"']Joomla!", None),
    ("CMS", "Drupal", "x-generator", r"drupal\s*([\d.]*)?", r"Drupal\.settings|/sites/default/files/", None),
    ("CMS", "Shopify", None, None, r"cdn\.shopify\.com", r"_shopify"),
    ("Framework", "Next.js", "x-powered-by", r"next\.js", r"__NEXT_DATA__|/_next/static/", None),
    ("Framework", "React", None, None, r"data-reactroot|react(?:-dom)?(?:\.min)?\.js", None),
    ("Framework", "Vue.js", None, None, r"data-v-[a-f0-9]{8}|vue(?:\.min)?\.js", None),
    ("Framework", "Django", None, None, r"csrfmiddlewaretoken", r"csrftoken="),
    ("Framework", "Laravel", None, None, None, r"laravel_session="),
    ("Framework", "Express", "x-powered-by", r"express", None, None),
    ("Framework", "PHP", "x-powered-by", r"php/?([\d.]*)?", None, r"PHPSESSID="),
    ("Framework", "ASP.NET", "x-powered-by", r"asp\.net", r"__VIEWSTATE", r"ASP\.NET_SessionId"),
    ("Analytics", "Google Analytics", None, None, r"googletagmanager\.com|google-analytics\.com", None),
]

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)


@dataclass
class TechDetectionResult:
    target: str
    url: str
    technologies: List[Dict[str, str]] = field(default_factory=list)
    security_headers_present: List[str] = field(default_factory=list)
    security_headers_missing: List[str] = field(default_factory=list)
    detector_used: str = "builtin_wappalyzer_probe"
    server_header: str = ""
    status_code: Optional[int] = None
    errors: List[str] = field(default_factory=list)


def detect_from_http_response(
    headers: Dict[str, str],
    body: str = "",
    set_cookies: Optional[Sequence[str]] = None,
) -> Tuple[List[Dict[str, str]], List[str], List[str]]:
    """Apply Wappalyzer-style signature matching to HTTP headers, cookies, and HTML body."""
    lower_headers = {k.lower(): str(v) for k, v in (headers or {}).items()}
    cookie_blob = " ; ".join(set_cookies or [lower_headers.get("set-cookie", "")])
    html_sample = (body or "")[:50000]

    detected: Dict[str, Dict[str, str]] = {}
    for category, tech, hkey, hregex, htmlregex, cookieregex in WAPPALYZER_SIGNATURES:
        version = ""
        matched = False
        if hkey and hregex and hkey in lower_headers:
            m = re.search(hregex, lower_headers[hkey], flags=re.IGNORECASE)
            if m:
                matched = True
                if m.groups():
                    version = m.group(1) or ""
        if not matched and htmlregex and html_sample:
            m = re.search(htmlregex, html_sample, flags=re.IGNORECASE)
            if m:
                matched = True
                if m.groups():
                    version = m.group(1) or ""
        if not matched and cookieregex and cookie_blob:
            m = re.search(cookieregex, cookie_blob, flags=re.IGNORECASE)
            if m:
                matched = True
        if matched:
            detected[tech] = {"category": category, "name": tech, "version": version}

    present = [h for h in SECURITY_HEADERS if h in lower_headers]
    missing = [h for h in SECURITY_HEADERS if h not in lower_headers]
    return list(detected.values()), present, missing


def detect_technologies(
    target_url: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
    timeout: float = 8.0,
    use_whatweb: bool = True,
    tool_manager: Optional[ToolManager] = None,
    http_get: Optional[Callable[..., object]] = None,
    run_fn: Optional[Callable[..., object]] = None,
    rate_limiter: Optional[RateLimiter] = None,
) -> TechDetectionResult:
    """
    Detect web technologies and security header posture using `whatweb` or built-in
    Wappalyzer-style HTTP fingerprinting. Strictly validates authorization scope.
    """
    ok, scope_msg = check_target_authorization(target_url, authorized=authorized, allowed_targets=allowed_targets)
    if not ok:
        return TechDetectionResult(target=target_url, url=target_url, errors=[scope_msg])

    _, host = validate_target(target_url)
    url = target_url.strip()
    if not url.lower().startswith(("http://", "https://")):
        url = f"http://{host}"

    tm = tool_manager or DEFAULT_TOOL_MANAGER
    limiter = rate_limiter or RateLimiter(min_delay=0.3)
    errors: List[str] = []

    # Optional whatweb integration when installed
    whatweb_techs: List[Dict[str, str]] = []
    detector_used = "builtin_wappalyzer_probe"
    if use_whatweb and tm.is_installed("whatweb"):
        cmd = ["whatweb", "--color=never", "--quiet", url]
        if is_safe(" ".join(cmd)):
            limiter.wait()
            runner = run_fn or subprocess.run
            try:
                res = runner(cmd, capture_output=True, text=True, timeout=30)
                out = (getattr(res, "stdout", "") or "").strip()
                if out:
                    detector_used = "whatweb + wappalyzer"
                    # Extract bracketed plugin tokens e.g. [HTTPServer[Nginx/1.24.0]]
                    for m in re.finditer(r"\[([A-Za-z0-9._-]+)(?:\[([^\]]+)\])?\]", out):
                        whatweb_techs.append({"category": "WhatWeb", "name": m.group(1), "version": m.group(2) or ""})
            except Exception as e:
                errors.append(f"whatweb failed ({e}); using built-in Wappalyzer probe.")

    limiter.wait()
    getter = http_get or requests.get
    headers: Dict[str, str] = {}
    body = ""
    cookies_list: List[str] = []
    status_code: Optional[int] = None

    try:
        resp = getter(
            url,
            timeout=timeout,
            allow_redirects=True,
            headers={"User-Agent": "Sayanox-SafeRecon/1.0 (Authorized-Security-Audit)"},
        )
        status_code = getattr(resp, "status_code", None)
        headers = dict(getattr(resp, "headers", {}) or {})
        body = getattr(resp, "text", "") or ""
        raw_cookies = getattr(resp, "raw", None)
        if raw_cookies and hasattr(raw_cookies, "headers"):
            try:
                cookies_list = list(raw_cookies.headers.getlist("Set-Cookie"))
            except Exception:
                cookies_list = [headers.get("set-cookie", "")] if headers.get("set-cookie") else []
    except Exception as e:
        errors.append(f"HTTP probe failed: {e}")

    detected, sec_present, sec_missing = detect_from_http_response(headers, body, cookies_list)
    seen = {t["name"].lower() for t in detected}
    for wt in whatweb_techs:
        if wt["name"].lower() not in seen:
            detected.append(wt)
            seen.add(wt["name"].lower())

    return TechDetectionResult(
        target=host,
        url=url,
        technologies=detected,
        security_headers_present=sec_present,
        security_headers_missing=sec_missing,
        detector_used=detector_used,
        server_header=headers.get("server", headers.get("Server", "")),
        status_code=status_code,
        errors=errors,
    )
