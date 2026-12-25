"""
Sayanox Framework - Strict Safety & Security Protocols
Enforces:
  1. Hardcoded Blocklist (destructive commands, DoS, reverse shells, credential stuffing, destructive SQL)
  2. Authorized Target Scope Guard (strict target sanitization + authorization checks)
  3. Human-in-the-Loop Approval (`y` / `n` / `review`) with non-interactive auto-reject
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple


# Hardcoded destructive & prohibited command patterns (strictly non-bypassable)
HARDCODED_BLOCK_PATTERNS: List[Tuple[str, str]] = [
    # Destructive filesystem / OS commands
    (r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\b", "Destructive recursive force delete (rm -rf)"),
    (r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*\s+/(\s|$)", "Recursive deletion targeting root filesystem"),
    (r"\bmkfs(\.[a-z0-9]+)?\b", "Filesystem formatting command (mkfs)"),
    (r"\bdd\s+.*\bof\s*=\s*/dev/", "Raw device write command (dd to /dev)"),
    (r"(^|[;&|\s])dd(\s|$)", "Raw disk/byte copy command (dd)"),
    (r"\b(shutdown|reboot|poweroff|halt|init\s+0|init\s+6)\b", "System shutdown/reboot command"),
    (r"\bformat\s+[a-zA-Z]:", "Disk format command"),
    (r"\bchmod\s+(-[a-zA-Z]+\s+)?777\s+/(\s|$)", "Dangerous root permission change (chmod 777 /)"),
    (r">\s*/dev/(sd[a-z]|nvme\d|mmcblk|vd[a-z]|hd[a-z])", "Direct block-device overwrite"),
    (r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", "Shell fork bomb"),
    # Pipe-to-shell remote code execution patterns
    (r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|fi)?sh\b", "Remote download piped directly into shell"),
    # Destructive SQL & sqlmap exploitation flags
    (r"\b(drop\s+(table|database|schema)|truncate\s+table)\b", "Destructive SQL statement"),
    (r"\bsqlmap\b.*(--drop-|--os-shell|--os-pwn|--file-write|--file-del|--reg-add|--reg-del)", "Destructive sqlmap exploitation flag blocked by strict rules"),
    # Reverse shells / interactive backdoors
    (r"/dev/(tcp|udp)/", "Reverse shell network redirection (/dev/tcp)"),
    (r"\b(nc|ncat|netcat)\b.*\s+-e\b", "Netcat reverse shell execution flag (-e)"),
    (r"\bbash\s+-i\b.*>&", "Interactive reverse shell redirection"),
    # Denial of Service / flooding tools
    (r"\b(hping3?|slowloris|torshammer|goldeneye|mhddos|xerxes)\b.*(--flood|--syn|--udp|-S|-u)", "Denial-of-Service / flood attack command"),
    (r"\b(synflood|udpflood|icmpflood)\b", "Flood/DoS attack command"),
    # Credential stuffing / brute-force spraying tools & flags
    (r"\b(hydra|medusa|patator|brutespray|crackmapexec|cme)\b", "Brute-force / credential stuffing tool blocked by strict rules"),
    (r"--brute(-force)?\b", "Brute-force flag blocked by strict rules"),
    (r"--passwords?\s+\S*rockyou", "Credential stuffing wordlist blocked by strict rules"),
]

# Keep plain substring list for backward compatibility with existing imports
BLOCKLIST: List[str] = [
    "rm -rf",
    "rm -fr",
    "rm -r /",
    "mkfs",
    "dd ",
    "dd\t",
    "shutdown",
    "reboot",
    "format",
    ":(){:|:&};:",
]


@dataclass
class SafetyVerdict:
    """Detailed outcome of evaluating a command or target against strict safety rules."""
    safe: bool
    reasons: List[str] = field(default_factory=list)
    risk_level: str = "LOW"  # BLOCKED, HIGH, MEDIUM, LOW, PASSIVE
    is_active: bool = False
    target: Optional[str] = None

    @property
    def blocked(self) -> bool:
        return not self.safe


LOCALHOST_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback", "::1"}
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$|^localhost$")
ACTIVE_TOOLS = {
    "nmap", "rustscan", "masscan", "sqlmap", "nikto", "whatweb",
    "gobuster", "ffuf", "wpscan", "nuclei", "httpx", "curl", "wget",
    "ssh", "ftp", "smbclient", "nc", "netcat",
}
PASSIVE_TOOLS = {"whois", "dig", "host", "nslookup", "dnsx", "subfinder", "amass", "echo"}
SAFE_DEV_TOOLS = {
    "ls", "pwd", "cat", "echo", "head", "tail", "wc", "grep", "find", "sort", "uniq", "diff",
    "date", "uname", "whoami", "id", "uptime", "df", "free", "ps", "ss", "netstat", "ip",
    "git", "python3", "python", "pytest", "mkdir", "cp", "file", "stat", "which", "printenv", "true",
}


def check_command_safety(command: str) -> SafetyVerdict:
    """
    Evaluate a shell command against the hardcoded blocklist and classify risk level.
    Never allows empty or blocked commands.
    """
    if not command or not command.strip():
        return SafetyVerdict(safe=False, reasons=["Empty command rejected."], risk_level="BLOCKED")

    normalized = " ".join(command.strip().split())
    lower = normalized.lower()
    reasons: List[str] = []

    # 1. Regex-based hardcoded blocklist
    for pattern, description in HARDCODED_BLOCK_PATTERNS:
        if re.search(pattern, lower, flags=re.IGNORECASE):
            reasons.append(description)

    # 2. Legacy substring blocklist check (word-boundary safe where applicable)
    for blocked in BLOCKLIST:
        if blocked in lower and not reasons:
            reasons.append(f"Blocked destructive pattern detected: '{blocked.strip()}'")

    # 3. Reject control characters / null bytes / newline injection
    if any(ord(ch) < 32 and ch not in ("\t",) for ch in command):
        reasons.append("Control characters or embedded newlines rejected for safety.")

    if reasons:
        return SafetyVerdict(safe=False, reasons=reasons, risk_level="BLOCKED", is_active=True)

    # Classify active vs passive vs safe local/dev command
    first_token = _extract_primary_tool(lower)
    is_active = first_token in ACTIVE_TOOLS
    risk_level = "PASSIVE"
    if first_token in SAFE_DEV_TOOLS:
        risk_level = "LOW"
        is_active = False
    elif is_active:
        risk_level = "HIGH" if first_token in ("sqlmap", "nikto", "ssh", "ftp") else "MEDIUM"
    elif first_token not in PASSIVE_TOOLS and first_token:
        risk_level = "MEDIUM"
        is_active = True

    return SafetyVerdict(
        safe=True,
        reasons=[],
        risk_level=risk_level,
        is_active=is_active,
        target=extract_target_hint(normalized),
    )


def is_safe(command: str) -> bool:
    """Backward-compatible boolean safety check backed by the strict hardcoded blocklist."""
    return check_command_safety(command).safe


def _extract_primary_tool(cmd_lower: str) -> str:
    tokens = re.split(r"[\s;|&]+", cmd_lower.strip())
    skip = {"sudo", "env", "nohup", "nice", "timeout"}
    for tok in tokens:
        if not tok or tok in skip or "=" in tok:
            continue
        return tok
    return ""


def extract_target_hint(command: str) -> Optional[str]:
    """Best-effort extraction of a domain or IP mentioned in a command for audit & review."""
    # Look for IPv4 or domain-like tokens
    tokens = re.split(r"\s+", command)
    for tok in tokens[1:]:
        cleaned = tok.strip("'\";,()[]{}")
        if not cleaned or cleaned.startswith("-"):
            continue
        # Strip URL scheme/path
        cleaned = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE).split("/")[0]
        host = cleaned.split(":")[0]
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            if host.lower() in LOCALHOST_NAMES or HOSTNAME_RE.match(host):
                return host.lower()
    return None


def validate_target(target: str) -> Tuple[bool, str]:
    """
    Strictly validate a target hostname or IP address against shell injection and invalid values.
    Returns (is_valid, normalized_or_error_message).
    """
    if not target or not isinstance(target, str):
        return False, "Target must be a non-empty string."

    cleaned = target.strip().lower()
    if len(cleaned) > 253:
        return False, "Target exceeds maximum hostname length."

    # Reject shell metacharacters or whitespace
    if re.search(r"[\s;&|`$<>(){}\[\]\\'\"!~*?]", cleaned):
        return False, "Target contains illegal shell metacharacters or spaces."

    # Strip optional scheme and trailing slash/path cleanly for host/IP input
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = cleaned.split("/")[0]
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.split(":", 1)
        if not port_part.isdigit() or not (1 <= int(port_part) <= 65535):
            return False, f"Invalid port in target: '{port_part}'"
        cleaned = host_part

    if cleaned in LOCALHOST_NAMES:
        return True, cleaned

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            return False, f"Unspecified/multicast IP targets are prohibited: {cleaned}"
        return True, str(ip_obj)
    except ValueError:
        pass

    if HOSTNAME_RE.match(cleaned):
        return True, cleaned

    return False, f"Invalid target hostname or IP: '{target}'"


def is_local_or_private_target(target: str) -> bool:
    """Return True if target is loopback, private RFC1918 lab range, or .local/.test/.localhost."""
    valid, norm = validate_target(target)
    if not valid:
        return False
    if norm in LOCALHOST_NAMES or norm.endswith((".local", ".localhost", ".test", ".internal")):
        return True
    try:
        ip_obj = ipaddress.ip_address(norm)
        return bool(ip_obj.is_loopback or ip_obj.is_private)
    except ValueError:
        return False


def check_target_authorization(
    target: str,
    authorized: bool = False,
    allowed_targets: Optional[Sequence[str]] = None,
) -> Tuple[bool, str]:
    """
    Strict authorization & scope verification for any target.
    - Invalid targets are always rejected.
    - If `allowed_targets` scope allowlist is configured, target MUST match it (exact or subdomain/CIDR).
    - External public targets require explicit `authorized=True` (confirming ownership / written permission).
    - Localhost / private lab targets are permitted with HITL approval even if authorized=False,
      unless an explicit allowlist excludes them.
    """
    valid, norm = validate_target(target)
    if not valid:
        return False, norm

    if allowed_targets:
        in_scope = False
        for entry in allowed_targets:
            entry = entry.strip().lower()
            if not entry:
                continue
            if norm == entry or norm.endswith("." + entry):
                in_scope = True
                break
            try:
                net = ipaddress.ip_network(entry, strict=False)
                try:
                    ip_obj = ipaddress.ip_address(norm)
                    if ip_obj in net:
                        in_scope = True
                        break
                except ValueError:
                    pass
            except ValueError:
                pass
        if not in_scope:
            return False, f"Target '{norm}' is OUTSIDE strict allowed_targets scope."

    if is_local_or_private_target(norm):
        return True, f"Authorized local/private lab target: {norm}"

    if not authorized:
        return (
            False,
            f"STRICT RULE: Active testing against external target '{norm}' requires explicit authorization "
            "(authorized=True / --authorize-target) confirming you own or have written permission to test it.",
        )

    return True, f"Authorized external target (explicit confirmation): {norm}"


@dataclass
class ApprovalDecision:
    """Result of the Human-in-the-Loop approval flow."""
    approved: bool
    action: str  # "approved", "rejected", "auto_blocked", "scope_denied", "eof_rejected"
    command: str
    verdict: SafetyVerdict
    note: str = ""


def review_command_details(command: str, verdict: SafetyVerdict, scope_note: str = "") -> str:
    """Format a clear review summary for the user during `review` HITL inspection."""
    lines = [
        "-" * 60,
        "[REVIEW] Command Inspection",
        f"  Command    : {command}",
        f"  Safe       : {'YES' if verdict.safe else 'NO (BLOCKED)'}",
        f"  Risk Level : {verdict.risk_level}",
        f"  Scan Type  : {'ACTIVE' if verdict.is_active else 'PASSIVE'}",
        f"  Target     : {verdict.target or '(unspecified)'}",
    ]
    if scope_note:
        lines.append(f"  Scope      : {scope_note}")
    if verdict.reasons:
        lines.append(f"  Violations : {'; '.join(verdict.reasons)}")
    lines.append("-" * 60)
    return "\n".join(lines)


def human_in_the_loop_approve(
    command: str,
    input_fn: Callable[[str], str] = input,
    non_interactive: bool = False,
    allow_edit: bool = False,
    scope_note: str = "",
    auto_approve_safe: bool = False,
) -> ApprovalDecision:
    """
    Human-in-the-Loop approval gate supporting `y` (yes), `n` (no), and `review`,
    plus optional `auto_approve_safe=True` (Work Mode) for frictionless safe execution.

    Hard invariants NEVER bypassed even in Work Mode (`auto_approve_safe=True`):
      - Hardcoded blocklist ALWAYS overrides approval (cannot be overridden by `y`, editing, or Work Mode).
      - Empty or control-character commands are always rejected.
    """
    verdict = check_command_safety(command)
    if not verdict.safe:
        return ApprovalDecision(
            approved=False,
            action="auto_blocked",
            command=command,
            verdict=verdict,
            note="Blocked by hardcoded strict safety rules: " + "; ".join(verdict.reasons),
        )

    if auto_approve_safe:
        return ApprovalDecision(
            approved=True,
            action="auto_approved_safe",
            command=command,
            verdict=verdict,
            note="Auto-approved in Safe Work Mode (hard blocklist & scope verified).",
        )

    if non_interactive:
        return ApprovalDecision(
            approved=False,
            action="eof_rejected",
            command=command,
            verdict=verdict,
            note="Strict rule: non-interactive mode auto-rejects command execution.",
        )

    current_cmd = command
    current_verdict = verdict

    while True:
        print("\n" + "=" * 60)
        print("[PROPOSED COMMAND]")
        print(current_cmd)
        print(f"[SAFETY] Risk: {current_verdict.risk_level} | Mode: {'ACTIVE' if current_verdict.is_active else 'PASSIVE'}")
        if scope_note:
            print(f"[SCOPE]  {scope_note}")
        print("=" * 60)
        try:
            prompt = "Approve? (y/n/review" + ("/edit" if allow_edit else "") + "): "
            answer = input_fn(prompt).strip().lower()
        except EOFError:
            print("[WARN] Non-interactive environment - strict rule auto-rejecting.")
            return ApprovalDecision(
                approved=False,
                action="eof_rejected",
                command=current_cmd,
                verdict=current_verdict,
                note="EOFError in non-interactive mode - auto-rejected.",
            )

        if answer in ("y", "yes"):
            # Re-verify safety immediately before approval
            recheck = check_command_safety(current_cmd)
            if not recheck.safe:
                return ApprovalDecision(
                    approved=False,
                    action="auto_blocked",
                    command=current_cmd,
                    verdict=recheck,
                    note="Command failed final safety re-check.",
                )
            return ApprovalDecision(
                approved=True,
                action="approved",
                command=current_cmd,
                verdict=recheck,
                note="Approved by operator.",
            )

        if answer in ("n", "no", ""):
            return ApprovalDecision(
                approved=False,
                action="rejected",
                command=current_cmd,
                verdict=current_verdict,
                note="Rejected by operator.",
            )

        if answer in ("r", "review"):
            print(review_command_details(current_cmd, current_verdict, scope_note=scope_note))
            try:
                confirm = input_fn("After review, approve this command? (y/n): ").strip().lower()
            except EOFError:
                return ApprovalDecision(
                    approved=False,
                    action="eof_rejected",
                    command=current_cmd,
                    verdict=current_verdict,
                    note="EOFError during review confirmation.",
                )
            if confirm in ("y", "yes"):
                recheck = check_command_safety(current_cmd)
                if not recheck.safe:
                    return ApprovalDecision(
                        approved=False,
                        action="auto_blocked",
                        command=current_cmd,
                        verdict=recheck,
                        note="Command failed final safety re-check after review.",
                    )
                return ApprovalDecision(
                    approved=True,
                    action="approved",
                    command=current_cmd,
                    verdict=recheck,
                    note="Approved by operator after review.",
                )
            return ApprovalDecision(
                approved=False,
                action="rejected",
                command=current_cmd,
                verdict=current_verdict,
                note="Rejected by operator after review.",
            )

        if allow_edit and answer in ("e", "edit"):
            try:
                edited = input_fn("Enter revised command: ").strip()
            except EOFError:
                return ApprovalDecision(
                    approved=False,
                    action="eof_rejected",
                    command=current_cmd,
                    verdict=current_verdict,
                    note="EOFError during edit.",
                )
            edited_verdict = check_command_safety(edited)
            if not edited_verdict.safe:
                print(f"[SAFETY BLOCK] Edited command is prohibited: {'; '.join(edited_verdict.reasons)}")
                return ApprovalDecision(
                    approved=False,
                    action="auto_blocked",
                    command=edited,
                    verdict=edited_verdict,
                    note="Edited command triggered hardcoded blocklist.",
                )
            current_cmd = edited
            current_verdict = edited_verdict
            continue

        print("[WARN] Please respond with 'y' (approve), 'n' (reject), or 'review'.")
