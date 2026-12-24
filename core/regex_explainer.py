"""
Sayanox Framework - Pure-Python Regex Explainer & ReDoS Safety Auditor
Breaks down complex regular expressions into plain-language explanations for developers
and security analysts on mobile/Termux, AND statically flags potentially vulnerable
nested quantifiers (catastrophic backtracking / ReDoS risk) without executing untrusted regexes
against external targets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List


# Detect classic nested quantifier ReDoS shapes like (a+)+, (.*)*, ([a-z]+)+
REDOS_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*]")


@dataclass
class RegexExplainResult:
    pattern: str
    valid: bool
    groups_count: int
    tokens_explained: List[Dict[str, str]] = field(default_factory=list)
    redos_warning: bool = False
    redos_reason: str = ""
    notes: List[str] = field(default_factory=list)


def explain_regex_pattern(pattern: str) -> RegexExplainResult:
    """Parse a regex pattern statically into human-readable components and check for ReDoS shapes."""
    pat = pattern or ""
    if not pat:
        return RegexExplainResult(pattern="", valid=False, groups_count=0, notes=["Empty regex pattern."])

    try:
        compiled = re.compile(pat)
        groups = compiled.groups
        valid = True
    except re.error as e:
        return RegexExplainResult(pattern=pat, valid=False, groups_count=0, notes=[f"Invalid regex syntax: {e}"])

    explained: List[Dict[str, str]] = []
    notes: List[str] = []
    i = 0
    n = len(pat)
    in_class = False

    while i < n:
        ch = pat[i]
        if ch == "\\" and i + 1 < n:
            nxt = pat[i + 1]
            esc_map = {
                "d": "Digit character (0-9)",
                "D": "Non-digit character",
                "w": "Word character (letter, digit, or underscore)",
                "W": "Non-word character",
                "s": "Whitespace character (space, tab, newline)",
                "S": "Non-whitespace character",
                "b": "Word boundary",
                "B": "Non-word boundary",
            }
            explained.append({"token": "\\" + nxt, "meaning": esc_map.get(nxt, f"Escaped literal `\\{nxt}`")})
            i += 2
            continue

        if in_class:
            if ch == "]":
                in_class = False
                explained.append({"token": "]", "meaning": "End of character class `[...]`"})
            else:
                start = i
                while i < n and pat[i] != "]":
                    i += 1
                cls_body = pat[start:i]
                if cls_body.startswith("^"):
                    explained.append({"token": cls_body, "meaning": f"Negated character class: any char NOT in `{cls_body[1:]}`"})
                else:
                    explained.append({"token": cls_body, "meaning": f"Character class: matches any single char in `[{cls_body}]`"})
                continue
            i += 1
            continue

        if ch == "[":
            in_class = True
            explained.append({"token": "[", "meaning": "Start of character class `[...]`"})
        elif ch == "^":
            explained.append({"token": "^", "meaning": "Start of string/line anchor"})
        elif ch == "$":
            explained.append({"token": "$", "meaning": "End of string/line anchor"})
        elif ch == ".":
            explained.append({"token": ".", "meaning": "Any single character (except newline unless DOTALL)"})
        elif ch == "*":
            explained.append({"token": "*", "meaning": "Quantifier: 0 or more repetitions (greedy)"})
        elif ch == "+":
            explained.append({"token": "+", "meaning": "Quantifier: 1 or more repetitions (greedy)"})
        elif ch == "?":
            explained.append({"token": "?", "meaning": "Quantifier: 0 or 1 occurrence (optional / lazy modifier)"})
        elif ch == "|":
            explained.append({"token": "|", "meaning": "Alternation (OR: match left OR right branch)"})
        elif ch == "(":
            if pat[i:i + 3] == "(?:":
                explained.append({"token": "(?:", "meaning": "Start of non-capturing group"})
                i += 3
                continue
            if pat[i:i + 3] == "(?=":
                explained.append({"token": "(?=", "meaning": "Positive lookahead assertion"})
                i += 3
                continue
            if pat[i:i + 3] == "(?!":
                explained.append({"token": "(?!", "meaning": "Negative lookahead assertion"})
                i += 3
                continue
            if pat[i:i + 4] == "(?P<":
                end_name = pat.find(">", i + 4)
                gname = pat[i + 4:end_name] if end_name != -1 else "?"
                explained.append({"token": f"(?P<{gname}>", "meaning": f"Start of named capturing group '{gname}'"})
                i = (end_name + 1) if end_name != -1 else (i + 1)
                continue
            explained.append({"token": "(", "meaning": "Start of capturing group"})
        elif ch == ")":
            explained.append({"token": ")", "meaning": "End of group"})
        elif ch == "{":
            end_b = pat.find("}", i + 1)
            if end_b != -1:
                q = pat[i:end_b + 1]
                explained.append({"token": q, "meaning": f"Explicit repetition count `{q}`"})
                i = end_b + 1
                continue
            explained.append({"token": "{", "meaning": "Literal `{`"})
        else:
            if explained and explained[-1]["meaning"].startswith("Literal text:"):
                prev = explained[-1]["token"] + ch
                explained[-1]["token"] = prev
                explained[-1]["meaning"] = f"Literal text: `{prev}`"
            else:
                explained.append({"token": ch, "meaning": f"Literal text: `{ch}`"})
        i += 1

    redos = bool(REDOS_NESTED_QUANTIFIER_RE.search(pat))
    redos_reason = ""
    if redos:
        redos_reason = "Nested quantifier detected (e.g. `(...+)+` or `(...*)*`) — high catastrophic backtracking (ReDoS) risk on untrusted input."
        notes.append(redos_reason)
    if groups > 6:
        notes.append(f"High capturing group count ({groups}) — consider simplifying for readability.")
    if len(explained) > 60:
        explained = explained[:60]
        notes.append("Explanation truncated to first 60 tokens for phone readability.")

    return RegexExplainResult(
        pattern=pat,
        valid=valid,
        groups_count=groups,
        tokens_explained=explained,
        redos_warning=redos,
        redos_reason=redos_reason,
        notes=notes,
    )
