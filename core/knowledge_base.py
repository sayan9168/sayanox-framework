"""
Sayanox Framework - Lightweight Offline Local Knowledge Base (Zero-Dependency BM25/TF-IDF RAG)
Designed specifically for Termux & mobile devices:
  - Pure Python stdlib (tiny RAM footprint, <5 MB, zero heavy vector DB / PyTorch!)
  - Ingests local Markdown, TXT, and JSON security playbooks/notes from `knowledge/` or user path
  - Ranks relevant snippets via TF-IDF / BM25 scoring with bounded document & chunk caps
"""

from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


DEFAULT_KB_DIR = os.path.join(os.path.dirname(__file__), "..", "knowledge")
TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
STOP_WORDS = {
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "how", "what", "when", "where", "which", "into", "your", "you",
}


def tokenize(text: str) -> List[str]:
    return [t for t in TOKEN_RE.findall((text or "").lower()) if t not in STOP_WORDS]


@dataclass
class KBDocument:
    doc_id: str
    title: str
    source_path: str
    content: str
    tokens: List[str] = field(default_factory=list)


@dataclass
class KBSearchHit:
    doc_id: str
    title: str
    source_path: str
    score: float
    snippet: str


# Small built-in defensive security baseline so local RAG works out of the box even with empty knowledge/
BUILTIN_SECURITY_NOTES = [
    (
        "note-hsts",
        "HSTS Hardening Guide",
        "<builtin>/hsts.md",
        "Enable HTTP Strict Transport Security (Strict-Transport-Security: max-age=31536000; includeSubDomains) on HTTPS servers to prevent protocol downgrade attacks. In Nginx use add_header Strict-Transport-Security ... always; in Apache use Header always set Strict-Transport-Security.",
    ),
    (
        "note-termux-safety",
        "Termux Low-Power Security Best Practices",
        "<builtin>/termux_safety.md",
        "On Android/Termux avoid high-concurrency scans and heavy external binaries. Use Sayanox --phone-mode or --profile ultra_light, keep battery above 20%, run passive DNS/WHOIS audits first, and use built-in Python fallbacks so your phone stays cool and responsive.",
    ),
    (
        "note-dmarc-spf",
        "SPF and DMARC Anti-Spoofing Guide",
        "<builtin>/dmarc_spf.md",
        "Publish an SPF TXT record ending in -all (v=spf1 mx -all) and a DMARC TXT record at _dmarc.<domain> with v=DMARC1; p=quarantine or p=reject and an aggregate reporting address (rua=) to stop domain email spoofing.",
    ),
    (
        "note-safe-coding",
        "Secure Local Python Coding Practices",
        "<builtin>/safe_coding.md",
        "Avoid eval() and exec() on untrusted strings, never pass user input to subprocess shell=True, use parameterized SQL queries, validate target hostnames strictly, and never commit API keys or private keys into repositories.",
    ),
    (
        "note-csp-cookies",
        "CSP, XSS & Cookie Hardening Guide",
        "<builtin>/csp_cookies.md",
        "Harden Content-Security-Policy by removing 'unsafe-inline', 'unsafe-eval', and wildcard * sources, using nonces or hashes instead. Mark all session cookies with Secure, HttpOnly, SameSite=Lax or Strict, and use __Host- / __Secure- prefixes.",
    ),
    (
        "note-host-hardening",
        "Local Host & SSH Hardening Guide",
        "<builtin>/host_hardening.md",
        "Set PermitRootLogin no, PasswordAuthentication no, and PermitEmptyPasswords no in sshd_config. Bind databases like Redis, PostgreSQL, and MySQL strictly to 127.0.0.1 and restrict sensitive files like .env and .sayanox_vault.enc to chmod 600.",
    ),
]


class LocalKnowledgeBase:
    """Low-RAM, pure-Python local document search engine tailored for offline local LLMs."""

    def __init__(self, kb_dir: Optional[str] = None, max_docs: int = 50, max_file_bytes: int = 131_072) -> None:
        self.kb_dir = os.path.abspath(kb_dir or DEFAULT_KB_DIR)
        self.max_docs = max(1, min(max_docs, 500))
        self.max_file_bytes = max(4096, max_file_bytes)
        self._docs: List[KBDocument] = []
        self._df: Dict[str, int] = {}
        self._loaded = False

    def add_document(self, doc_id: str, title: str, content: str, source_path: str = "<memory>") -> None:
        toks = tokenize(f"{title} {content}")
        self._docs.append(KBDocument(doc_id=doc_id, title=title, source_path=source_path, content=content[:4000], tokens=toks))
        for term in set(toks):
            self._df[term] = self._df.get(term, 0) + 1

    def load(self, include_builtins: bool = True) -> int:
        """Load built-in baseline notes plus bounded local files from `kb_dir`."""
        self._docs.clear()
        self._df.clear()
        if include_builtins:
            for doc_id, title, src, body in BUILTIN_SECURITY_NOTES:
                self.add_document(doc_id, title, body, source_path=src)

        count = 0
        if os.path.isdir(self.kb_dir):
            for dirpath, dirnames, filenames in os.walk(self.kb_dir):
                dirnames.sort()
                for fn in sorted(filenames):
                    if len(self._docs) >= self.max_docs:
                        break
                    ext = os.path.splitext(fn)[1].lower()
                    if ext not in (".md", ".txt", ".json"):
                        continue
                    fpath = os.path.join(dirpath, fn)
                    try:
                        if os.path.getsize(fpath) > self.max_file_bytes:
                            continue
                        with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                            raw = f.read(self.max_file_bytes)
                        if ext == ".json":
                            try:
                                obj = json.loads(raw)
                                text = json.dumps(obj, indent=2) if not isinstance(obj, str) else obj
                            except Exception:
                                text = raw
                        else:
                            text = raw
                        rel = os.path.relpath(fpath, self.kb_dir)
                        title = os.path.splitext(fn)[0].replace("_", " ").replace("-", " ").title()
                        self.add_document(f"file:{rel}", title, text, source_path=fpath)
                        count += 1
                    except Exception:
                        continue
        self._loaded = True
        return len(self._docs)

    def search(self, query: str, top_k: int = 3) -> List[KBSearchHit]:
        """Rank local documents using lightweight TF-IDF cosine-style scoring."""
        if not self._loaded:
            self.load(include_builtins=True)

        q_tokens = tokenize(query)
        if not q_tokens or not self._docs:
            return []

        n_docs = len(self._docs)
        q_tf: Dict[str, int] = {}
        for t in q_tokens:
            q_tf[t] = q_tf.get(t, 0) + 1

        q_idf: Dict[str, float] = {}
        q_norm_sq = 0.0
        for t, cnt in q_tf.items():
            df = self._df.get(t, 0)
            idf = math.log((n_docs + 1) / (df + 1)) + 1.0
            w = cnt * idf
            q_idf[t] = w
            q_norm_sq += w * w
        q_norm = math.sqrt(q_norm_sq) or 1.0

        scored: List[Tuple[float, KBDocument]] = []
        for doc in self._docs:
            if not doc.tokens:
                continue
            doc_tf: Dict[str, int] = {}
            for t in doc.tokens:
                doc_tf[t] = doc_tf.get(t, 0) + 1
            dot = 0.0
            d_norm_sq = 0.0
            for t, cnt in doc_tf.items():
                idf = math.log((n_docs + 1) / (self._df.get(t, 0) + 1)) + 1.0
                dw = cnt * idf
                d_norm_sq += dw * dw
                if t in q_idf:
                    dot += q_idf[t] * dw
            d_norm = math.sqrt(d_norm_sq) or 1.0
            sim = dot / (q_norm * d_norm)
            if sim > 0.0:
                # Mild title/substring relevance boost for practical short technical queries
                title_low = doc.title.lower()
                if any(t in title_low for t in q_tf):
                    sim += 0.15
                scored.append((sim, doc))

        scored.sort(key=lambda x: x[0], reverse=True)
        hits: List[KBSearchHit] = []
        for score, doc in scored[: max(1, min(top_k, 10))]:
            snippet = doc.content.strip().replace("\n", " ")[:280]
            hits.append(
                KBSearchHit(
                    doc_id=doc.doc_id,
                    title=doc.title,
                    source_path=doc.source_path,
                    score=round(score, 4),
                    snippet=snippet,
                )
            )
        return hits

    def build_context_snippet(self, query: str, top_k: int = 2, max_chars: int = 600) -> str:
        """Build a tiny, token-budgeted offline RAG context block for small local models (Qwen2.5-1.5B)."""
        hits = self.search(query, top_k=top_k)
        if not hits:
            return ""
        lines = ["Local Knowledge Base Context:"]
        total = len(lines[0])
        for h in hits:
            entry = f"- [{h.title}] {h.snippet}"
            if total + len(entry) + 1 > max_chars:
                break
            lines.append(entry)
            total += len(entry) + 1
        return "\n".join(lines) if len(lines) > 1 else ""
