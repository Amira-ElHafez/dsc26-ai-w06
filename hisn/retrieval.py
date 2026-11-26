"""Offline search over Hisn SOC runbooks."""
from __future__ import annotations

import math
import re
from pathlib import Path
from collections import Counter

_RUNBOOK_DIR = Path(__file__).resolve().parent / "data" / "runbooks"
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOP = {
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in",
    "into", "is", "it", "of", "on", "or", "the", "to", "with", "when",
    "what", "how", "alert", "detect", "detected", "suspicious", "activity",
}
_SYNONYMS = {
    "ssh": {"secure", "shell", "sshd"},
    "brute": {"guessing", "password", "authentication"},
    "login": {"logins", "authentication", "auth"},
    "malware": {"virus", "antivirus", "trojan"},
    "web": {"http", "https", "application"},
    "privilege": {"sudo", "root", "escalation"},
    "powershell": {"ps", "script", "windows"},
    "integrity": {"fim", "file", "changed", "modification"},
    "scan": {"scanning", "port", "network"},
    "exfiltration": {"exfil", "leak", "transfer", "outbound"},
    "lockout": {"locked", "account", "failed", "login"},
    "ransomware": {"encryption", "encrypted", "ransom"},
}

def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOP]

def _load_runbooks() -> list[dict]:
    books = []
    if not _RUNBOOK_DIR.is_dir():
        return books
    for path in sorted(_RUNBOOK_DIR.glob("RB-*.md")):
        raw = path.read_text(encoding="utf-8")
        match = re.match(r"\s*---\s*\n(.*?)\n---\s*\n?(.*)", raw, re.S)
        metadata, body = (match.group(1), match.group(2)) if match else ("", raw)
        id_match = re.search(r"(?m)^id:\s*['\"]?([^'\"\n]+)", metadata)
        title_match = re.search(r"(?m)^title:\s*['\"]?([^'\"\n]+)", metadata)
        book_id = id_match.group(1).strip() if id_match else path.stem
        title = title_match.group(1).strip() if title_match else path.stem
        books.append({"id": book_id, "title": title, "body": body.strip()})
    return books

def search_runbooks(query: str, k: int = 3) -> list[dict]:
    """Search runbooks locally and return the highest-scoring matches."""
    if not isinstance(query, str) or not query.strip():
        return []
    try:
        limit = max(1, min(10, int(k)))
    except (TypeError, ValueError, OverflowError):
        limit = 3
    books = _load_runbooks()
    if not books:
        return []

    q_tokens = _tokens(query)
    if not q_tokens:
        return []
    expanded = set(q_tokens)
    for token in q_tokens:
        expanded.update(_SYNONYMS.get(token, ()))
    docs = []
    for book in books:
        text = f'{book["title"]} {book["body"]}'
        tokens = _tokens(text)
        docs.append((book, tokens, Counter(tokens)))
    n = len(docs)
    avgdl = sum(len(toks) for _, toks, _ in docs) / max(n, 1)
    df = Counter()
    for token in expanded:
        df[token] = sum(1 for _, _, counts in docs if counts[token])
    scored = []
    for book, tokens, counts in docs:
        score = 0.0
        dl = len(tokens)
        for token in expanded:
            tf = counts[token]
            if not tf:
                continue
            idf = math.log(1 + (n - df[token] + 0.5) / (df[token] + 0.5))
            score += idf * (tf * 2.2) / (tf + 1.2 * (0.25 + 0.75 * dl / max(avgdl, 1)))
        # Give exact query-term matches and title matches a modest boost.
        title_tokens = set(_tokens(book["title"]))
        score += 1.5 * sum(1 for t in q_tokens if t in title_tokens)
        score += 0.15 * sum(1 for t in q_tokens if t in counts)
        snippet = re.sub(r"\s+", " ", book["body"]).strip()[:500]
        scored.append({"id": book["id"], "title": book["title"],
                       "snippet": snippet, "score": float(score)})
    scored.sort(key=lambda item: (-item["score"], item["id"]))
    return scored[:limit]
