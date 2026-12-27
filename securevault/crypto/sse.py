"""Searchable Symmetric Encryption (SSE) via HMAC-SHA256 Blind Indexes.

Allows users to query encrypted documents by keywords without revealing
plaintext keywords to an honest-but-curious storage server:
  - Client derives a dedicated SSE subkey via HKDF-SHA256.
  - Keywords/tags are normalized and mapped to deterministic blind tokens:
        token = HMAC-SHA256(k_sse, domain || normalized_keyword)
  - Server stores only opaque 64-hex blind tokens and matches equality on trapdoors.
  - Leakage profile (explicitly documented in THREAT_MODEL.md):
        L1 (search pattern) and L2 (access pattern), zero plaintext content leakage.
"""

from __future__ import annotations

import hmac
import hashlib
import re
from typing import Iterable, List, Set

from securevault.crypto.primitives import CryptoPrimitives

_TOKEN_RE = re.compile(r"[a-z0-9]{3,32}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "are", "was", "were",
    "have", "has", "had", "not", "but", "you", "all", "can", "her", "his",
    "our", "out", "use", "pdf", "txt", "doc", "docx", "csv", "json",
})


class SearchableEncryption:
    """Blind-index trapdoor generator for privacy-preserving encrypted search."""

    DOMAIN = b"securevault:sse:v1:"

    @staticmethod
    def derive_search_key(user_master_secret: bytes) -> bytes:
        """Derive a dedicated 256-bit SSE key from the user's private material."""
        return CryptoPrimitives.derive_subkey(user_master_secret, b"securevault-sse-key-v1")

    @classmethod
    def normalize_keyword(cls, keyword: str) -> str:
        return keyword.strip().lower()

    @classmethod
    def compute_trapdoor(cls, search_key: bytes, keyword: str) -> str:
        """Compute an opaque HMAC-SHA256 blind-index token for a single keyword."""
        norm = cls.normalize_keyword(keyword)
        if not norm:
            raise ValueError("Keyword cannot be empty")
        return hmac.new(search_key, cls.DOMAIN + norm.encode("utf-8"), hashlib.sha256).hexdigest()

    @classmethod
    def extract_tokens_from_metadata(
        cls,
        filename: str,
        tags: Iterable[str] = (),
        text_preview: bytes = b"",
    ) -> Set[str]:
        """Extract normalized searchable terms client-side prior to encryption."""
        terms: Set[str] = set()
        for word in _TOKEN_RE.findall(filename.lower()):
            if word not in _STOPWORDS:
                terms.add(word)
        for tag in tags:
            norm = cls.normalize_keyword(tag)
            if norm:
                terms.add(norm)
        if text_preview:
            try:
                decoded = text_preview[:8192].decode("utf-8", errors="ignore").lower()
                for word in _TOKEN_RE.findall(decoded):
                    if word not in _STOPWORDS:
                        terms.add(word)
                        if len(terms) >= 64:
                            break
            except Exception:
                pass
        return terms

    @classmethod
    def build_blind_index(
        cls,
        search_key: bytes,
        filename: str,
        tags: Iterable[str] = (),
        text_preview: bytes = b"",
    ) -> List[str]:
        """Return sorted list of opaque blind-index tokens to send to the server."""
        terms = cls.extract_tokens_from_metadata(filename, tags, text_preview)
        return sorted({cls.compute_trapdoor(search_key, t) for t in terms})
