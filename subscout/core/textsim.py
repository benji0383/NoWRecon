"""Lightweight content-similarity scoring -- no ML dependency, no model to
download, nothing heavier than stdlib. Plain term-frequency vectors +
cosine similarity over text already fetched during the scan.

This is a SECONDARY signal layered on top of org-graph's existing
evidence-based sibling-domain detection (SPF/MX/shared-TLS-cert/repeated
crawl-link) -- it never decides on its own whether a domain is a sibling,
only scores how similar its page content is to the target's own, for the
operator to weigh alongside the evidence already shown. Because the
candidate pool it's scoring is already evidence-gated (not a blind
internet-wide comparison), a coincidental content match on an unrelated
domain is a lot less likely than it would be scoring from scratch.

The score is CONTENT similarity, not a calibrated probability of common
ownership -- labelled that way everywhere it's shown. Two properties of
the same org can read very differently (marketing site vs internal dev
portal); two unrelated sites in the same industry can read very alike.
Treat it as a hint, not a verdict.
"""

from __future__ import annotations

import math
import re
from collections import Counter

_WORD_RE = re.compile(r"[a-zA-Zа-яА-ЯёЁ]{3,}")
_TAG_RE = re.compile(rb"<[^>]+>")

# Deliberately short -- just common function words that would otherwise
# dominate every page's vector and wash out anything distinctive, not a
# full stopword list for either language.
_STOPWORDS = {
    "the", "and", "for", "are", "but", "not", "you", "all", "can", "her",
    "was", "one", "our", "out", "day", "get", "has", "him", "his", "how",
    "man", "new", "now", "old", "see", "two", "way", "who", "boy", "did",
    "its", "let", "put", "say", "she", "too", "use", "this", "that", "with",
    "from", "your", "have", "more", "will", "home", "page", "https", "http",
    "www", "com",
}

# Caps how much text a single page contributes -- keeps this fast and
# bounded even against a page with a huge body.
_MAX_HTML_BYTES = 200_000


def strip_html(html_bytes: bytes) -> str:
    """Crude but cheap: drop every tag, keep the rest. Good enough for a
    bag-of-words vector -- no need for a real HTML parser here.
    """
    return _TAG_RE.sub(b" ", html_bytes[:_MAX_HTML_BYTES]).decode("utf-8", "ignore")


def _vector(text: str) -> Counter:
    words = [w.lower() for w in _WORD_RE.findall(text) if w.lower() not in _STOPWORDS]
    return Counter(words)


def cosine_similarity(text_a: str, text_b: str) -> float:
    """0.0-1.0 cosine similarity between two texts' word-frequency vectors.
    0.0 if either text has no scorable words (too short, stripped to
    nothing, etc.) -- never raises.
    """
    vec_a, vec_b = _vector(text_a), _vector(text_b)
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a) & set(vec_b)
    if not common:
        return 0.0
    dot = sum(vec_a[w] * vec_b[w] for w in common)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)
