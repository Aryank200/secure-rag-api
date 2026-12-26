"""Splitting documents and ranking them with BM25."""

from __future__ import annotations

import math
import re
from collections import Counter

from .store import Chunk

K1 = 1.5
B = 0.75

_WORD = re.compile(r"\w+")
_STOPWORDS = frozenset(
    "a an and are as at be by can do does for from has have how i in is it many may me much my "
    "of on or our should that the their this to was we what when where which who will with you "
    "your".split()
)


def tokenize(text: str) -> list[str]:
    return [_stem(w) for w in _WORD.findall(text.lower()) if w not in _STOPWORDS]


def _stem(word: str) -> str:
    """Just enough to match plurals. Swap in a real stemmer or embeddings if you need more."""
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def split(text: str, max_chars: int = 800) -> list[str]:
    """Pack whole paragraphs into chunks, breaking a paragraph only if it is too long alone."""
    pieces: list[str] = []
    for paragraph in re.split(r"\n\s*\n", text):
        paragraph = paragraph.strip()
        while len(paragraph) > max_chars:
            cut = paragraph.rfind(" ", 0, max_chars)
            cut = cut if cut > 0 else max_chars
            pieces.append(paragraph[:cut].strip())
            paragraph = paragraph[cut:].strip()
        if paragraph:
            pieces.append(paragraph)

    chunks: list[str] = []
    for piece in pieces:
        if chunks and len(chunks[-1]) + len(piece) + 2 <= max_chars:
            chunks[-1] += "\n\n" + piece
        else:
            chunks.append(piece)
    return chunks


def search(question: str, chunks: list[Chunk], limit: int) -> list[Chunk]:
    """Rank the given chunks, best first, leaving out those that share no word.

    Word statistics come from `chunks` alone. Computing them over the whole corpus would let
    a caller learn about documents they can't read from how the scores move.
    """
    if not chunks:
        return []
    docs = [Counter(tokenize(f"{c.title} {c.text}")) for c in chunks]
    lengths = [sum(d.values()) for d in docs]
    average = sum(lengths) / len(lengths) or 1

    scores = [0.0] * len(chunks)
    for term in set(tokenize(question)):
        containing = sum(term in d for d in docs)
        idf = math.log(1 + (len(docs) - containing + 0.5) / (containing + 0.5))
        for i, doc in enumerate(docs):
            if tf := doc[term]:
                norm = K1 * (1 - B + B * lengths[i] / average)
                scores[i] += idf * tf * (K1 + 1) / (tf + norm)

    ranked = sorted((i for i, s in enumerate(scores) if s > 0), key=lambda i: -scores[i])
    return [chunks[i] for i in ranked[:limit]]
