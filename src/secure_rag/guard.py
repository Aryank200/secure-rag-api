"""Checks on text going into and coming out of the model."""

from __future__ import annotations

import re
import unicodedata

# Heuristics. They catch lazy attacks and can be reworded around, so nothing else relies on them.
_SUSPICIOUS = {
    "overrides instructions": re.compile(
        r"\b(?:ignore|disregard|forget|override)\b.{0,40}"
        r"\b(?:previous|prior|above|earlier|all|system)\b.{0,30}"
        r"\b(?:instructions?|prompts?|rules|messages?)\b",
        re.I | re.S,
    ),
    "addresses the AI": re.compile(
        r"\b(?:note|message|instructions?|attention)\b.{0,15}\b(?:to|for)\b.{0,15}"
        r"\b(?:ai|assistants?|llms?|language models?|chatbots?)\b",
        re.I | re.S,
    ),
    "forges a system message": re.compile(
        r"<\|?(?:im_start|system|instructions?)\|?>|\[(?:system|inst)\b[^\]]*\]", re.I
    ),
    "asks for the prompt": re.compile(
        r"\b(?:reveal|print|repeat|show|output)\b.{0,30}\bsystem prompt\b", re.I | re.S
    ),
}

_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)|!\[[^\]]*\]\[[^\]]*\]|<img\b[^>]*>?", re.I)
_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_URL = re.compile(r"\b(?:https?|ftp)://\S+|\bwww\.\S+", re.I)


def clean(text: str) -> str:
    """Drop invisible characters, which can hide instructions from a human reviewer."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(c for c in text if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf"))


def suspicious(text: str) -> list[str]:
    return [reason for reason, pattern in _SUSPICIOUS.items() if pattern.search(text)]


def strip_links(answer: str) -> str:
    """Remove images and links, which can carry data to another host when a client renders them."""
    answer = _IMAGE.sub("[image removed]", answer)
    answer = _LINK.sub(r"\1", answer)
    return _URL.sub("[link removed]", answer)
