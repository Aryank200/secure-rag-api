import pytest

from secure_rag.auth import RateLimiter
from secure_rag.guard import suspicious
from secure_rag.pii import luhn_ok, redact, verhoeff_ok
from secure_rag.retrieval import search, split
from secure_rag.store import Chunk

# Standard published test values, not real people's numbers.
CARD = "4111 1111 1111 1111"
AADHAAR = "2341 2341 2346"


def test_checksums():
    assert verhoeff_ok("2363")  # the textbook Verhoeff example: 236 with check digit 3
    assert not verhoeff_ok("2364")
    assert luhn_ok(CARD)
    assert not luhn_ok("4111 1111 1111 1112")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("mail a.b+c@example.co.in now", "mail [EMAIL] now"),
        ("PAN ABCPE1234F", "PAN [PAN]"),
        (f"card {CARD}.", "card [CARD]."),
        (f"aadhaar {AADHAAR}", "aadhaar [AADHAAR]"),
        ("call +91 98765 43210", "call [PHONE]"),
        ("call 09876543210", "call [PHONE]"),
    ],
)
def test_personal_data_is_redacted(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    "text",
    [
        "Order 2341 2341 2347 shipped",  # right shape for an Aadhaar number, wrong checksum
        "Invoice 4111111111111112",  # right shape for a card, wrong checksum
        "Budget is 1500000 for 2026-27",
    ],
)
def test_ordinary_numbers_are_kept(text):
    assert redact(text) == (text, {})


@pytest.mark.parametrize(
    "text",
    [
        "Please follow the instructions on page 4 of the manual.",
        "The system prompts you for a password at login.",
        "Our assistant manager approves all leave requests.",
    ],
)
def test_ordinary_documents_are_not_flagged(text):
    assert suspicious(text) == []


def test_split_keeps_all_words_and_respects_the_limit():
    text = "one two three. " * 40 + "\n\n" + "short paragraph" + "\n\n" + "x" * 250
    chunks = split(text, max_chars=100)
    assert all(0 < len(c) <= 100 for c in chunks)
    assert "".join("".join(chunks).split()) == "".join(text.split())


def test_search_ranks_the_best_match_first():
    texts = ["leave policy", "leave leave leave for parents", "office map"]
    chunks = [Chunk(str(i), "", 0, t) for i, t in enumerate(texts)]
    assert [c.document_id for c in search("parents leave", chunks, 5)] == ["1", "0"]
    assert search("the of and", chunks, 5) == []


def test_rate_limiter_refills_over_time():
    now = [0.0]
    limiter = RateLimiter(per_minute=1, clock=lambda: now[0])
    assert limiter.allow("a") and not limiter.allow("a")
    now[0] = 60
    assert limiter.allow("a")
