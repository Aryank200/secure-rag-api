"""Mint a token for local use: python -m secure_rag.token alice hr finance

In production, tokens should come from your identity provider.
"""

from __future__ import annotations

import argparse
import os

from .auth import issue_token
from .config import MIN_SECRET_LENGTH


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m secure_rag.token")
    parser.add_argument("subject")
    parser.add_argument("roles", nargs="+")
    parser.add_argument("--hours", type=float, default=1)
    args = parser.parse_args()
    secret = os.environ.get("RAG_JWT_SECRET", "")
    if len(secret) < MIN_SECRET_LENGTH:
        parser.error(f"set RAG_JWT_SECRET to at least {MIN_SECRET_LENGTH} characters first")
    print(issue_token(secret, args.subject, args.roles, int(args.hours * 3600)))


if __name__ == "__main__":
    main()
