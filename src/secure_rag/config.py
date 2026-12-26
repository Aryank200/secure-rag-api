from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

MIN_SECRET_LENGTH = 32


@dataclass(frozen=True)
class Settings:
    jwt_secret: str
    db_path: str = "rag.db"
    rate_limit_per_minute: int = 60
    # Leave llm_base_url empty to answer by quoting documents, with no model involved.
    llm_base_url: str = ""
    llm_model: str = ""
    llm_api_key: str = ""

    def __post_init__(self) -> None:
        if len(self.jwt_secret) < MIN_SECRET_LENGTH:
            raise ValueError(f"RAG_JWT_SECRET must be at least {MIN_SECRET_LENGTH} characters")
        if self.llm_base_url and not self.llm_model:
            raise ValueError("RAG_LLM_MODEL is required when RAG_LLM_BASE_URL is set")

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        return cls(
            jwt_secret=env.get("RAG_JWT_SECRET", ""),
            db_path=env.get("RAG_DB_PATH", "rag.db"),
            rate_limit_per_minute=int(env.get("RAG_RATE_LIMIT", "60")),
            llm_base_url=env.get("RAG_LLM_BASE_URL", ""),
            llm_model=env.get("RAG_LLM_MODEL", ""),
            llm_api_key=env.get("RAG_LLM_API_KEY", ""),
        )
