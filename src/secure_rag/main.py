"""The HTTP API. Start it with: uvicorn --factory secure_rag.main:create_app"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, StringConstraints

from . import __version__, guard
from .auth import AuthError, Principal, RateLimiter, read_token
from .config import Settings
from .llm import Answerer, LLMError, make_answerer
from .pii import redact
from .retrieval import search, split
from .store import Store

NO_ANSWER = "I don't know. Nothing you have access to answers that."

Role = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,31}$")]


class DocumentIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    text: str = Field(min_length=1, max_length=200_000)
    allowed_roles: list[Role] = Field(min_length=1, max_length=20)


class DocumentCreated(BaseModel):
    id: str
    quarantined: bool
    reasons: list[str]
    redacted: dict[str, int]


class DocumentOut(BaseModel):
    id: str
    title: str


class QuestionIn(BaseModel):
    question: str = Field(min_length=1, max_length=2_000)
    limit: int = Field(default=4, ge=1, le=10)


class Source(BaseModel):
    document_id: str
    title: str
    position: int


class AnswerOut(BaseModel):
    answer: str
    sources: list[Source]


def create_app(settings: Settings | None = None, answerer: Answerer | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    answerer = answerer or make_answerer(settings)
    store = Store(settings.db_path)
    limiter = RateLimiter(settings.rate_limit_per_minute)
    bearer = HTTPBearer(auto_error=False)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        store.close()

    app = FastAPI(title="secure-rag-api", version=__version__, lifespan=lifespan)

    def caller(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> Principal:
        try:
            if credentials is None:
                raise AuthError("missing token")
            principal = read_token(settings.jwt_secret, credentials.credentials)
        except AuthError as exc:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED, str(exc), {"WWW-Authenticate": "Bearer"}
            ) from exc
        if not limiter.allow(principal.subject):
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "slow down")
        return principal

    def admin(principal: Annotated[Principal, Depends(caller)]) -> Principal:
        if not principal.is_admin:
            store.log(principal.subject, "admin.denied")
            raise HTTPException(status.HTTP_403_FORBIDDEN, "admin role required")
        return principal

    Caller = Annotated[Principal, Depends(caller)]
    Admin = Annotated[Principal, Depends(admin)]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/ask")
    def ask(body: QuestionIn, who: Caller) -> AnswerOut:
        question, _ = redact(guard.clean(body.question))
        hits = search(question, store.readable_chunks(who.roles), body.limit)
        details = {
            "question": question,
            "documents": sorted({h.document_id for h in hits}),
            "flags": guard.suspicious(question),
        }
        if not hits:
            store.log(who.subject, "ask.no_answer", **details)
            return AnswerOut(answer=NO_ANSWER, sources=[])
        try:
            raw = answerer.answer(question, hits)
        except LLMError as exc:
            store.log(who.subject, "ask.model_error", **details)
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "the model is unavailable") from exc

        answer, _ = redact(guard.strip_links(guard.clean(raw)))
        store.log(who.subject, "ask", **details)
        # Sources come from the search, not the model, so they can't be invented.
        sources = [
            Source(document_id=h.document_id, title=h.title, position=h.position) for h in hits
        ]
        return AnswerOut(answer=answer, sources=sources)

    @app.get("/documents")
    def list_documents(who: Caller) -> list[DocumentOut]:
        return [DocumentOut(id=i, title=t) for i, t in store.readable_documents(who.roles)]

    @app.post("/documents", status_code=status.HTTP_201_CREATED)
    def add_document(body: DocumentIn, who: Admin) -> DocumentCreated:
        # Redaction happens before storage, so the original values are never written to disk.
        title, in_title = redact(guard.clean(body.title))
        text, in_text = redact(guard.clean(body.text))
        chunks = split(text)
        if not chunks or not title.strip():
            raise HTTPException(422, "the document has no visible text")
        reasons = guard.suspicious(f"{title}\n{text}")
        doc_id = store.add_document(title, chunks, body.allowed_roles, bool(reasons))
        found = {k: in_title.get(k, 0) + in_text.get(k, 0) for k in in_title | in_text}
        store.log(who.subject, "document.add", document=doc_id, reasons=reasons, redacted=found)
        return DocumentCreated(
            id=doc_id, quarantined=bool(reasons), reasons=reasons, redacted=found
        )

    @app.get("/quarantine")
    def list_quarantine(_: Admin) -> list[DocumentOut]:
        return [DocumentOut(id=i, title=t) for i, t in store.quarantined_documents()]

    @app.post("/quarantine/{doc_id}/release", status_code=status.HTTP_204_NO_CONTENT)
    def release(doc_id: str, who: Admin) -> None:
        if not store.release(doc_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not in quarantine")
        store.log(who.subject, "document.release", document=doc_id)

    @app.delete("/documents/{doc_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_document(doc_id: str, who: Admin) -> None:
        if not store.delete(doc_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such document")
        store.log(who.subject, "document.delete", document=doc_id)

    @app.get("/audit")
    def audit(_: Admin, limit: Annotated[int, Query(ge=1, le=500)] = 50) -> dict:
        return {"intact": store.audit_intact(), "entries": store.audit_entries(limit)}

    return app
