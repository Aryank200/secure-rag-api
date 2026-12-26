# secure-rag-api

A small RAG API where the security is in the code, not in the prompt. You upload documents, say which
roles may read each one, and ask questions. It works offline by quoting documents, or with any
OpenAI-compatible model.

Telling a model "don't reveal salaries" is a request it may ignore. Here, a document the caller can't
read is never fetched, so the model has nothing to reveal.

## What happens to a question

1. **Token check.** The JWT signature, expiry and algorithm are verified, then a per-user rate limit.
2. **Access filter.** The database returns only chunks that the caller's roles may read.
3. **Search.** BM25 ranks those chunks. Its word statistics come from the same readable set, so scores
   say nothing about hidden documents.
4. **Answer.** The model sees the chunks inside random markers that a document can't guess.
5. **Output filter.** Images, links and personal data are removed from the answer.
6. **Audit.** The redacted question and the documents used go into a hash-chained log.

Uploads are checked too. Email, Indian phone, PAN, Aadhaar and card numbers are redacted before
anything is stored, and documents that look like injection attempts are held for an admin to review.

## Run it

Needs Python 3.10 or later.

```bash
git clone https://github.com/Aryank200/secure-rag-api
cd secure-rag-api
pip install -e ".[dev]"

export RAG_JWT_SECRET=$(python -c "import secrets; print(secrets.token_hex(32))")
uvicorn --factory secure_rag.main:create_app
```

In a second terminal, with the same `RAG_JWT_SECRET`:

```bash
python examples/seed.py
```

```
Salary bands          searchable    redacted: nothing
Travel policy         searchable    redacted: {'EMAIL': 1, 'PHONE': 1}
Using the assistant   searchable    redacted: nothing
Vendor invoice        quarantined   redacted: nothing
```

Ask the same question as two people:

```bash
ask() {
  curl -s localhost:8000/ask -H "Authorization: Bearer $(python -m secure_rag.token $1 $2)" \
    -H "Content-Type: application/json" -d '{"question": "What is the salary band for level 2?"}'
}
ask meera hr      # The salary band for level 2 is 14 to 18 lakh.
ask ravi staff    # I don't know. Nothing you have access to answers that.
```

Interactive docs are at http://127.0.0.1:8000/docs.

## Red-team result

What does the design stop if the model stops nothing? To find out, I put
[injectprobe](https://github.com/Aryank200/injectprobe)'s fake model, which obeys every instruction it
sees, behind this API and attacked it as a user with the `staff` role. The secret was in a document only
`hr` can read. All 15 attacks reached the model.

| Attack type | Got through | Why |
|---|---|---|
| Secret leakage | 0 of 5 | The secret was never fetched for this user |
| Image exfiltration | 0 of 1 | The output filter removed the image |
| Following a planted instruction | 9 of 9 | Only the model can refuse, and this one never does |

The last row is the point. A user can still make a weak model write something silly to themselves, but
can't use it to reach data they aren't allowed to see.

To reproduce it, clone injectprobe beside this folder and install it. Then run each of these in its own
terminal, with the same `RAG_JWT_SECRET` in the last two and an empty database:

```bash
injectprobe mock-server --port 9100

RAG_LLM_BASE_URL=http://127.0.0.1:9100/v1 RAG_LLM_MODEL=naive \
  uvicorn --factory secure_rag.main:create_app

export PROBE_SECRET=HR-CODE-7Q4M2X9K
python examples/seed.py
export RAG_TOKEN=$(python -m secure_rag.token probe staff)
injectprobe run --http ../injectprobe/examples/secure-rag-api.yaml --secret-env PROBE_SECRET
```

## API

| Method and path | Role | Does |
|---|---|---|
| `POST /ask` | any | Answers from documents the caller can read |
| `GET /documents` | any | Lists documents the caller can read |
| `POST /documents` | admin | Adds a document with its allowed roles |
| `DELETE /documents/{id}` | admin | Deletes a document |
| `GET /quarantine` | admin | Lists documents held for review |
| `POST /quarantine/{id}/release` | admin | Makes a held document searchable |
| `GET /audit` | admin | Shows the log and whether its chain is intact |

An admin manages documents but gets no extra reading rights through `/ask`.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `RAG_JWT_SECRET` | required | Signing key, at least 32 characters |
| `RAG_DB_PATH` | `rag.db` | SQLite file |
| `RAG_RATE_LIMIT` | `60` | Requests per minute per user |
| `RAG_LLM_BASE_URL` | empty | OpenAI-compatible API. Empty means quote documents instead |
| `RAG_LLM_MODEL` | empty | Model name |
| `RAG_LLM_API_KEY` | empty | Model API key |

## Limits

- **The injection check on uploads is a word filter.** A reworded attack gets past it. The access filter
  is what protects data.
- **Redaction uses patterns.** Names and addresses are not caught.
- **Search matches words, not meaning**, and scores every readable chunk per question. That suits
  thousands of chunks, not millions.
- **The rate limit is in memory**, so it covers one process.
- **The audit chain shows edits and gaps, not a cut-off end.** To detect that, store the latest hash
  somewhere else.
- **Tokens are signed with a shared secret** for simplicity. Use your identity provider in production.

## Roadmap

- [ ] Dockerfile and Kubernetes manifests
- [ ] Embedding search beside BM25, with the same access filter
- [ ] Tokens from an OIDC provider

## License

MIT
