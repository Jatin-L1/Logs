# LogGuard API

Run `logguard serve`. The generated OpenAPI schema is available at `GET /openapi.json`.

## Session and jobs

| Method and path | Input | Result |
| --- | --- | --- |
| `GET /api/session` | Optional existing session cookie | Issues an HTTP-only session cookie and returns `csrf`, `demo`, `fixes_enabled`, and `release_available` |
| `POST /api/jobs` | `{"repository":"examples/checkout","ai":false}` | HTTP 202 with a job `id` |
| `GET /api/jobs/{id}` | Session cookie | `state`, `stage`, `progress`, `error`, `fixes_enabled`, and `report` |
| `GET /api/jobs/{id}/export/json` | Completed job | JSON attachment |
| `GET /api/jobs/{id}/export/markdown` | Completed job | Markdown attachment |
| `POST /api/jobs/{id}/apply` | `{"approved":["finding-id"]}` | Transaction ID and changed paths |
| `POST /api/jobs/{id}/rollback` | `{"transaction":"transaction-id"}` | Transaction ID and resulting state |

POST requests use `Content-Type: application/json`, the session cookie, and `X-LogGuard-CSRF` containing the token returned by the session endpoint. Jobs can be `queued`, `running`, `complete`, or `failed`. Poll until complete or failed. The dashboard retains up to 16 jobs for up to an hour. Apply and rollback require an enabled local workspace and a job owned by the active session. HTTP 400 indicates invalid repository input, 401 a missing session, 403 an authorization or mutation check failure, 404 an expired or inaccessible job, 409 a state conflict, and 429 a full queue.

## Report contract

Schema version 1 contains the repository label, architecture and dependencies, aggregate and language coverage, statistics and analysis limits, provider accounting, issues, detected failure points, and call graph nodes and edges. An issue includes its ID, rule, language, file path, one-based line and column, enclosing function, failure description, gap explanation, severity, confidence in [0, 1], recommended level and message, redacted excerpts, benefits, execution flows, optional AI advice and optional validated proposal. Proposals have the source SHA-256, insertion line and byte offset, inserted text, and a zero-context diff. A null coverage percentage represents no measured failure points.

## Python interface

```python
from logguard.engine import ScanOptions, scan

report = scan(
    "/repos/checkout",
    ScanOptions(mode="suggest", cache=True, ai=False),
    progress=lambda stage, percent: print(stage, percent),
)
for issue in report["issues"]:
    print(issue["path"], issue["line"], issue["rule"], issue["confidence"])
```

An audit scan returns recommendations and patch availability. Suggestion mode includes the real validated proposals. The `logguard.patches` module provides `apply(root, issues, approved_ids)` and `rollback(root, transaction)`. Pass proposals from a trusted current scan and validate authorization before calling the edit interface. The edit engine recalculates admissible insertions and validates hashes again.
