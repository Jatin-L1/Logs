# LogGuard

LogGuard reviews how failures are handled in Python, JavaScript, TypeScript, and Java repositories. It parses source, resolves call edges, and follows failure paths into exception handlers. It reports missing or low-quality logging, swallowed exceptions, possible sensitive data in logs, and redundant failure events. An optional LLM reviews bounded, source-free evidence. Analysis and patch generation work offline for local repositories.

## Quick start

Use Python 3.11+ on Linux or macOS. For a locked development installation, use [uv](https://docs.astral.sh/uv/getting-started/installation/).

```bash
uv sync --locked
uv run logguard scan examples/checkout
uv run logguard suggest examples/checkout --format json
uv run logguard serve
```

Open `http://127.0.0.1:3000`. From the source checkout, the dashboard automatically scans the included checkout sample. Use **New scan** for a path under the server's configured root or a public HTTPS GitHub URL. The dashboard includes severity and language charts, file and confidence filters, resolved calls and failure points, side-by-side source excerpts, approvals, rollback, and JSON or Markdown export.

For a CLI-only installation, run `pip install .` from the checkout or install the release wheel in a virtual environment. Set `--root` to a dedicated repository directory when serving a project outside the LogGuard checkout. For private repositories, pass the path of a checkout obtained through your normal Git credentials.

## CLI

| Command | Result |
| --- | --- |
| `logguard scan <repository>` | Audit coverage and findings |
| `logguard report <repository>` | Detailed Markdown audit, including code excerpts and execution paths |
| `logguard suggest <repository>` | Review findings and source-pinned insertion diffs |
| `logguard fix <local-repository> --approve <finding-id>` | Apply one reviewed patch. Repeat the flag to approve several |
| `logguard rollback <local-repository> <transaction-id>` | Restore files from the private journal if their hashes still match |
| `logguard serve --root <directory> --allow-fixes` | Enable approved dashboard writes for local checkouts under the selected root |

```bash
logguard scan https://github.com/pallets/itsdangerous --format json --no-ai
logguard report ./my-service > report.md
logguard suggest ./my-service --format json > suggestions.json
logguard scan ./my-service --no-ai --fail-on high --format json
```

Exit status **0** means success, **2** means an input, I/O, or runtime error, and **3** means a severity threshold was met. Audit and suggestion commands support `--format text|json|markdown`, `--include-tests`, `--max-files`, `--no-cache`, and `--no-ai`. `logguard --verbose` emits structured scan and transaction events to stderr. The JSON report includes exact locations, coverage, failure paths, call graph, analysis limits, provider usage, and stable finding IDs tied to the scanned file. Partial scans and unavailable coverage are indicated in `stats.skipped` and the coverage fields.

Fix mode adds a literal-only event using a recognized logger already present in the applicable scope. Patchable findings include a zero-context diff that can be inspected independently. Manual suggestions are sketches with repository literals masked. Review them against the local source. Re-run suggestions after source changes to get current IDs. After applying, keep the transaction ID and run the project's normal tests in your trusted development workflow.

## Scan scope and results

A root-level `.logguardignore` uses Git-style path patterns to scope analysis without affecting version control. LogGuard's own policy excludes the intentionally faulty demos in `examples/` and the benchmark tooling in `scripts/`. The dashboard and reports disclose scope exclusions. To explore a demo, scan that directory explicitly.

```bash
uv run logguard scan . --no-ai
uv run logguard scan examples/checkout --no-ai
```

A coverage score measures logging evidence along detected static failure paths. Review each finding in context, especially when the application reports an error to a user, a framework, or a logging wrapper. Review patches before applying them.

## AI configuration

The default provider is `off`. Set the following using your secret manager or shell environment. The dashboard asks for AI enrichment per scan and uses server-side credentials.

```bash
export LOGGUARD_AI_PROVIDER=openai
export LOGGUARD_AI_MODEL=gpt-4.1-mini
# Export LOGGUARD_AI_API_KEY through your existing secret manager.
logguard report ./my-service
```

| Provider | Default endpoint | Configuration |
| --- | --- | --- |
| `openai` | `https://api.openai.com/v1` | OpenAI-compatible chat completions. Set model and API key |
| `anthropic` | `https://api.anthropic.com/v1` | Anthropic Messages API. Set model and API key |
| `ollama` | `http://127.0.0.1:11434/v1` | Choose a locally installed model. API key optional |

`LOGGUARD_AI_BASE_URL` overrides the endpoint. HTTP is allowed on loopback. The agent sends rule, category, severity, confidence, and path-length counts. It accepts advice codes from a fixed vocabulary and renders them locally. Provider errors leave static findings available. View request counts, failed batches, token usage when reported, and the number of enriched findings in `ai` in the JSON report.

## Docker and service deployment

```bash
docker build -t logguard .
docker run --rm -p 127.0.0.1:3000:3000 logguard
docker run --rm -v "$PWD:/repos/project:ro" logguard scan /repos/project --format json
```

The image runs as UID/GID 10001. Mount a private persistent volume writable by that UID at `/state` for cache and rollback history. To serve mounted repositories, put them under `/repos` and run `serve --host 0.0.0.0 --root /repos`. Keep the root directory scoped to authorized worktrees. `LOGGUARD_WEB_HOSTS` adds specific reverse-proxy hostnames. For shared internal use, place the dashboard behind authenticated HTTPS with a trusted ingress, one isolated instance per trust boundary. An ingress can supply the optional `Authorization: Bearer …` header configured via `LOGGUARD_WEB_TOKEN`. Jobs and sessions are process-local. Run a single server worker per instance.

See [.env.example](.env.example) for configuration. The CLI and dashboard read environment variables from their process. State goes to `LOGGUARD_STATE_DIR` or `~/.local/state/logguard`. Transaction journals contain original file bytes. Restrict access, arrange retention and backups according to your data policy, and keep journals needed for rollback. A restore checks hashes and declines to overwrite subsequent edits.

## Language scope

| Language | Evidence used | Main limits |
| --- | --- | --- |
| Python | AST calls, imports and aliases, relative or sibling modules, class methods with `self` and `cls`, try/except, explicit raises, common async and database boundaries, stdlib logging, structlog and loguru | Dynamic imports and monkey-patching, decorator-generated dispatch, framework middleware, and custom logger wrappers require context outside the graph |
| JavaScript / TypeScript | ESM imports including default exports, common namespace CommonJS imports, JSX/TSX grammars, explicit `await`, named functions and methods, try/catch, Pino and Winston-style logger detection | Promise chains, callback registration, TS path aliases, bundled output, framework exception filters, and runtime object dispatch are only partially visible |
| Java | Class methods, same-class calls, uniquely resolved local receiver types, package imports, checked and broad catches, JUL, SLF4J and Log4j-style logging | Overload selection, inheritance, dependency injection, asynchronous futures, and reflection require JVM/type information beyond this parser |

Coverage is the fraction of detected failure points with adequate logging on every traced path. A repository with zero detected points has an unavailable score. Typed catches and library calls use recognized exception and API families. Severity and confidence measure the strength of static evidence and can be configured in source as the rule family evolves. Review uncertain, truncated, or dynamic paths in context. The tool currently ships a generic rule catalog, with Python and JS/TS receiving the deepest call resolution.

## Tests and evaluation

```bash
uv sync --locked
uv run pytest -q
uv run playwright install chromium
LOGGUARD_BROWSER=1 uv run pytest -q tests/test_browser.py
uv run python scripts/evaluate.py --files 1000 --repetitions 5
uv build
```

The labeled checkout and worker fixtures cover true gaps, known-good paths, and a custom SDK failure outside the current catalog. The evaluation measures exact-location precision and recall, false-positive rate on declared negative controls, patch validity, cold/warm latency, and provider token accounting. See [evaluation results](docs/evaluation.md) and [example reports](examples/reports/). CI validates the CLI, API, browser, evaluation and distribution. Tagged builds run the wheel release job.

## Codex skill

Copy `skills/logguard` into the target repository's `.agents/skills/` directory or an existing personal Codex skills directory. Install the CLI on the invoking user's PATH, or set `LOGGUARD_PROJECT` to this checkout for the wrapper. The skill provides audit, suggestion, explicit approval, and rollback instructions.

See [technical design](docs/design.md), [API documentation](docs/api.md), and [implementation plan](docs/implementation.md) for details.
