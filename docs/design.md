# LogGuard technical design

## Workflow

```mermaid
flowchart LR
  CLI[CLI and Codex skill] --> Scan[Repository discovery]
  Web[Dashboard API] --> Scan
  Scan --> Files[Bounded source snapshot]
  Files --> Parse[Tree-sitter language adapters]
  Parse <--> Cache[(Content-addressed SQLite cache)]
  Parse --> Graph[Call graph and control-flow routes]
  Graph --> Coverage[Failure and logging coverage analysis]
  Coverage --> Recommend[Deterministic recommendations]
  Recommend --> AI[Optional provider advice]
  Recommend --> Report[Report generation]
  AI --> Report
  Report --> UI[CLI and dashboard review]
  UI --> Approve[Explicit finding approvals]
  Approve --> Validate[Hash and insertion validation]
  Validate --> Journal[(Private transaction journal)]
  Journal --> Checkout[Local checkout updates]
  Journal --> Restore[Hash-checked rollback]
```

One Python package runs the CLI, reusable `scan()` API, background dashboard jobs, and configuration. Tree-sitter provides UTF-8 source spans for four languages and permits parsing without project dependencies. FastAPI provides a generated OpenAPI schema and a small set of JSON endpoints. The browser uses accessible HTML, CSS, and JavaScript served with the package, so there is one build artifact and no separate asset service.

## Discovery and performance

Local discovery walks source in deterministic directory order. It resolves hierarchical `.gitignore` rules, applies built-in exclusions for common generated and dependency trees, and skips symlinks, invalid UTF-8, special files and oversized source. For GitHub the loader streams the public default branch archive from `codeload.github.com` into a temporary directory. It materializes only supported regular source and manifests, enforces compressed and expanded size limits, refuses archive traversal, and uses HTTP timeouts. Repository contents do not control acquisition requests.

The default budget is 5,000 files, 80 MB of source, 512 KiB per file, 12,000 failure origins, six upward hops and 24 explored nodes per origin. GitHub additionally has compressed and expanded archive caps of 32 MB and 150 MB. Function graph resolution uses path and symbol indexes instead of pairwise comparison. The repository graph is rebuilt each scan so edits to imports and dispatch change downstream evidence. Unchanged syntax facts are keyed by parser schema, language, and SHA-256 content. SQLite transactions isolate concurrent cache updates, and the bounded cache may be compacted after exceeding its storage target.

## Failure analysis

Source adapters extract module and class ownership, symbols, import bindings, call sites, branch ancestry, try regions, exception clauses, explicit throws and denial decisions. They produce comparable facts across the language family. Rule matchers mark recognized I/O, transaction, integration, auth, async, retry, cleanup and domain operations. Candidate origins inside resolved local calls are evaluated at the concrete operation. Edges connect callee failures to the actual invocation site, then into catch clauses along that route.

An event on a success path does not cover a thrown exception. A log that runs inside a conditional branch of a catch does not cover all paths through that catch. Recognized typed handlers cover matched failure families. Propagating handlers are followed into caller boundaries; statically visible detached async calls are also recorded. The analysis considers known or fallback logger conventions, level, semantic specificity, structured arguments, known sensitive fields and repeated events at a shared failure boundary. Reported execution paths provide evidence for review. Incomplete resolution, bounded recursion, complex exceptions, and runtime logger routing limit the score's interpretation.

The provider gets severity, known failure category, rule, confidence, and path statistics in batches of at most eight. At most 48 issues receive advice per scan. The provider cannot issue tool calls or write code. Advice is validated against a closed schema and six recommendation codes. The deterministic engine owns findings, severity, suggested statements and apply eligibility. This gives predictable CI behavior and makes a provider outage recoverable.

## Approval, edits and recovery

```mermaid
sequenceDiagram
  actor Operator
  participant Review as Dashboard or CLI
  participant Edit as Patch validator
  participant State as Private journal
  participant Files as Worktree
  Operator->>Review: Approve exact finding IDs
  Review->>Edit: Send proposals bound to original bytes
  Edit->>Files: Check paths, modes, hashes and logger scope
  Edit->>Edit: Rebuild literal-only insertions and parse combined source
  Edit->>State: Persist original bytes and expected before/after hashes
  Edit->>Files: Atomically replace each selected file
  Edit->>State: Mark transaction applied
  Operator->>Review: Request rollback by transaction ID
  Review->>Edit: Restore if bytes match expected state
  Edit->>Files: Replace updated files with saved original bytes
```

Automatic edits target multi-line exception handlers with an existing recognized logger and stable insertion point. Loop bodies, shadowed logger bindings, complex rethrows, unknown adapters and results that require edits to runtime control flow are manual review cases. The injected statement uses a fixed safe message, with zero exception objects, correlation variables, or request data added. The same logging factory already used by the application owns formatting and output. Preflight rejects unexpected changes, inserts from a regenerated allowlist, and parses the result again. This preserves all original source bytes around the insertion. Static parsing cannot prove the behavior of a custom formatter, sink, or application plugin.

Transactions lock per checkout for LogGuard writers. A durable private journal stores the original bytes and hashes before writes. File writes use same-directory temporaries and atomic replacement. If a multi-file update is interrupted, the journal permits recovery from a mixture of before and after states. Editors outside LogGuard can race with atomic replacement, so use a controlled checkout for fixes. Rollback rejects a checksum mismatch to preserve later edits.

## Deployment boundaries

The dashboard stores jobs in memory, bounds the worker pool and retention, and scopes jobs to browser sessions. It uses same-site cookies, a custom CSRF header for mutations, and an expected Host allowlist. The API validates local paths against the operator-configured root. Use authenticated HTTPS and scoped worktrees when exposing the instance through an ingress. For a fleet, deploy separate workers and durable queues around the core SDK. The bundled dashboard supports a single controlled service instance.
