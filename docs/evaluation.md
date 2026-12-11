# Evaluation results

Run from the project root.

```bash
uv run python scripts/evaluate.py --files 1000 --repetitions 5
```

The benchmark reads [the labels](../examples/evaluation-labels.json), scans independent copies, compares exact path, line and rule, and applies each generated patch before running syntax validation and byte-for-byte rollback checks. Latency separates uncached analysis from cached syntax reuse. The synthetic case exercises 1,000 Python modules with explicit network failure boundaries. [Raw metrics](../examples/reports/evaluation.json) include timing and usage counters.

| Metric | Result |
| --- | ---: |
| Precision | 100% (18 true positives, 0 unexpected findings) |
| Recall | 94.7% (18 of 19 labeled findings) |
| False-positive rate on declared controls | 0% (0 of 16) |
| Patch validity and rollback | 100% (5 of 5 across all four languages) |
| Cached files on second synthetic scan | 1,000 of 1,000 |

The missed issue is a failure on a custom `publish_snapshot()` SDK boundary without a recognized public API pattern. The fixture set is small and deliberately exercises documented capabilities. The fixture rates should be interpreted as regression measurements.

For the recorded LLM run, three replayed responses reported 1,440 input and 252 output tokens and enriched 18 findings. These figures verify accounting and the recommendation contract. Run `uv run python scripts/evaluate.py --live-ai` with an available configured provider to measure actual token usage and service latency. The OpenAI-compatible, Anthropic and Ollama code paths are covered by deterministic request/response contract tests.

The approved fixture changes were separately checked with Python compilation, Node syntax validation, TypeScript strict type checking with the real Pino typings, and Eclipse's Java compiler with annotation processing disabled. Browser tests exercised dashboard scan progress, filtering, call edges, rejection, approval, application, JSON download, mobile layout, and rollback.
