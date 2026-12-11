"""Reproduce annotated quality, patch, cache and provider accounting metrics."""

import argparse
import json
import os
import shutil
import statistics
import tempfile
import time
from pathlib import Path

import httpx

from logguard.ai import Provider, enrich
from logguard.engine import ScanOptions, scan
from logguard.patches import apply, rollback
from logguard.syntax import analyze_source

ROOT = Path(__file__).resolve().parents[1]


def replay(request):
    payload = json.loads(request.content)
    examples = json.loads(payload["messages"][-1]["content"])
    recommendations = [{"index": item["index"], "advice": "review"} for item in examples]
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps({"items": recommendations})}}],
            "usage": {"prompt_tokens": 480, "completion_tokens": len(examples) * 14},
        },
    )


def evaluate(folder, size, repetitions, live):
    labels = json.loads((ROOT / "examples" / "evaluation-labels.json").read_text())
    counts = {
        "tp": 0,
        "fp": 0,
        "fn": 0,
        "fp_on_controls": 0,
        "negative_controls": 0,
        "patches": 0,
        "valid_patches": 0,
    }
    misses, extras, audits, ai_issues = [], [], [], []
    options = ScanOptions("suggest", True, False)
    for name, dataset in labels.items():
        checkout = folder / name
        shutil.copytree(ROOT / "examples" / name, checkout)
        report = scan(str(checkout), options)
        issues = report["issues"]
        ai_issues.extend(issues)
        actual = {(issue["path"], issue["line"], issue["rule"]) for issue in issues}
        expected = set(map(tuple, dataset["findings"]))
        controls = set(map(tuple, dataset["negative_controls"]))
        actual_locations = {(path, line) for path, line, _ in actual}
        counts["tp"] += len(actual & expected)
        counts["fp"] += len(actual - expected)
        counts["fn"] += len(expected - actual)
        counts["fp_on_controls"] += len(actual_locations & controls)
        counts["negative_controls"] += len(controls)
        misses.extend((name, *item) for item in sorted(expected - actual))
        extras.extend((name, *item) for item in sorted(actual - expected))
        fixable = [issue for issue in issues if issue["patch"]]
        counts["patches"] += len(fixable)
        original = {issue["path"]: (checkout / issue["path"]).read_bytes() for issue in fixable}
        if fixable:
            result = apply(checkout, issues, [issue["id"] for issue in fixable])
            for issue in fixable:
                path = issue["path"]
                raw = (checkout / path).read_bytes()
                frame = issue["patch"]
                insert = frame["addition"].encode()
                offset = frame["offset"]
                assert raw[offset : offset + len(insert)] == insert
                assert raw[:offset] + raw[offset + len(insert) :] == original[path]
                counts["valid_patches"] += int(analyze_source(issue["language"], raw).valid)
            rollback(checkout, result["transaction"])
            assert all((checkout / path).read_bytes() == raw for path, raw in original.items())
        cold, warm = [], []
        for _ in range(repetitions):
            for settings, collect in (
                (ScanOptions("audit", False, False), cold),
                (ScanOptions("audit", True, False), warm),
            ):
                started = time.perf_counter()
                scan(str(checkout), settings)
                collect.append((time.perf_counter() - started) * 1000)
        audits.append(
            {
                "dataset": name,
                "files": report["stats"]["files"],
                "median_uncached_ms": round(statistics.median(cold), 2),
                "median_cached_ms": round(statistics.median(warm), 2),
            }
        )
    benchmark = folder / "benchmark"
    benchmark.mkdir()
    for i in range(size):
        (benchmark / f"worker_{i}.py").write_text(
            f"import logging\nimport httpx\nlogger = logging.getLogger(__name__)\n\n"
            f"def fetch_{i}():\n    try:\n        return httpx.get('https://example.invalid/{i}')\n"
            f"    except Exception:\n        return None\n"
        )
    cold = scan(str(benchmark), options)
    warm = scan(str(benchmark), options)
    if live:
        llm = enrich(ai_issues, enabled=True)
        llm["source"] = "configured provider"
    else:
        llm = enrich(
            ai_issues,
            enabled=True,
            provider=Provider("openai", "https://replay.test/v1", "replay", ""),
            transport=httpx.MockTransport(replay),
        )
        llm["source"] = "replayed provider responses and illustrative usage counters"
    return {
        **counts,
        "precision": round(counts["tp"] / (counts["tp"] + counts["fp"]), 4),
        "recall": round(counts["tp"] / (counts["tp"] + counts["fn"]), 4),
        "false_positive_rate": counts["fp_on_controls"] / counts["negative_controls"],
        "patch_validity": counts["valid_patches"] / counts["patches"],
        "false_negatives": misses,
        "unexpected_findings": extras,
        "latency": audits,
        "synthetic_scale": {
            "files": size,
            "failure_points": cold["coverage"]["total"],
            "cold_ms": cold["stats"]["elapsed_ms"],
            "warm_ms": warm["stats"]["elapsed_ms"],
            "warm_cache_hits": warm["stats"]["cache_hits"],
        },
        "llm": llm,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--files", type=int, default=1000, choices=range(1, 5001), metavar="1–5000")
    parser.add_argument("--repetitions", type=int, default=5, choices=range(1, 21), metavar="1–20")
    parser.add_argument("--live-ai", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="logguard-eval-") as folder:
        path = Path(folder)
        os.environ["LOGGUARD_STATE_DIR"] = str(path / "state")
        result = evaluate(path, args.files, args.repetitions, args.live_ai)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
