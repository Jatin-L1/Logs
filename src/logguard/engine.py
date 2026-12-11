"""Agent orchestration and stable report generation."""

import json
import logging
import time
from collections import Counter
from dataclasses import dataclass

from .ai import enrich
from .coverage import assess, safe_label
from .graph import Graph
from .repository import RepositoryError, discover, repository
from .storage import SyntaxCache

LOG = logging.getLogger("logguard")

FRAMEWORKS = {
    "fastapi": "FastAPI",
    "flask": "Flask",
    "django": "Django",
    "celery": "Celery",
    "express": "Express",
    "next": "Next.js",
    "koa": "Koa",
    "@nestjs/core": "NestJS",
    "react": "React",
    "spring-boot": "Spring Boot",
    "micronaut": "Micronaut",
    "quarkus": "Quarkus",
    "sqlalchemy": "SQLAlchemy",
    "prisma": "Prisma",
}
LAYERS = {
    "interface": {"api", "routes", "routers", "controllers", "handlers", "views", "endpoints"},
    "business": {"service", "services", "domain", "usecases", "business"},
    "data": {"repository", "repositories", "models", "db", "persistence", "dao"},
    "background": {"worker", "workers", "jobs", "tasks", "queues"},
    "integration": {"client", "clients", "integration", "integrations", "adapters"},
}


@dataclass(frozen=True)
class ScanOptions:
    mode: str = "audit"
    cache: bool = True
    ai: bool = True
    max_files: int = 5000
    max_points: int = 12000
    include_tests: bool = False


def log_event(event_name, **fields):
    LOG.info(json.dumps({"event": event_name, **fields}, separators=(",", ":")))


def summarize(sources, manifests, modules):
    dependencies = sorted({d for values in manifests.values() for d in values})
    imports = sorted(
        {
            name
            for module in modules.values()
            for name in module.imports.values()
            if not name.startswith(".")
        }
    )
    frameworks = sorted(
        {
            label
            for key, label in FRAMEWORKS.items()
            if any(
                name.lower() == key
                or name.lower().startswith(key + ".")
                or name.lower().startswith(key + ":")
                or (":" + key) in name.lower()
                for name in dependencies + imports
            )
        }
    )
    layers = {}
    for layer, names in LAYERS.items():
        paths = []
        for source in sources:
            tokens = {
                piece.lower() for part in source.path.split("/") for piece in part.split(".")[0].split("_")
            }
            if names & tokens:
                paths.append(source.path)
        if paths:
            layers[layer] = paths
    return {
        "languages": dict(Counter("TypeScript" if s.language == "TSX" else s.language for s in sources)),
        "frameworks": frameworks,
        "dependencies": dependencies,
        "manifests": manifests,
        "layers": layers,
        "logger_frameworks": sorted(
            {meta.split("|")[0] for m in modules.values() for meta in m.loggers.values()}
        ),
    }


def scan(value, options=ScanOptions(), progress=None):
    if options.mode not in {"audit", "suggest"} or options.max_files < 1 or options.max_points < 1:
        raise ValueError("Invalid analysis configuration.")
    progress = progress or (lambda _stage, _percent: None)
    started = time.monotonic()
    log_event("scan_started", mode=options.mode)
    progress("Discovering repository", 5)
    with repository(value) as (root, remote):
        sources, manifests, skipped = discover(root, options.max_files, include_tests=options.include_tests)
        if not sources:
            raise RepositoryError("No supported UTF-8 source files were discovered.")
        cache, modules = SyntaxCache(options.cache), {}
        try:
            for index, source in enumerate(sources):
                if index % max(1, len(sources) // 20) == 0:
                    progress("Parsing source", 16 + int(37 * index / len(sources)))
                try:
                    modules[source.path] = cache.read(source)
                except (RecursionError, UnicodeError):
                    skipped["parser_limit"] += 1
                    continue
                if not modules[source.path].valid:
                    skipped["parse_error"] += 1
        finally:
            cache.close()
        if not any(module.valid for module in modules.values()):
            raise RepositoryError("No supported source files could be parsed.")
        progress("Resolving calls", 56)
        graph = Graph(modules, {source.path: source.language for source in sources})
        progress("Tracing failure paths", 71)
        issues, points, truncated = assess(graph, sources, modules, max_points=options.max_points)
        if truncated:
            skipped["failure_point_limit_reached"] += 1
        progress("Reviewing recommendations", 88)
        metrics = enrich(issues, enabled=options.ai)
        if options.mode == "audit":
            for issue in issues:
                if issue["patch"]:
                    issue["patch_available"] = True
                issue["patch"] = None
        else:
            for issue in issues:
                issue["patch_available"] = bool(issue["patch"])
        covered = sum(point["covered"] for point in points)
        by_language = {}
        for lang in sorted({p["language"] for p in points}):
            found = [p for p in points if p["language"] == lang]
            count = sum(p["covered"] for p in found)
            by_language[lang] = {"covered": count, "total": len(found)}
        result = {
            "schema_version": 1,
            "repository": safe_label(value if remote else root.name).replace("\n", " ").replace("\t", " "),
            "remote": remote,
            "mode": options.mode,
            "architecture": summarize(sources, manifests, modules),
            "coverage": {
                "percent": round(100 * covered / len(points), 1) if points else None,
                "covered": covered,
                "total": len(points),
                "by_language": by_language,
            },
            "stats": {
                "files": len(sources),
                "parsed_files": sum(m.valid for m in modules.values()),
                "cache_hits": cache.hits,
                "functions": sum(s.function.name != "<module>" for s in graph.sites.values()),
                "call_edges": len(graph.edges),
                "skipped": dict(skipped),
                "elapsed_ms": round((time.monotonic() - started) * 1000),
            },
            "ai": metrics,
            "issues": issues,
            "failure_points": points,
            "call_graph": {
                "nodes": [
                    {"id": s.key, "path": s.path, "line": s.function.start, "function": s.function.name}
                    for s in graph.sites.values()
                ],
                "edges": [
                    {"from": edge.caller, "to": edge.target, "line": edge.event.line}
                    for edge in graph.edges
                ],
            },
        }
        log_event(
            "scan_finished",
            files=len(sources),
            issues=len(issues),
            **metrics,
            elapsed_ms=result["stats"]["elapsed_ms"],
        )
        progress("Analysis complete", 100)
        return result
