"""Conservative path-sensitive coverage and deterministic recommendations."""

from collections import defaultdict
from dataclasses import dataclass

from .storage import digest
from .syntax import LEVEL_VALUE, SECRET, analyze_source

RISK = {
    "database": ("high", 0.91),
    "transaction": ("high", 0.93),
    "external API": ("high", 0.91),
    "network": ("high", 0.87),
    "third-party service": ("high", 0.88),
    "authentication": ("medium", 0.82),
    "authorization denial": ("medium", 0.87),
    "file I/O": ("medium", 0.87),
    "background job": ("high", 0.84),
    "timeout": ("medium", 0.84),
    "retry": ("medium", 0.78),
    "asynchronous operation": ("medium", 0.68),
    "unexpected state": ("medium", 0.86),
    "resource cleanup": ("medium", 0.83),
    "critical business operation": ("high", 0.80),
    "exception handler": ("medium", 0.87),
}
EXPLANATIONS = {
    "missing-log": "No adequate error log was found on this statically visible failure path.",
    "silent-exception": "This handler can consume a failure and continue or return a fallback without recording it.",
    "insufficient-context": "The failure log contains no specific operation, outcome, or structured context.",
    "wrong-level": "The failure is logged below the level expected for this handler or operation.",
    "sensitive-log": "A log argument matches a sensitive field or credential pattern.",
    "duplicate-log": "The same path can emit redundant logs for the same failure.",
}
BENEFITS = {
    "missing-log": "Distinguish this failure from successful execution and locate its boundary.",
    "silent-exception": "Explain fallback behavior and reveal failures that never reach an outer handler.",
    "insufficient-context": "Identify the operation and outcome from a single event.",
    "wrong-level": "Keep actionable failures visible at the application's expected log threshold.",
    "sensitive-log": "Preserve diagnostic value while reducing exposure through log storage and forwarding.",
    "duplicate-log": "Avoid double-counting failures and reduce repeated events during incident triage.",
}


@dataclass
class Outcome:
    site: object
    event: object
    handler: object
    logs: list
    flow: list[str]
    swallowed: bool
    log_owner: object = None
    duplicates: tuple = ()
    uncertain: bool = False


def safe_label(value):
    return SECRET.sub("[redacted]", "".join(c for c in value if c.isprintable() or c in "\n\t"))


def active_handlers(site, event):
    by_key = {handler.key: handler for handler in site.function.handlers}
    for marker in reversed(event.route):
        if marker.startswith("try:"):
            handlers = [by_key[key] for key in marker[4:].split(",") if key in by_key]
            if handlers:
                yield handlers


def handler_logs(site, handler):
    marker = "catch:" + handler.key
    logs = []
    for event in site.function.events:
        if event.kind != "log" or marker not in event.route:
            continue
        # A log in a nested branch, nested try, or nested handler does not dominate the catch.
        if (
            event.route[-1] != marker
            or event.line < handler.first
            or (handler.first_exit and event.line > handler.first_exit)
        ):
            continue
        logs.append(event)
    return logs


def handler_matches(handler, origin):
    types = set(handler.types)
    named = {
        "database": {"SQLException", "DatabaseError", "OperationalError"},
        "transaction": {"SQLException", "DatabaseError", "OperationalError"},
        "file I/O": {"OSError", "IOError", "IOException"},
        "network": {"ConnectionError", "SocketException"},
        "external API": {"RequestException", "HTTPError", "HTTPException", "IOException"},
        "timeout": {"TimeoutError", "TimeoutException"},
        "authorization denial": {"PermissionError", "AccessDeniedException", "SecurityException"},
    }.get(origin.category, set())
    if origin.category == "resource cleanup" and str(origin.name).startswith("connection."):
        named = {"SQLException", "OSError"}
    return handler.broad or bool(types & named)


def failure_outcomes(
    graph, site, event, flow=(), seen=frozenset(), inherited=(), *, hops=6, budget=None, origin=None
):
    origin = origin or event
    if budget is None:
        budget = [24]
    budget[0] -= 1
    frame = f"{site.path}:{event.line} {site.function.name}"
    flow = [*flow, frame]
    if hops <= 0 or site.key in seen or budget[0] < 0:
        yield Outcome(site, event, None, [], flow, False, uncertain=True)
        return
    if event.kind in {"decision", "throw"}:
        explicit_logs = [
            log
            for log in site.function.events
            if log.kind == "log"
            and log.route == event.route
            and 0 <= event.line - log.line <= 4
            and (log.line, log.column) < (event.line, event.column)
        ]
        if explicit_logs:
            inherited = tuple((site, log) for log in explicit_logs if not log.sensitive)
    if event.kind == "decision":
        yield Outcome(site, event, None, explicit_logs, flow, False, site)
        return
    carried = inherited
    seen_handlers = False
    asynchronous = (
        site.language in {"JavaScript", "TypeScript", "TSX"}
        and event.name in {"fetch", "axios", "axios.get", "axios.post"}
        and not event.awaited
    )
    for handlers in () if asynchronous else active_handlers(site, event):
        for handler in handlers:
            seen_handlers = True
            matches = handler_matches(handler, origin)
            logs = handler_logs(site, handler)
            error_logs = tuple(
                (site, log) for log in logs if LEVEL_VALUE[log.level] >= 2 and not log.sensitive
            )
            duplicates = (
                (site, error_logs[0][1])
                if error_logs and any(LEVEL_VALUE[log.level] >= 2 for _, log in carried)
                else ()
            )
            handler_flow = [*flow, f"{site.path}:{handler.line} exception handler"]
            if not handler.reraises or handler.complex_exit:
                route_logs, log_owner = logs, site
                threshold = LEVEL_VALUE[qualifying_level(origin.category, True)]
                covered_here = any(
                    log.contextual and not log.sensitive and LEVEL_VALUE[log.level] >= threshold
                    for log in logs
                )
                covered_upstream = [
                    (owner, log)
                    for owner, log in carried
                    if log.contextual and LEVEL_VALUE[log.level] >= threshold
                ]
                if not covered_here and covered_upstream:
                    log_owner = covered_upstream[-1][0]
                    route_logs = [log for owner, log in covered_upstream if owner == log_owner]
                yield Outcome(
                    site,
                    event,
                    handler,
                    route_logs,
                    handler_flow,
                    True,
                    log_owner,
                    duplicates,
                    uncertain=not matches,
                )
            if handler.reraises or handler.complex_exit:
                if logs and matches:
                    carried = (*carried, *((site, log) for log in logs if not log.sensitive))
                if duplicates:
                    yield Outcome(site, event, handler, logs, handler_flow, False, site, duplicates)
            if matches and not (handler.reraises or handler.complex_exit):
                return
            if matches:
                break
    callers = graph.callers.get(site.key, ())
    if callers:
        for edge in callers:
            if site.function.asynchronous and not edge.event.awaited:
                yield Outcome(
                    site,
                    event,
                    None,
                    [],
                    [
                        *flow,
                        f"{graph.sites[edge.caller].path}:"
                        f"{edge.event.line} asynchronous call without await",
                    ],
                    False,
                    uncertain=True,
                )
                continue
            if budget[0] <= 0:
                yield Outcome(site, event, None, [], flow, False, uncertain=True)
                return
            yield from failure_outcomes(
                graph,
                graph.sites[edge.caller],
                edge.event,
                flow,
                seen | {site.key},
                carried,
                hops=hops - 1,
                budget=budget,
                origin=origin,
            )
    elif carried:
        log_site, _ = max(carried, key=lambda item: (item[1].contextual, LEVEL_VALUE[item[1].level]))
        yield Outcome(
            site, event, None, [log for owner, log in carried if owner == log_site], flow, False, log_site
        )
    else:
        yield Outcome(site, event, None, [], flow, False, uncertain=seen_handlers)


def get_logger(module, site, line):
    options = []
    for name, metadata in module.loggers.items():
        framework, scope, start = metadata.split("|")
        if module.imports.get(name) == "logging" and any(
            module.imports.get(candidate) != "logging" for candidate in module.loggers
        ):
            continue
        if name in site.function.writes or site.function.nested or SECRET.search(name):
            continue
        if scope == "module" and int(start) >= min(line, site.function.start):
            continue
        if scope != "module" and site.function.name.rpartition(".")[0] != scope:
            continue
        options.append((name, framework, scope))
    return sorted(options, key=lambda entry: (entry[0] == "logging", entry[0]))[0] if options else None


def diff_path(value):
    if all(character.isascii() and (character.isalnum() or character in "._/-") for character in value):
        return value
    escaped = []
    for byte in value.encode("utf-8"):
        if byte in (34, 92):
            escaped.append(chr(92) + chr(byte))
        elif 32 <= byte < 127:
            escaped.append(chr(byte))
        else:
            escaped.append(chr(92) + format(byte, "03o"))
    return '"' + "".join(escaped) + '"'


def proposal(source, module, site, handler, category, level, *, validate=True):
    logger = get_logger(module, site, handler.first if handler else site.function.start)
    name, framework, _ = logger or (
        "logger",
        "java" if site.language == "Java" else "python" if site.language == "Python" else "javascript",
        "",
    )
    label = "Operation" if handler or category == "exception handler" else category.capitalize()
    message = f"{label} failed; " + (
        "exception handled at this boundary"
        if handler and not handler.reraises
        else "exception reached this boundary"
    )
    method = (
        {"python": "warning", "jul": "warning"}.get(framework, "warn")
        if level == "warning"
        else ("severe" if framework == "jul" else "error")
    )
    statement = f'{name}.{method}("{message}")'
    if site.language != "Python":
        statement += ";"
    if not (
        logger
        and handler
        and handler.error_scope
        and handler.broad
        and not handler.complex_exit
        and not handler.repeated
        and len(source.content) < 128_000
    ):
        return statement, None
    lines = source.content.splitlines(keepends=True)
    line = lines[handler.first - 1]
    prefix = line[: handler.indent]
    if (
        handler.first <= handler.line
        or not prefix
        or prefix.strip()
        or not prefix.isascii()
        or line[handler.indent :].startswith(b"}")
    ):
        return statement, None
    indentation = prefix.decode("ascii")
    newline = "\r\n" if line.endswith(b"\r\n") else "\n"
    addition = indentation + statement + newline
    offset = sum(len(item) for item in lines[: handler.first - 1])
    raw = source.content
    improved = raw[:offset] + addition.encode() + raw[offset:]
    if validate and not analyze_source(site.language, improved).valid:
        return statement, None
    # Zero surrounding lines keep credentials, comments and local values out of exported diffs.
    diff = (
        f"--- {diff_path('a/' + source.path)}\n+++ {diff_path('b/' + source.path)}\n"
        f"@@ -{handler.first - 1},0 +{handler.first},1 @@\n+{addition}"
    )
    return statement, {
        "path": source.path,
        "offset": offset,
        "line": handler.first,
        "expected_sha256": digest(raw),
        "addition": addition,
        "diff": diff,
    }


def qualifying_level(category, swallowed):
    if category in {"authentication", "authorization denial", "resource cleanup"}:
        return "warning"
    return "error"


def assess(graph, sources, modules, *, max_points=12000):
    findings, occurrences = {}, []
    source_index = {source.path: source for source in sources}
    visited_catches = set()
    completed = 0
    truncated = False

    def emit(rule, origin, event, outcome, log=None):
        site = outcome.log_owner if log and outcome.log_owner else outcome.site
        handler = outcome.handler
        if log:
            line, column = log.line, log.column
        elif handler:
            line, column = handler.line, 0
        else:
            site, line, column = origin, event.line, event.column
        severity, confidence = RISK[event.category]
        if rule == "sensitive-log":
            severity, confidence = "high", 0.90
        if rule == "duplicate-log":
            severity, confidence = "low", 0.83
        if outcome.uncertain:
            confidence = round(confidence - 0.17, 2)
        level = qualifying_level(event.category, outcome.swallowed)
        source = source_index[site.path]
        fingerprint = digest(source.content)
        key = f"{site.path}:{line}:{column}:{rule}:{fingerprint}"
        issue_id = digest(key.encode())[:16]
        preview = log.preview if log else event.preview
        failure = safe_label(
            f"{event.category.capitalize()} may fail at {origin.function.name} ({event.name})."
        )
        if issue_id in findings:
            finding = findings[issue_id]
            flow = [safe_label(item) for item in outcome.flow]
            if flow not in finding["execution_flows"] and len(finding["execution_flows"]) < 6:
                finding["execution_flows"].append(flow)
            return
        statement, patch = proposal(
            source,
            modules[site.path],
            site,
            handler if rule == "silent-exception" else None,
            event.category,
            level,
        )
        if rule == "sensitive-log":
            level = log.level
            statement = f'{safe_label(log.name)}("Operation outcome recorded")'
            if site.language != "Python":
                statement += ";"
        if rule == "duplicate-log":
            statement = "Keep the existing event at the final handling boundary."
        has_code = rule != "duplicate-log"
        if handler and not log:
            preview = handler.preview
        original = safe_label(preview).rstrip()
        if rule == "missing-log" and getattr(event, "kind", "") in {"throw", "decision"}:
            indent = original[: len(original) - len(original.lstrip())]
            improved = indent + statement + "\n" + original
        elif rule == "missing-log" and has_code:
            indentation = " " * 4
            body = original.strip()
            if site.language == "Python":
                improved = f"try:\n{indentation}{body}\nexcept Exception:\n{indentation}{statement}\n{indentation}raise"
            elif site.language == "Java":
                improved = (
                    f"try {{\n{indentation}{body}\n}} catch (Exception failure) {{\n"
                    f"{indentation}{statement}\n{indentation}throw failure;\n}}"
                )
            else:
                improved = (
                    f"try {{\n{indentation}{body}\n}} catch (error) {{\n"
                    f"{indentation}{statement}\n{indentation}throw error;\n}}"
                )
        elif rule == "silent-exception":
            lines = original.splitlines()
            at = max(1, handler.first - handler.line)
            indent = " " * max(4, handler.indent)
            improved = "\n".join([*lines[:at], indent + statement, *lines[at:]])
        else:
            improved = statement
        findings[issue_id] = {
            "id": issue_id,
            "rule": rule,
            "severity": severity,
            "confidence": confidence,
            "path": site.path,
            "line": line,
            "column": column + 1,
            "language": site.language,
            "function": site.function.name,
            "category": event.category,
            "failure": failure,
            "reason": EXPLANATIONS[rule],
            "benefit": BENEFITS[rule],
            "level": level,
            "statement": statement,
            "original_code": original,
            "suggested_code": improved,
            "execution_flows": [[safe_label(i) for i in outcome.flow]],
            "patch": patch,
        }

    for site in graph.sites.values():
        logs_seen = defaultdict(list)
        for event in site.function.events:
            if event.kind != "log":
                continue
            pseudo = EventForAudit(event, "exception handler")
            outcome = Outcome(
                site, event, None, [], [f"{site.path}:{event.line} {site.function.name}"], False, site
            )
            if event.sensitive:
                emit("sensitive-log", site, pseudo, outcome, event)
            key = (tuple(event.route), event.signature, event.level)
            previous = logs_seen[key]
            if (
                previous
                and event.line - previous[-1] <= 6
                and any(marker.startswith("catch:") for marker in event.route)
                and LEVEL_VALUE[event.level] >= 2
            ):
                emit("duplicate-log", site, pseudo, outcome, event)
            previous.append(event.line)
        for event in site.function.events:
            if event.kind not in {"call", "throw", "decision"} or not event.category:
                continue
            if (site.key, event.line, event.column) in graph.options:
                continue  # Resolved calls are evaluated at the concrete failure origin.
            if completed >= max_points:
                truncated = True
                break
            completed += 1
            outcomes = list(failure_outcomes(graph, site, event))
            good = True
            for outcome in outcomes:
                if outcome.handler:
                    visited_catches.add((outcome.site.key, outcome.handler.key))
                if outcome.duplicates:
                    duplicate_site, duplicate_log = outcome.duplicates
                    duplicate = Outcome(
                        duplicate_site, event, None, [], outcome.flow, False, duplicate_site
                    )
                    emit("duplicate-log", site, event, duplicate, duplicate_log)
                level = LEVEL_VALUE[qualifying_level(event.category, outcome.swallowed)]
                safe_logs = [log for log in outcome.logs if not log.sensitive]
                adequate = [log for log in safe_logs if LEVEL_VALUE[log.level] >= level and log.contextual]
                if adequate:
                    continue
                good = False
                if safe_logs:
                    best = max(safe_logs, key=lambda log: LEVEL_VALUE[log.level])
                    rule = "wrong-level" if LEVEL_VALUE[best.level] < level else "insufficient-context"
                    emit(rule, site, event, outcome, best)
                elif outcome.handler and outcome.swallowed and not outcome.logs:
                    emit("silent-exception", site, event, outcome)
                else:
                    emit("missing-log", site, event, outcome)
            occurrences.append(
                {
                    "path": site.path,
                    "function": site.function.name,
                    "language": site.language,
                    "line": event.line,
                    "column": event.column + 1,
                    "category": event.category,
                    "operation": safe_label(event.name),
                    "covered": good,
                    "execution_flows": [
                        [safe_label(frame) for frame in result.flow] for result in outcomes[:6]
                    ],
                }
            )
    for site in graph.sites.values():
        for handler in site.function.handlers:
            if (site.key, handler.key) in visited_catches or handler.reraises or not handler.broad:
                continue
            logs = handler_logs(site, handler)
            if logs:
                continue
            if completed >= max_points:
                truncated = True
                break
            completed += 1
            event = EventForAudit(handler, "exception handler")
            outcome = Outcome(
                site, event, handler, [], [f"{site.path}:{handler.line} {site.function.name}"], True
            )
            emit("silent-exception", site, event, outcome)
            occurrences.append(
                {
                    "path": site.path,
                    "function": site.function.name,
                    "language": site.language,
                    "line": handler.line,
                    "column": 1,
                    "category": event.category,
                    "operation": event.name,
                    "covered": False,
                    "execution_flows": [outcome.flow],
                }
            )
    ordering = {"high": 0, "medium": 1, "low": 2}
    issues = sorted(
        findings.values(), key=lambda f: (ordering[f["severity"]], f["path"], f["line"], f["rule"])
    )
    return issues, occurrences, truncated


class EventForAudit:
    def __init__(self, node, category):
        self.line = node.line
        self.name = getattr(node, "name", "exception handler")
        self.preview = getattr(node, "preview", "")
        self.category = category
