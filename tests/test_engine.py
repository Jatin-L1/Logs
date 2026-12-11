import gzip
import io
import json
import os
import tarfile
from textwrap import dedent

import pytest

from logguard.engine import ScanOptions, scan
from logguard.repository import RepositoryError, discover, github_url, materialize
from logguard.syntax import analyze_source


def put(root, name, source):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(source).lstrip())
    return path


def audit(root):
    return scan(str(root), ScanOptions("suggest", False, False))


def locate(report, rule, path):
    return [issue for issue in report["issues"] if issue["rule"] == rule and issue["path"] == path]


def test_checkout_cross_file_suppression_and_all_rules(checkout):
    report = audit(checkout)
    assert report["stats"]["files"] == 8
    assert report["stats"]["call_edges"] == 3
    assert report["coverage"]["covered"] == 4
    assert {"FastAPI", "Express"} <= set(report["architecture"]["frameworks"])
    assert locate(report, "duplicate-log", "python/api.py")[0]["line"] == 40
    assert locate(report, "sensitive-log", "python/api.py")[0]["severity"] == "high"
    assert locate(report, "wrong-level", "web/checkout.ts")[0]["line"] == 18
    assert not locate(report, "missing-log", "python/clients.py")
    assert (
        "python/clients.py:6"
        in locate(report, "silent-exception", "python/api.py")[0]["execution_flows"][0][0]
    )
    assert (
        "web/client.js:2"
        in locate(report, "silent-exception", "web/checkout.ts")[0]["execution_flows"][0][0]
    )
    assert locate(report, "silent-exception", "java/Repository.java")[0]["patch"]


def test_gitignore_nested_overrides_negation_tests_and_binary(tmp_path):
    put(tmp_path, ".gitignore", "*.cache.py\n!keep.cache.py\ndiscard/\n")
    put(tmp_path, "discard/back.py", "pass")
    put(tmp_path, "keep.cache.py", "pass")
    put(tmp_path, "ignore.cache.py", "pass")
    put(tmp_path, "src/.gitignore", "/ignored.py\n")
    put(tmp_path, "src/ignored.py", "pass")
    put(tmp_path, "src/src.py", "pass")
    put(tmp_path, "tests/test_example.py", "pass")
    put(tmp_path, "node_modules/foo.js", "console.log('ignored')")
    put(tmp_path, "gen.py", "# @generated\npass")
    (tmp_path / "binary.js").write_bytes(b"\x00\xff\x00")
    (tmp_path / "alias.py").symlink_to(tmp_path / "src/src.py")
    os.mkfifo(tmp_path / "named_pipe.py")
    files, _, skipped = discover(tmp_path)
    assert {source.path for source in files} == {"keep.cache.py", "src/src.py"}
    assert skipped["binary_oversize_or_unreadable"] == 2
    files, _, _ = discover(tmp_path, include_tests=True)
    assert any(source.path == "tests/test_example.py" for source in files)


def test_parse_failure_reports_and_zero_denominator(tmp_path):
    put(tmp_path, "good.py", "def healthy():\n    return 1")
    put(tmp_path, "bad.py", "def broken(:")
    report = audit(tmp_path)
    assert report["coverage"]["percent"] is None
    assert report["stats"]["skipped"]["parse_error"] == 1
    (tmp_path / "good.py").unlink()
    with pytest.raises(RepositoryError, match="could be parsed"):
        audit(tmp_path)


@pytest.mark.parametrize(
    "value",
    [
        "https://github.com.evil.org/owner/test",
        "http://github.com/owner/test",
        "https://name@github.com/owner/test",
        "https://github.com/a/b?ref=main",
        "https://github.com/a/../",
        "https://github.com:443/a/b",
        "file:///tmp/x",
    ],
)
def test_remote_allowlist(value):
    with pytest.raises(RepositoryError):
        github_url(value)


def test_archive_stream_only_extracts_supported_regular_files(tmp_path):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name in (
            "project/run.py",
            "project/.logguardignore",
            "project/../escape.py",
            "/a/b.py",
            "project/.git/config.py",
            "project/node_modules/lib.js",
            "project/media.png",
        ):
            content = b"print(12)"
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        link = tarfile.TarInfo("project/link.py")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        archive.addfile(link)
    zipped = gzip.compress(buffer.getvalue())
    materialize((zipped[i : i + 9] for i in range(0, len(zipped), 9)), tmp_path)
    assert {path.name for path in tmp_path.iterdir()} == {"run.py", ".logguardignore"}
    assert (tmp_path / "run.py").read_bytes() == b"print(12)"


def test_relevant_branch_log_and_low_context(tmp_path):
    put(
        tmp_path,
        "app.py",
        """
        import logging
        import httpx
        logger = logging.getLogger(__name__)
        def confirm(ready):
            try:
                httpx.post("https://example.invalid")
            except Exception:
                if ready:
                    logger.error("Payment submission failed during confirmation")
                return False
        def reserve(db):
            try:
                db.query("something")
            except Exception:
                logger.error("Something went wrong")
                return []
        def authorize(admin):
            if not admin:
                logger.warning("Admin role required by admin API")
                return 403
    """,
    )
    report = audit(tmp_path)
    assert locate(report, "silent-exception", "app.py")[0]["line"] == 7
    assert locate(report, "insufficient-context", "app.py")[0]["line"] == 15
    assert next(point for point in report["failure_points"] if point["function"] == "authorize")["covered"]


def test_multiple_callers_detached_promise_and_reraise(tmp_path):
    put(
        tmp_path,
        "client.js",
        """
        export default async function readRemote() {
          return await fetch("https://example.invalid");
        }
    """,
    )
    put(
        tmp_path,
        "api.ts",
        """
        import pino from "pino";
        import readRemote from "./client.js";
        const logger = pino();
        export async function safe() {
          try { return await readRemote(); }
          catch (error) { logger.error("Remote read failed at safe boundary"); return null; }
        }
        export function detached() {
          try { return readRemote(); }
          catch (error) { logger.error("Remote read failed at outer boundary"); return null; }
        }
    """,
    )
    report = audit(tmp_path)
    assert report["stats"]["call_edges"] == 2
    gap = locate(report, "missing-log", "client.js")[0]
    assert "without await" in gap["execution_flows"][0][-1]
    put(
        tmp_path,
        "wrapped.py",
        """
        import logging
        import httpx
        logger = logging.getLogger(__name__)
        def call():
            try:
                httpx.get("https://example.invalid")
            except Exception:
                logger.error("Remote endpoint failed in client adapter")
                raise
        def outer():
            try:
                call()
            except Exception:
                logger.error("Remote endpoint failed in application boundary")
                return None
    """,
    )
    report = audit(tmp_path)
    assert locate(report, "duplicate-log", "wrapped.py")
    assert not locate(report, "missing-log", "wrapped.py")


def test_java_declared_receiver_across_files(tmp_path):
    put(
        tmp_path,
        "Billing.java",
        """
        package shop;
        import java.util.logging.Logger;
        public class Billing {
          static final Logger log = Logger.getLogger("billing");
          void bill(Service service, java.sql.Connection db) {
            try { service.store(db); }
            catch (Exception e) { log.severe("Service transaction failed in billing"); }
          }
        }
    """,
    )
    put(
        tmp_path,
        "Service.java",
        """
        package shop;
        public class Service {
          void store(java.sql.Connection db) throws java.sql.SQLException { db.commit(); }
        }
    """,
    )
    report = audit(tmp_path)
    assert report["stats"]["call_edges"] == 1
    assert report["coverage"]["covered"] == 1


def test_scope_shadowing_and_retry_loop_never_auto_fixed(tmp_path):
    put(
        tmp_path,
        "app.py",
        """
        import logging
        logger = logging.getLogger(__name__)
        def submit(logger, db):
            try:
                db.query("update")
            except Exception:
                return None
        def retry(db):
            for index in range(3):
                try:
                    db.query("update")
                except Exception:
                    continue
    """,
    )
    issues = audit(tmp_path)["issues"]
    assert len(issues) == 2
    assert all(issue["patch"] is None for issue in issues)


def test_literal_masking_and_never_executes_repository(tmp_path):
    secret = "ghp_" + "x" * 36
    put(
        tmp_path,
        "app.py",
        f'''
        import logging
        import httpx
        logger = logging.getLogger(__name__)
        open("/tmp/logguard-should-never-exist", "w").write("executed")
        def run():
            try:
                httpx.get("https://example.invalid/{secret}")
            except Exception:
                return "{secret}"
        def log_secret():
            logger.error("token is {secret}")
    ''',
    )
    report = audit(tmp_path)
    assert secret not in json.dumps(report)
    assert not os.path.exists("/tmp/logguard-should-never-exist")
    assert locate(report, "sensitive-log", "app.py")
    assert locate(report, "silent-exception", "app.py")[0]["patch"]


def test_syntax_jsx_tsx_and_incremental_file_cache(checkout):
    syntax_examples = [
        ("JavaScript", b"const X = () => <i>ok</i>"),
        ("TSX", b"const X = (props: {name: string}) => <i>{props.name}</i>"),
        ("Java", b"record Item(int id) {}"),
    ]
    for language, source in syntax_examples:
        assert analyze_source(language, source).valid
    first = scan(str(checkout))
    second = scan(str(checkout))
    assert first["stats"]["cache_hits"] == 0
    assert second["stats"]["cache_hits"] == 8
    with (checkout / "python" / "jobs.py").open("a") as stream:
        stream.write("\n# cache invalidation\n")
    assert scan(str(checkout))["stats"]["cache_hits"] == 7


def test_large_scan_with_bounded_results(tmp_path):
    for index in range(220):
        put(tmp_path, f"pkg/task_{index}.py", f"def run_{index}(db):\n    return db.query('lookup')")
    report = scan(str(tmp_path), ScanOptions("audit", False, False, max_files=200, max_points=150))
    assert report["stats"]["files"] == 200
    assert report["coverage"]["total"] == 150
    assert report["stats"]["skipped"] == {"repository_limit_reached": 1, "failure_point_limit_reached": 1}


def test_inner_rethrow_log_covers_original_failure_in_outer_fallback(tmp_path):
    put(
        tmp_path,
        "app.py",
        """
        import logging
        import httpx
        logger = logging.getLogger(__name__)
        def adapter():
            try:
                return httpx.get("https://example.invalid")
            except Exception:
                logger.error("Upstream request failed during catalog load")
                raise
        def route():
            try:
                return adapter()
            except Exception:
                return None
    """,
    )
    report = audit(tmp_path)
    assert report["coverage"]["covered"] == 1
    assert report["issues"] == []


def test_scan_scope_keeps_demos_available_when_scanned_directly(tmp_path):
    put(tmp_path, ".logguardignore", "/examples/\n")
    put(tmp_path, "examples/demo.py", "def upload(db):\n    db.query('demo')")
    put(tmp_path, "service.py", "def upload(db):\n    db.query('service')")
    report = audit(tmp_path)
    assert report["stats"]["skipped"]["scope_excluded"] == 1
    assert {item["path"] for item in report["issues"]} == {"service.py"}
    assert audit(tmp_path / "examples")["issues"][0]["path"] == "demo.py"


def test_browser_ui_and_http_client_responses_do_not_report_io_gaps(tmp_path):
    put(
        tmp_path,
        "ui.js",
        """
        function render() {
            openFinding();
            setTimeout(refresh, 250);
        }
    """,
    )
    put(
        tmp_path,
        "routes.py",
        """
        from fastapi import HTTPException as ClientError
        from urllib.parse import urlsplit
        def endpoint(url):
            if not urlsplit(url).hostname:
                raise ClientError(status_code=400, detail="Invalid URL")
            raise ClientError(status_code=503, detail="Service unavailable")
    """,
    )
    issues = audit(tmp_path)["issues"]
    assert [(issue["path"], issue["line"]) for issue in issues] == [("routes.py", 6)]


def test_inline_stdlib_logger_covers_exception_boundary(tmp_path):
    put(
        tmp_path,
        "service.py",
        """
        import logging as logs
        def lookup(db):
            try:
                return db.query("records")
            except Exception:
                logs.getLogger(__name__).error("Database lookup failed at request boundary")
                return []
    """,
    )
    report = audit(tmp_path)
    assert report["coverage"]["covered"] == 1
    assert report["issues"] == []


def test_cache_degradation_is_logged_once_per_phase(tmp_path, caplog):
    from logguard.repository import Source
    from logguard.storage import SyntaxCache

    cache = SyntaxCache(True)
    cache.db.execute("DROP TABLE syntax")
    source = Source("service.py", "Python", b"def ready(): return True\n")
    try:
        assert cache.read(source).valid
        assert cache.read(source).valid
    finally:
        cache.close()
    assert [item.getMessage() for item in caplog.records] == [
        '{"event":"syntax_cache_degraded","phase":"read"}',
        '{"event":"syntax_cache_degraded","phase":"write"}',
    ]
