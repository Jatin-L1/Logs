import json
import os
import subprocess
from pathlib import Path

import pytest

from logguard.engine import ScanOptions, scan
from logguard.patches import PatchError, apply, rollback


def suggestions(checkout):
    return scan(str(checkout), ScanOptions(mode="suggest", cache=False, ai=False))


def current_patches(report):
    return [issue for issue in report["issues"] if issue["patch"]]


def test_all_language_patches_round_trip(checkout):
    report = suggestions(checkout)
    approved = current_patches(report)
    assert {issue["language"] for issue in approved} == {"Python", "TypeScript", "Java"}
    before = {issue["path"]: (checkout / issue["path"]).read_bytes() for issue in approved}
    result = apply(checkout, report["issues"], [issue["id"] for issue in approved])
    for issue in approved:
        path = issue["path"]
        proposed = issue["patch"]
        offset = proposed["offset"]
        old = before[path]
        new = (checkout / path).read_bytes()
        assert new == old[:offset] + proposed["addition"].encode() + old[offset:]
        if issue["language"] == "Python":
            compile(new, path, "exec")
    after = suggestions(checkout)
    assert not current_patches(after)
    assert after["coverage"]["covered"] > report["coverage"]["covered"]
    assert rollback(checkout, result["transaction"])["state"] == "rolled_back"
    assert rollback(checkout, result["transaction"])["state"] == "rolled_back"
    assert all((checkout / path).read_bytes() == original for path, original in before.items())


def test_stale_snapshot_fails_without_partial_write(checkout):
    report = suggestions(checkout)
    approved = current_patches(report)
    changed = checkout / approved[-1]["path"]
    changed.write_bytes(changed.read_bytes() + b"\n")
    before = {issue["path"]: (checkout / issue["path"]).read_bytes() for issue in approved}
    with pytest.raises(PatchError, match="changed since analysis"):
        apply(checkout, report["issues"], [issue["id"] for issue in approved])
    assert all((checkout / path).read_bytes() == original for path, original in before.items())


def test_refuses_forged_issue_and_symlink(checkout, tmp_path):
    report = suggestions(checkout)
    issue = current_patches(report)[0]
    before = issue["patch"]["addition"]
    issue["patch"]["addition"] = "            throw new RuntimeException();\n"
    with pytest.raises(PatchError, match="logging-only"):
        apply(checkout, [issue], [issue["id"]])
    issue["patch"]["addition"] = before
    target = checkout / issue["path"]
    external = tmp_path / "external"
    external.write_bytes(target.read_bytes())
    target.unlink()
    target.symlink_to(external)
    with pytest.raises(OSError):
        apply(checkout, [issue], [issue["id"]])
    assert external.read_bytes() == target.read_bytes()


def test_rollback_conflict_and_transaction_checkout_binding(checkout, tmp_path):
    report = suggestions(checkout)
    issue = current_patches(report)[0]
    result = apply(checkout, report["issues"], [issue["id"]])
    target = checkout / issue["path"]
    target.write_bytes(target.read_bytes() + b"\n")
    after_user_edit = target.read_bytes()
    with pytest.raises(PatchError, match="subsequent changes"):
        rollback(checkout, result["transaction"])
    assert target.read_bytes() == after_user_edit
    with pytest.raises(PatchError, match="different checkout"):
        rollback(tmp_path, result["transaction"])


def test_cli_end_to_end_and_exit_codes(checkout):
    command = [os.sys.executable, "-m", "logguard.cli"]

    def execute(*args):
        return subprocess.run(command + list(args), text=True, capture_output=True, check=False)

    invalid = execute("scan", "/not/a/repo")
    assert invalid.returncode == 2
    audit = execute("scan", str(checkout), "--format", "json", "--fail-on", "high")
    assert audit.returncode == 3
    assert all(issue["patch"] is None for issue in json.loads(audit.stdout)["issues"])
    assert "LogGuard report" in execute("report", str(checkout)).stdout
    assert execute("fix", str(checkout)).returncode == 2
    result = execute("suggest", str(checkout), "--format", "json")
    issue = current_patches(json.loads(result.stdout))[0]
    original = (Path(checkout) / issue["path"]).read_bytes()
    fixed = execute("fix", str(checkout), "--approve", issue["id"])
    assert fixed.returncode == 0, fixed.stderr
    assert (checkout / issue["path"]).read_bytes() != original
    undo = execute("rollback", str(checkout), json.loads(fixed.stdout)["transaction"])
    assert undo.returncode == 0
    assert (checkout / issue["path"]).read_bytes() == original


def test_multi_file_write_failure_recovers_applied_files(checkout, monkeypatch):
    report = suggestions(checkout)
    approved = current_patches(report)
    before = {issue["path"]: (checkout / issue["path"]).read_bytes() for issue in approved}
    from logguard import patches

    original_replace = patches.replace
    calls = 0

    def interrupted(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated out-of-space failure")
        return original_replace(*args, **kwargs)

    monkeypatch.setattr(patches, "replace", interrupted)
    with pytest.raises(PatchError, match="Original source restored"):
        apply(checkout, report["issues"], [issue["id"] for issue in approved])
    assert calls >= 3
    assert all((checkout / path).read_bytes() == raw for path, raw in before.items())


def test_patch_preserves_local_fallback_behavior(tmp_path, caplog):
    script = tmp_path / "operation.py"
    script.write_text(
        "import logging\nlogger = logging.getLogger(__name__)\n"
        "def run(db):\n    try:\n        return db.query('lookup')\n"
        "    except Exception:\n        return []\n"
    )

    class Offline:
        def query(self, _query):
            raise RuntimeError("PII should never appear")

    class Online:
        def query(self, _query):
            return [123]

    def invoke():
        namespace = {"__name__": "trusted_test_fixture"}
        exec(compile(script.read_bytes(), script.name, "exec"), namespace)
        return namespace["run"](Offline()), namespace["run"](Online())

    originals = invoke()
    with caplog.at_level("ERROR"):
        assert not caplog.messages
        report = suggestions(tmp_path)
        issue = current_patches(report)[0]
        apply(tmp_path, report["issues"], [issue["id"]])
        assert invoke() == originals == ([], [123])
    assert caplog.messages == ["Operation failed; exception handled at this boundary"]
