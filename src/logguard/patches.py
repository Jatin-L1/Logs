"""Approved append-only edits, durable rollback, and optimistic concurrency."""

import base64
import fcntl
import json
import logging
import os
import re
import stat
import tempfile
import uuid
from collections import defaultdict
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from .coverage import proposal
from .engine import log_event
from .graph import Site
from .repository import LANGUAGES, MAX_FILE, RepositoryError, Source
from .storage import digest, state_dir
from .syntax import analyze_source


class PatchError(RepositoryError):
    pass


@contextmanager
def directory_for(root, path):
    parts = PurePosixPath(path).parts
    if not parts or any(part in {"..", "/", "."} for part in parts):
        raise PatchError("Unsafe patch path.")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(root, flags)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        yield descriptor, parts[-1]
    finally:
        os.close(descriptor)


def read_checked(parent, name):
    descriptor = os.open(name, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or info.st_mode & (stat.S_ISUID | stat.S_ISGID)
            or info.st_size > MAX_FILE + 65536
        ):
            raise PatchError("Patch target is not a supported regular file.")
        data = stream.read(MAX_FILE + 65537)
        if len(data) > MAX_FILE + 65536:
            raise PatchError("Patch target exceeds the file limit.")
        return data, stat.S_IMODE(info.st_mode)


def replace(parent, name, expected, content, mode):
    temporary = ".logguard-" + uuid.uuid4().hex
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode, dir_fd=parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        current, actual_mode = read_checked(parent, name)
        if digest(current) != expected or actual_mode != mode:
            raise PatchError("A patch target changed during the transaction.")
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError:
            pass


def journal_write(folder, path, journal):
    descriptor, temporary = tempfile.mkstemp(dir=folder, prefix=".journal-")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(journal, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)


@contextmanager
def locked(root):
    folder = state_dir() / "transactions"
    folder.mkdir(mode=0o700, exist_ok=True)
    repo_key = digest(str(root).encode())
    path = folder / (repo_key + ".lock")
    with os.fdopen(os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600), "rb") as stream:
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise PatchError("Another LogGuard edit is in progress for this checkout.") from None
        yield folder, repo_key


def preflight(path, old, patches):
    language = LANGUAGES.get(PurePosixPath(path).suffix)
    if not language:
        raise PatchError("Unsupported patch target.")
    source = Source(path, language, old)
    module = analyze_source(language, old)
    if not module.valid:
        raise PatchError("The patch target no longer parses.")
    offsets = {patch["offset"]: patch["addition"] for patch in patches}
    if len(offsets) != len(patches):
        raise PatchError("Several approved changes target the same line. Select one.")
    eligible = set()
    reviewed_lines = {patch["line"] for patch in patches}
    for function in module.functions:
        site = Site("", path, language, function)
        for handler in function.handlers:
            if handler.first not in reviewed_lines:
                continue
            for level in ("warning", "error"):
                _, candidate = proposal(
                    source, module, site, handler, "exception handler", level, validate=False
                )
                if candidate and candidate["offset"] in offsets:
                    eligible.add((candidate["offset"], candidate["addition"]))
    if not offsets.items() <= eligible:
        raise PatchError("An approved edit is no longer a valid logging-only insertion.")
    new = old
    for offset, addition in sorted(offsets.items(), reverse=True):
        new = new[:offset] + addition.encode() + new[offset:]
    if not analyze_source(language, new).valid:
        raise PatchError("The combined patch did not pass syntax validation.")
    return new


def apply(root, issues, approved_ids):
    root = Path(root).resolve(strict=True)
    approved = set(approved_ids)
    indexed = {issue["id"]: issue["patch"] for issue in issues if issue["patch"]}
    if not approved or approved - indexed.keys():
        raise PatchError("Approve at least one current finding with a validated patch.")
    grouped = defaultdict(list)
    for issue_id in sorted(approved):
        patch = indexed[issue_id]
        grouped[patch["path"]].append(patch)
    with locked(root) as (folder, key):
        journal = {"repo": key, "state": "prepared", "files": []}
        replacements = {}
        for path, patches in sorted(grouped.items()):
            with directory_for(root, path) as (parent, name):
                old, mode = read_checked(parent, name)
            before = digest(old)
            if any(patch["expected_sha256"] != before for patch in patches):
                raise PatchError("Source changed since analysis. Scan again before applying.")
            new = preflight(path, old, patches)
            replacements[path] = new
            journal["files"].append(
                {
                    "path": path,
                    "before": before,
                    "after": digest(new),
                    "mode": mode,
                    "original": base64.b64encode(old).decode(),
                }
            )
        transaction = uuid.uuid4().hex
        manifest = folder / (transaction + ".json")
        journal_write(folder, manifest, journal)
        try:
            for entry in journal["files"]:
                with directory_for(root, entry["path"]) as (parent, name):
                    replace(parent, name, entry["before"], replacements[entry["path"]], entry["mode"])
            journal["state"] = "applied"
            journal_write(folder, manifest, journal)
        except (OSError, PatchError):
            try:
                restore(root, journal)
                journal["state"] = "rolled_back"
                journal_write(folder, manifest, journal)
            except (OSError, PatchError):
                logging.getLogger("logguard").error(
                    '{"event":"patch_recovery_required","transaction":"%s"}', transaction
                )
                raise PatchError(
                    f"Edit interrupted. Recovery journal {transaction} is available."
                ) from None
            logging.getLogger("logguard").warning(
                '{"event":"patch_interrupted_and_restored","transaction":"%s"}', transaction
            )
            raise PatchError("Edit interrupted. Original source restored.") from None
    log_event("patch_applied", files=len(grouped), issues=len(approved), transaction=transaction)
    return {"transaction": transaction, "files": sorted(grouped), "approved": sorted(approved)}


def restore(root, journal):
    pending = []
    for entry in journal["files"]:
        with directory_for(root, entry["path"]) as (parent, name):
            current, mode = read_checked(parent, name)
        checksum = digest(current)
        if checksum == entry["before"] and mode == entry["mode"]:
            continue
        if checksum != entry["after"] or mode != entry["mode"]:
            raise PatchError(
                "Rollback would overwrite subsequent changes. Restore manually from the journal."
            )
        original = base64.b64decode(entry["original"], validate=True)
        if digest(original) != entry["before"]:
            raise PatchError("Rollback journal integrity check failed.")
        pending.append((entry, original))
    for entry, original in pending:
        with directory_for(root, entry["path"]) as (parent, name):
            replace(parent, name, entry["after"], original, entry["mode"])


def rollback(root, transaction):
    if not re.fullmatch(r"[0-9a-f]{32}", transaction):
        raise PatchError("Invalid transaction ID.")
    root = Path(root).resolve(strict=True)
    with locked(root) as (folder, key):
        manifest = folder / (transaction + ".json")
        if manifest.is_symlink() or not manifest.is_file():
            raise PatchError("Rollback transaction was not found.")
        journal = json.loads(manifest.read_text())
        if journal["repo"] != key:
            raise PatchError("Transaction belongs to a different checkout.")
        if journal["state"] != "rolled_back":
            restore(root, journal)
            journal["state"] = "rolled_back"
            journal_write(folder, manifest, journal)
    log_event("patch_rolled_back", transaction=transaction)
    return {"transaction": transaction, "state": journal["state"]}
