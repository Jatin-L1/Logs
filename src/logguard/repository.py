"""Bounded discovery and read-only acquisition of untrusted source."""

import gzip
import io
import json
import os
import re
import stat
import tarfile
import tempfile
import time
import tomllib
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

import httpx
from pathspec import GitIgnoreSpec

LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TSX",
    ".mts": "TypeScript",
    ".cts": "TypeScript",
    ".java": "Java",
}
EXCLUDED = set(
    ".git .hg .svn .venv venv node_modules vendor dist build target coverage "
    ".next .nuxt .output out __pycache__ .gradle .mypy_cache .ruff_cache".split()
)
MANIFESTS = {
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
}
GITHUB = re.compile(r"https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/?\Z")
MAX_FILE = 512 * 1024


class RepositoryError(Exception):
    pass


@dataclass(frozen=True)
class Source:
    path: str
    language: str
    content: bytes


def github_url(value):
    match = GITHUB.fullmatch(value)
    if not match or any(part in {".", "..", ".git"} for part in match.groups()):
        raise RepositoryError("Use an HTTPS GitHub repository URL with an owner and repository name.")
    return "https://github.com/" + "/".join(match.groups())


class BoundedArchive(io.RawIOBase):
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.pending = bytearray()
        self.read_bytes = 0
        self.deadline = time.monotonic() + 45

    def readable(self):
        return True

    def readinto(self, buffer):
        while not self.pending:
            if time.monotonic() > self.deadline:
                raise RepositoryError("GitHub download exceeded its time budget.")
            chunk = next(self.chunks, b"")
            if not chunk:
                return 0
            self.read_bytes += len(chunk)
            if self.read_bytes > 32_000_000:
                raise RepositoryError("GitHub archive exceeds the compressed download limit.")
            self.pending.extend(chunk)
        size = min(len(buffer), len(self.pending))
        buffer[:size] = self.pending[:size]
        del self.pending[:size]
        return size


class ExpandedArchive(io.RawIOBase):
    def __init__(self, compressed):
        self.compressed = compressed
        self.expanded = 0

    def readable(self):
        return True

    def readinto(self, buffer):
        size = self.compressed.readinto(buffer)
        self.expanded += size
        if self.expanded > 150_000_000:
            raise RepositoryError("GitHub archive exceeds the expanded download limit.")
        return size


def materialize(chunks, folder):
    with gzip.GzipFile(fileobj=io.BufferedReader(BoundedArchive(chunks))) as expanded:
        with tarfile.open(fileobj=io.BufferedReader(ExpandedArchive(expanded)), mode="r|") as archive:
            for index, entry in enumerate(archive):
                if index >= 100_000:
                    raise RepositoryError("GitHub archive has too many entries.")
                parts = PurePosixPath(entry.name).parts
                if (
                    len(parts) < 2
                    or len(parts) > 40
                    or any(
                        part in {"/", "..", "."} or len(part) > 255 or any(ord(c) < 32 for c in part)
                        for part in parts
                    )
                    or EXCLUDED.intersection(parts[1:-1])
                ):
                    continue
                if not entry.isfile() or entry.size > MAX_FILE:
                    continue
                path = folder.joinpath(*parts[1:])
                if (
                    path.name not in MANIFESTS | {".gitignore", ".logguardignore"}
                    and path.suffix not in LANGUAGES
                ):
                    continue
                file = archive.extractfile(entry)
                if file is not None:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    with file, path.open("xb") as stream:
                        stream.write(file.read())


def fetch_github(url, folder):
    slug = url.removeprefix("https://github.com/").removesuffix(".git")
    archive_url = f"https://codeload.github.com/{slug}/tar.gz/HEAD"
    with httpx.Client(timeout=httpx.Timeout(12, connect=5), follow_redirects=False) as client:
        for attempt in range(2):
            try:
                with client.stream("GET", archive_url, headers={"Accept-Encoding": "identity"}) as response:
                    response.raise_for_status()
                    materialize(response.iter_bytes(chunk_size=65536), folder)
                return
            except httpx.HTTPStatusError as exc:
                retryable = exc.response.status_code in {429, 500, 502, 503, 504}
                if not retryable or attempt:
                    raise RepositoryError(
                        "GitHub download failed. Check repository visibility and access."
                    ) from None
            except httpx.ConnectError:
                if attempt:
                    raise RepositoryError("GitHub could not be reached.") from None
            except (httpx.TimeoutException, httpx.TransportError):
                raise RepositoryError("GitHub download was interrupted or timed out.") from None
            except (tarfile.TarError, OSError, EOFError):
                raise RepositoryError(
                    "GitHub returned an unreadable or unsupported source archive."
                ) from None
            time.sleep(0.4)


@contextmanager
def repository(value, *, allow_remote=True):
    if "://" not in value:
        path = Path(value).expanduser().resolve()
        if not path.is_dir():
            raise RepositoryError("The local repository directory does not exist.")
        yield path, False
        return
    if not allow_remote:
        raise RepositoryError("Fix and rollback require a local checkout.")
    url = github_url(value)
    with tempfile.TemporaryDirectory(prefix="logguard-source-") as folder:
        root = Path(folder)
        fetch_github(url, root)
        yield root, True


def read_limited(path, limit=MAX_FILE):
    # Final-component symlinks and special files are rejected before a blocking read.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        data = stream.read(limit + 1)
        if len(data) > limit or b"\x00" in data:
            return None
        data.decode("utf-8")
        return data


def dependencies(name, data):
    try:
        if name == "package.json":
            parsed = json.loads(data)
            return {
                str(key)
                for section in ("dependencies", "devDependencies", "peerDependencies")
                for key in parsed.get(section, {})
            }
        if name == "pyproject.toml":
            parsed = tomllib.loads(data.decode())
            listed = parsed.get("project", {}).get("dependencies", [])
            return {entry.group() for item in listed if (entry := re.match(r"[\w.-]+", str(item)))}
        if name == "requirements.txt":
            return {
                entry.group()
                for line in data.decode().splitlines()
                if (entry := re.match(r"[\w.-]+", line.strip()))
            }
        if name == "pom.xml":
            if b"<!DOCTYPE" in data.upper():
                return set()
            root = ElementTree.fromstring(data)
            return {
                f"{d.findtext('{*}groupId', '')}:{d.findtext('{*}artifactId', '')}"
                for d in root.findall(".//{*}dependencies/{*}dependency")
            }
        return set(re.findall(rb"[\x27\x22]([\w.-]+:[\w.-]+):[^\x27\x22]+[\x27\x22]", data))
    except (ValueError, TypeError, AttributeError, ElementTree.ParseError, RecursionError):
        return set()


def discover(root, max_files=5000, max_bytes=80_000_000, *, include_tests=False):
    sources, manifests = [], {}
    skipped = Counter()
    visited = loaded = 0
    try:
        scope = read_limited(root / ".logguardignore", 128_000)
    except FileNotFoundError:
        scope = b""
    except (OSError, UnicodeError):
        raise RepositoryError("Could not read .logguardignore.") from None
    if scope is None:
        raise RepositoryError(".logguardignore must be a regular UTF-8 file of at most 128 KB.")
    try:
        scope_rules = GitIgnoreSpec.from_lines(scope.decode().splitlines())
    except ValueError:
        raise RepositoryError("Invalid pattern in .logguardignore.") from None
    stack = [(root, ())]
    while stack:
        directory, inherited = stack.pop()
        try:
            relative_dir = directory.relative_to(root).as_posix()
            ignore = read_limited(directory / ".gitignore", 128_000)
            if ignore:
                inherited = (
                    *inherited,
                    (relative_dir, GitIgnoreSpec.from_lines(ignore.decode().splitlines())),
                )
        except (OSError, ValueError):
            pass
        if directory.is_symlink():
            continue
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            skipped["unreadable_directory"] += 1
            continue
        for path in entries:
            visited += 1
            if visited > 200_000 or len(sources) >= max_files or loaded >= max_bytes:
                skipped["repository_limit_reached"] += 1
                return sources, manifests, skipped
            if path.is_symlink() or path.name in EXCLUDED:
                continue
            is_dir = path.is_dir()
            relative = path.relative_to(root).as_posix()
            if not relative.isprintable():
                skipped["unsupported_path"] += 1
                continue
            if scope_rules.match_file(relative + ("/" if is_dir else "")):
                skipped["scope_excluded"] += 1
                continue
            ignored = False
            for prefix, spec in inherited:
                local = relative if prefix == "." else relative[len(prefix) + 1 :]
                result = spec.check_file(local + ("/" if is_dir else ""))
                if result.include is not None:
                    ignored = result.include
            if ignored:
                continue
            if not include_tests and (
                (is_dir and path.name in {"test", "tests", "__tests__", ".pytest_cache"})
                or re.search(r"(^test_|_test\.py$|\.(?:test|spec)\.[cm]?[jt]sx?$|Test\.java$)", path.name)
            ):
                skipped["test_source"] += 1
                continue
            if is_dir:
                stack.append((path, inherited))
                continue
            language = LANGUAGES.get(path.suffix)
            if not language and path.name not in MANIFESTS:
                continue
            if language and (
                path.name.endswith((".min.js", ".bundle.js", ".generated.ts", ".d.ts"))
                or path.name.startswith(".")
            ):
                skipped["generated"] += 1
                continue
            try:
                data = read_limited(path)
            except (OSError, UnicodeError):
                data = None
            if data is None:
                skipped["binary_oversize_or_unreadable"] += 1
                continue
            if loaded + len(data) > max_bytes:
                skipped["repository_limit_reached"] += 1
                return sources, manifests, skipped
            loaded += len(data)
            if language:
                if re.search(rb"(?:@generated|DO NOT EDIT|automatically generated)", data[:500], re.I):
                    skipped["generated"] += 1
                    continue
                sources.append(Source(relative, language, data))
            else:
                found = dependencies(path.name, data)
                manifests[relative] = sorted(
                    v.decode() if isinstance(v, bytes) else v
                    for v in found
                    if re.fullmatch(
                        rb"[\w@./:-]{1,100}" if isinstance(v, bytes) else r"[\w@./:-]{1,100}", v
                    )
                )
    return sources, manifests, skipped
