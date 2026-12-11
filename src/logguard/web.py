"""Single-instance dashboard API with bounded background work and explicit approvals."""

import hashlib
import hmac
import logging
import os
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .engine import ScanOptions, scan
from .patches import apply, rollback
from .reports import render
from .repository import RepositoryError, github_url

STATIC = Path(__file__).parent / "static"
JOB_LIMIT = 16
JOB_TTL = 3600


class ScanInput(BaseModel):
    repository: str = Field(min_length=1, max_length=1024)
    ai: bool = False


class Approval(BaseModel):
    approved: list[str] = Field(min_length=1, max_length=100)


class Restore(BaseModel):
    transaction: str = Field(pattern=r"^[0-9a-f]{32}$")


@dataclass
class Job:
    owner: str
    target: str
    local: bool
    created: float = field(default_factory=time.monotonic)
    stage: str = "Queued"
    progress: int = 0
    state: str = "queued"
    report: dict | None = None
    error: str = ""
    transactions: set[str] = field(default_factory=set)
    edit_lock: Lock = field(default_factory=Lock)


def create_app(root: Path, allow_fixes=False):
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("The dashboard root must be a directory.")
    configured_demo = os.getenv("LOGGUARD_DEMO", "examples/checkout")
    demo_path = (root / configured_demo).resolve()
    demo = configured_demo if demo_path.is_relative_to(root) and demo_path.is_dir() else None
    access_token = os.getenv("LOGGUARD_WEB_TOKEN", "")
    release_name = os.getenv("LOGGUARD_RELEASE_ARCHIVE", "")
    release_archive = Path(release_name).resolve() if release_name else None
    if release_archive is not None and not release_archive.is_file():
        raise ValueError("The configured release archive does not exist.")
    secret = secrets.token_bytes(32)
    jobs, lock = {}, Lock()
    pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="logguard-scan")

    @asynccontextmanager
    async def lifespan(_app):
        yield
        pool.shutdown(wait=True, cancel_futures=True)

    app = FastAPI(title="LogGuard API", version="1.0.0", docs_url=None, redoc_url=None, lifespan=lifespan)
    hosts = ["127.0.0.1", "localhost", "0.0.0.0", "testserver"]
    hosts.extend(host.strip() for host in os.getenv("LOGGUARD_WEB_HOSTS", "").split(",") if host.strip())
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=hosts, www_redirect=False)
    app.mount("/assets", StaticFiles(directory=STATIC), name="assets")

    @app.middleware("http")
    async def protect(request, call_next):
        if access_token and not hmac.compare_digest(
            request.headers.get("authorization", "").encode(), ("Bearer " + access_token).encode()
        ):
            return PlainTextResponse("Authentication required.", 401)
        if request.method == "POST":
            length = request.headers.get("content-length", "")
            if not length.isdecimal() or len(length) > 5 or int(length) > 32768:
                return PlainTextResponse("Request body exceeds the dashboard limit.", 413)
            if request.headers.get("sec-fetch-site") == "cross-site":
                return PlainTextResponse("Cross-site requests are blocked.", 403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'"
        )
        return response

    def csrf(owner):
        return hmac.new(secret, owner.encode(), hashlib.sha256).hexdigest()

    def owner_for(request: Request, mutation=False):
        owner = request.cookies.get("logguard_session", "")
        if len(owner) != 48 or not owner.isascii() or not owner.isalnum():
            raise HTTPException(401, "Start a dashboard session first.")
        if mutation and not hmac.compare_digest(
            request.headers.get("x-logguard-csrf", "").encode(), csrf(owner).encode()
        ):
            raise HTTPException(403, "The dashboard session could not verify the request.")
        return owner

    def own_job(request, job_id, mutation=False):
        owner = owner_for(request, mutation)
        with lock:
            job = jobs.get(job_id)
            if job is None or job.owner != owner or time.monotonic() - job.created > JOB_TTL:
                raise HTTPException(404, "Scan was not found or expired.")
            return job

    def target_for(value):
        if "://" in value:
            return github_url(value), False
        path = (root / value).resolve()
        if not path.is_relative_to(root) or not path.is_dir():
            raise RepositoryError("Choose an existing directory under the configured repository root.")
        return str(path), True

    def execute(job, ai):
        def progress(stage, percent):
            with lock:
                job.stage, job.progress = stage, min(99, percent)

        with lock:
            job.state = "running"
        try:
            report = scan(job.target, ScanOptions("suggest", True, ai), progress)
            with lock:
                job.report, job.state, job.progress = report, "complete", 100
        except (RepositoryError, ValueError) as exc:
            with lock:
                job.state, job.error = "failed", str(exc)
        except Exception:
            logging.getLogger("logguard").error('{"event":"dashboard_scan_failed","reason":"internal"}')
            with lock:
                job.state, job.error = "failed", "Analysis could not complete. Review the server logs."

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    @app.get("/release", include_in_schema=False)
    def release():
        if release_archive is None:
            raise HTTPException(404, "A release archive is not configured.")
        return FileResponse(release_archive, filename="logguard-1.0.0.zip", media_type="application/zip")

    @app.get("/api/session")
    def session(request: Request):
        try:
            owner = owner_for(request)
        except HTTPException:
            owner = secrets.token_hex(24)
        response = JSONResponse(
            {
                "csrf": csrf(owner),
                "demo": demo,
                "fixes_enabled": allow_fixes,
                "release_available": release_archive is not None,
            }
        )
        response.set_cookie(
            "logguard_session",
            owner,
            httponly=True,
            samesite="strict",
            secure=request.url.scheme == "https",
            max_age=JOB_TTL,
        )
        return response

    @app.post("/api/jobs", status_code=202)
    def create_job(selection: ScanInput, request: Request):
        owner = owner_for(request, True)
        try:
            target, local = target_for(selection.repository.strip())
        except (RepositoryError, OSError, ValueError) as exc:
            detail = str(exc) if isinstance(exc, RepositoryError) else "Invalid repository path."
            raise HTTPException(400, detail) from None
        identifier = secrets.token_hex(16)
        with lock:
            now = time.monotonic()
            for key in list(jobs):
                if jobs[key].state in {"complete", "failed"} and now - jobs[key].created > JOB_TTL:
                    del jobs[key]
            active = [job for job in jobs.values() if job.state in {"queued", "running"}]
            if len(active) >= 4 or sum(job.owner == owner for job in active) >= 2:
                raise HTTPException(429, "The analysis queue is full. Retry once a scan has finished.")
            if len(jobs) >= JOB_LIMIT:
                oldest = next((key for key in jobs if jobs[key].state in {"complete", "failed"}), None)
                if oldest is not None:
                    del jobs[oldest]
            job = Job(owner, target, local)
            jobs[identifier] = job
        pool.submit(execute, job, selection.ai)
        return {"id": identifier}

    @app.get("/api/jobs/{job_id}")
    def status(job_id: str, request: Request):
        job = own_job(request, job_id)
        with lock:
            return {
                "state": job.state,
                "stage": job.stage,
                "progress": job.progress,
                "error": job.error,
                "fixes_enabled": allow_fixes and job.local,
                "report": job.report,
            }

    @app.get("/api/jobs/{job_id}/export/{output_format}")
    def export(job_id: str, output_format: str, request: Request):
        job = own_job(request, job_id)
        if job.report is None:
            raise HTTPException(409, "Scan results are still pending.")
        if output_format not in {"json", "markdown"}:
            raise HTTPException(400, "Choose json or markdown.")
        extension = "json" if output_format == "json" else "md"
        mime = "application/json" if extension == "json" else "text/markdown"
        return PlainTextResponse(
            render(job.report, output_format),
            media_type=mime,
            headers={"Content-Disposition": f'attachment; filename="logguard-report.{extension}"'},
        )

    @app.post("/api/jobs/{job_id}/apply")
    def apply_job(job_id: str, selection: Approval, request: Request):
        job = own_job(request, job_id, True)
        if not allow_fixes or not job.local:
            raise HTTPException(403, "Edits are disabled for this repository.")
        if job.report is None:
            raise HTTPException(409, "Scan results are still pending.")
        with job.edit_lock:
            try:
                current, local = target_for(job.target)
                if not local or current != job.target:
                    raise RepositoryError("Repository path changed since analysis.")
                result = apply(current, job.report["issues"], selection.approved)
                job.transactions.add(result["transaction"])
            except (RepositoryError, ValueError, OSError) as exc:
                message = str(exc) if isinstance(exc, RepositoryError) else "Patch could not be applied."
                raise HTTPException(409, message) from None
        return result

    @app.post("/api/jobs/{job_id}/rollback")
    def rollback_job(job_id: str, selection: Restore, request: Request):
        job = own_job(request, job_id, True)
        if not allow_fixes or not job.local:
            raise HTTPException(403, "Edits are disabled for this repository.")
        with job.edit_lock:
            if selection.transaction not in job.transactions:
                raise HTTPException(404, "Transaction is not associated with this scan.")
            try:
                current, local = target_for(job.target)
                if not local or current != job.target:
                    raise RepositoryError("Repository path changed since analysis.")
                return rollback(current, selection.transaction)
            except (RepositoryError, ValueError, OSError) as exc:
                message = (
                    str(exc) if isinstance(exc, RepositoryError) else "Patch could not be rolled back."
                )
                raise HTTPException(409, message) from None

    return app
