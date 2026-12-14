"""
FastAPI web service for the Auth Scheme Test Automation Service.

Endpoints:
  POST /api/drivers/load        — load a JAR and inspect it
  GET  /api/drivers             — list loaded drivers
  GET  /api/drivers/{id}        — get driver info + schemes
  GET  /api/drivers/{id}/schemes/{scheme}/template — get 1Password template
  POST /api/jobs                — create + queue a test job
  GET  /api/jobs/{id}           — get job status
  POST /api/jobs/{id}/run       — start/resume a queued job
  GET  /api/jobs/{id}/results   — get full results list
  GET  /api/jobs/{id}/export/excel — download Excel report
  GET  /api/jobs/{id}/export/csv   — download CSV report
  GET  /api/proxy               — get current proxy config
  POST /api/proxy               — set proxy config
  WS   /ws/{job_id}             — WebSocket for real-time progress
"""
from __future__ import annotations
import asyncio
import datetime
import json
import logging
import subprocess
import uuid
from pathlib import Path
from typing import Any

from fastapi import BackgroundTasks, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import op_mapping
from .credential_manager import CredentialManager, CredentialNotFoundError
from .jar_inspector import JarInspector
from .jdbc_tester import JdbcTester
from .models import (
    DriverInfo, JobStatus, ProxyConfig, SSLConfig, TestJob,
)
from .reporter import Reporter
from .test_generator import TestGenerator

logger = logging.getLogger(__name__)

app = FastAPI(
    title="Auth Scheme Test Automation",
    description="Automated JDBC auth scheme testing for CData drivers",
    version="1.0.0",
)

# No CORS middleware: the frontend is served from this same origin, and a wildcard
# CORS policy would let any web page read /api/op/fetch (1Password values).

# ------------------------------------------------------------------ #
# In-memory state (replace with Redis/DB for production)
# ------------------------------------------------------------------ #
_drivers: dict[str, DriverInfo] = {}
_jobs: dict[str, TestJob] = {}
_test_cases: dict[str, list] = {}     # job_id -> list[TestCase]
_proxy_config: ProxyConfig = ProxyConfig()
_ssl_config: SSLConfig = SSLConfig()
_ws_clients: dict[str, list[WebSocket]] = {}  # job_id -> [ws]

# Services
_inspector = JarInspector(config_dir="config")
_generator = TestGenerator()
_tester = JdbcTester()
_reporter = Reporter(results_dir="results")
_cred_manager = CredentialManager(
    vault=None,
    override_file=str(Path("config/credentials_override.json"))
)

# ------------------------------------------------------------------ #
# Pydantic request/response schemas
# ------------------------------------------------------------------ #

class LoadDriverRequest(BaseModel):
    jar_path: str
    driver_class: str
    jdbc_url_prefix: str
    test_connection_props: dict[str, str] | None = None

class CreateJobRequest(BaseModel):
    driver_id: str
    schemes: list[str] | None = None      # None = all schemes
    catalogs: list[str] | None = None
    schemas: list[str] | None = None
    # Flat {prop: value} for every scheme, or {"*": {...}, "<Scheme>": {...}}
    base_props: dict[str, Any] | None = None
    use_proxy: bool = False
    use_ssl: bool = False
    op_vault: str | None = None
    credentials_override: dict[str, dict[str, str]] | None = None  # scheme -> {prop: val}
    # scheme -> {"item": "<1Password item>", "section": "<optional section>"}. Mapped to driver
    # properties on the server, so 1Password values never travel to the browser.
    op_items: dict[str, dict[str, str]] | None = None

class ProxyConfigRequest(BaseModel):
    enabled: bool
    server: str = ""
    port: int = 8888
    user: str | None = None
    password: str | None = None

class SSLConfigRequest(BaseModel):
    enabled: bool
    server_cert: str | None = None
    client_cert: str | None = None
    client_cert_key: str | None = None

# ------------------------------------------------------------------ #
# Driver endpoints
# ------------------------------------------------------------------ #

@app.post("/api/drivers/load")
async def load_driver(req: LoadDriverRequest) -> dict:
    """Load a JDBC JAR and inspect it for auth schemes."""
    if not Path(req.jar_path).exists():
        raise HTTPException(400, f"JAR file not found: {req.jar_path}")

    driver_info = _inspector.inspect(
        jar_path=req.jar_path,
        driver_class=req.driver_class,
        jdbc_url_prefix=req.jdbc_url_prefix,
        test_connection_props=req.test_connection_props,
    )
    _drivers[driver_info.driver_id] = driver_info
    return {
        "driver_id": driver_info.driver_id,
        "driver_class": driver_info.driver_class,
        "jdbc_url_prefix": driver_info.jdbc_url_prefix,
        "supported_schemes": driver_info.supported_schemes,
        "property_count": len(driver_info.all_properties),
        "catalogs": driver_info.catalogs,
        "schemas": driver_info.schemas,
    }

@app.get("/api/drivers")
async def list_drivers() -> list[dict]:
    return [
        {
            "driver_id": d.driver_id,
            "driver_class": d.driver_class,
            "jdbc_url_prefix": d.jdbc_url_prefix,
            "supported_schemes": d.supported_schemes,
        }
        for d in _drivers.values()
    ]

@app.get("/api/drivers/{driver_id}")
async def get_driver(driver_id: str) -> dict:
    d = _get_driver(driver_id)
    return {
        "driver_id": d.driver_id,
        "driver_class": d.driver_class,
        "jdbc_url_prefix": d.jdbc_url_prefix,
        "supported_schemes": d.supported_schemes,
        "catalogs": d.catalogs,
        "schemas": d.schemas,
        "properties": [
            {
                "name": p.name,
                "required": p.required,
                "data_type": p.data_type,
                "description": p.description,
                "valid_values": p.valid_values,
                "applies_to_schemes": p.applies_to_schemes,
            }
            for p in d.all_properties
        ],
    }

@app.get("/api/drivers/{driver_id}/schemes/{scheme}/template")
async def get_op_template(driver_id: str, scheme: str) -> dict:
    """Get a 1Password item template JSON for a given auth scheme."""
    d = _get_driver(driver_id)
    req_props = _inspector.get_required_properties(d, scheme)
    template = _cred_manager.get_op_item_template(scheme, req_props)
    return {"template": template, "required_properties": req_props}

# ------------------------------------------------------------------ #
# Proxy / SSL configuration
# ------------------------------------------------------------------ #

@app.get("/api/proxy")
async def get_proxy() -> dict:
    return {"proxy": _proxy_config.__dict__, "ssl": _ssl_config.__dict__}

@app.post("/api/proxy")
async def set_proxy(req: ProxyConfigRequest) -> dict:
    global _proxy_config
    _proxy_config = ProxyConfig(**req.dict())
    return {"ok": True, "proxy": _proxy_config.__dict__}

@app.post("/api/ssl")
async def set_ssl(req: SSLConfigRequest) -> dict:
    global _ssl_config
    _ssl_config = SSLConfig(**req.dict())
    return {"ok": True, "ssl": _ssl_config.__dict__}

# ------------------------------------------------------------------ #
# Job endpoints
# ------------------------------------------------------------------ #

@app.post("/api/jobs")
async def create_job(req: CreateJobRequest, background: BackgroundTasks) -> dict:
    """Create a test job and generate all test cases."""
    d = _get_driver(req.driver_id)

    # Build proxy/ssl props if user opted in
    proxy_props: dict[str, str] = {}
    ssl_props: dict[str, str] = {}
    if req.use_proxy and _proxy_config.enabled:
        proxy_props = {
            "ProxyServer": _proxy_config.server,
            "ProxyPort": str(_proxy_config.port),
        }
        if _proxy_config.user:
            proxy_props["ProxyUser"] = _proxy_config.user
        if _proxy_config.password:
            proxy_props["ProxyPassword"] = _proxy_config.password

    if req.use_ssl and _ssl_config.enabled:
        if _ssl_config.server_cert:
            ssl_props["SSLServerCert"] = _ssl_config.server_cert

    # Gather credentials per scheme (kept separate so schemes never overwrite each other)
    creds_by_scheme: dict[str, dict[str, str]] = {}
    skip_reasons: dict[str, str] = {}
    schemes_to_test = req.schemes or d.supported_schemes
    driver_short_name = d.driver_class.split(".")[-1].replace("Driver", "")

    # Pre-fetch all scheme credentials in ONE op call so the per-scheme loop
    # below is entirely cache hits — eliminates multiple 1Password auth prompts.
    schemes_needing_op = [
        s for s in schemes_to_test
        if not (req.credentials_override and s in req.credentials_override)
        and s not in _cred_manager._overrides
    ]
    if schemes_needing_op:
        item_names = [f"CData-{driver_short_name}-{s}" for s in schemes_needing_op]
        _cred_manager.prefetch_batch(item_names)

    op_items = {k: v for k, v in (req.op_items or {}).items() if isinstance(v, dict) and v.get("item")}
    if op_items:
        try:
            fetched = await asyncio.get_running_loop().run_in_executor(
                None, lambda: op_mapping.fetch_items(sorted({v["item"] for v in op_items.values()})))
        except Exception as e:
            raise HTTPException(502, f"1Password CLI error: {str(e)[:300]}")
    driver_props = [p.name for p in d.all_properties]

    for scheme in schemes_to_test:
        if scheme in op_items:
            sel = op_items[scheme]
            m = op_mapping.map_for_scheme(fetched[sel["item"]], scheme, sel.get("section") or None,
                                          driver_props, _inspector.get_scheme_props(d, scheme))
            if m.error or m.ambiguous:
                skip_reasons[scheme] = m.error or ("Ambiguous 1Password values — choose a section: "
                                                   + "; ".join(f"{p}: {', '.join(c)}" for p, c in m.ambiguous.items()))
            creds_by_scheme[scheme] = dict(m.creds)
            if req.credentials_override and scheme in req.credentials_override:
                creds_by_scheme[scheme].update(req.credentials_override[scheme])
        elif req.credentials_override and scheme in req.credentials_override:
            creds_by_scheme[scheme] = dict(req.credentials_override[scheme])
        else:
            try:
                creds_by_scheme[scheme] = _cred_manager.get_credentials(driver_short_name, scheme)
            except CredentialNotFoundError as e:
                skip_reasons[scheme] = f"No credentials: {e}"

    base: dict[str, dict[str, str]] = {k: dict(v) for k, v in _inspector.get_scheme_defaults(d).items()}
    for k, v in (req.base_props or {}).items():
        if isinstance(v, dict):
            base.setdefault(k, {}).update({pk: str(pv) for pk, pv in v.items()})
        else:
            base.setdefault("*", {})[k] = str(v)

    cases = _generator.generate(
        driver_info=d,
        credentials_by_scheme=creds_by_scheme,
        base_props_by_scheme=base,
        scheme_names=schemes_to_test,
        catalogs=req.catalogs,
        schemas=req.schemas,
        proxy_props=proxy_props,
        ssl_props=ssl_props,
        skip_reasons=skip_reasons,
    )

    job_id = str(uuid.uuid4())[:12]
    job = TestJob(
        job_id=job_id,
        driver_id=req.driver_id,
        status=JobStatus.QUEUED,
        total_cases=len(cases),
        created_at=_now(),
    )
    _jobs[job_id] = job
    _test_cases[job_id] = cases

    summary = _generator.generate_summary(cases)
    return {
        "job_id": job_id,
        "status": "QUEUED",
        "total_cases": len(cases),
        "summary": summary,
    }

@app.post("/api/jobs/{job_id}/run")
async def run_job(job_id: str, background: BackgroundTasks) -> dict:
    """Start running a queued job in the background."""
    job = _get_job(job_id)
    if job.status not in (JobStatus.QUEUED,):
        raise HTTPException(400, f"Job is {job.status.value}, cannot start.")

    cases = _test_cases.get(job_id, [])
    d = _get_driver(job.driver_id)

    background.add_task(_run_job_bg, job, d, cases)
    return {"job_id": job_id, "status": "RUNNING"}

@app.get("/api/jobs/{job_id}")
async def get_job(job_id: str) -> dict:
    job = _get_job(job_id)
    return _job_to_dict(job)

@app.get("/api/jobs/{job_id}/results")
async def get_results(job_id: str) -> dict:
    job = _get_job(job_id)
    return {
        "job_id": job_id,
        "status": job.status.value,
        "results": [_result_to_dict(r) for r in job.results],
    }

@app.get("/api/jobs/{job_id}/export/excel")
async def export_excel(job_id: str):
    job = _get_job(job_id)
    if job.status != JobStatus.COMPLETED:
        raise HTTPException(400, "Job not yet completed.")
    path = _reporter.export_excel(job)
    return FileResponse(path, filename=Path(path).name, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

@app.get("/api/jobs/{job_id}/export/csv")
async def export_csv(job_id: str):
    job = _get_job(job_id)
    if job.status != JobStatus.COMPLETED:
        raise HTTPException(400, "Job not yet completed.")
    path = _reporter.export_csv(job)
    return FileResponse(path, filename=Path(path).name, media_type="text/csv")

@app.get("/api/jobs")
async def list_jobs() -> list[dict]:
    return [_job_to_dict(j) for j in _jobs.values()]

# ------------------------------------------------------------------ #
# WebSocket for real-time progress
# ------------------------------------------------------------------ #

@app.websocket("/ws/{job_id}")
async def ws_progress(websocket: WebSocket, job_id: str):
    await websocket.accept()
    _ws_clients.setdefault(job_id, []).append(websocket)
    try:
        # Send current state immediately
        if job_id in _jobs:
            await websocket.send_json(_job_to_dict(_jobs[job_id]))
        while True:
            await asyncio.sleep(0.5)
            if job_id in _jobs:
                job = _jobs[job_id]
                await websocket.send_json(_job_to_dict(job))
                if job.status == JobStatus.COMPLETED:
                    break
    except WebSocketDisconnect:
        pass
    finally:
        clients = _ws_clients.get(job_id, [])
        if websocket in clients:
            clients.remove(websocket)

# ------------------------------------------------------------------ #
# Background task
# ------------------------------------------------------------------ #

async def _run_job_bg(job: TestJob, driver_info: DriverInfo, cases: list) -> None:
    def notify(j: TestJob):
        pass  # WebSocket polling handles progress

    try:
        await _tester.run_job(job, driver_info, cases, progress_callback=notify)
    except Exception as e:
        job.status = JobStatus.FAILED
        job.error = str(e)
        logger.error(f"Job {job.job_id} failed: {e}", exc_info=True)

# ------------------------------------------------------------------ #
# 1Password fetch endpoint (browser "Load from 1Password" button)
# ------------------------------------------------------------------ #

@app.get("/api/op/fetch")
async def op_fetch(item: str) -> dict:
    """
    Describe a 1Password item: its sections and field LABELS — never values (security
    review 2026-12-14, finding 1). To use the item, pass it in POST /api/jobs as
    op_items={"<Scheme>": {"item": "...", "section": "..."}}; the server maps the values.
    """
    try:
        items = await asyncio.get_running_loop().run_in_executor(
            None, lambda: op_mapping.fetch_items([item]))
    except Exception as e:
        raise HTTPException(502, f"1Password CLI error: {str(e)[:300]}")
    by_label: dict[str, list] = {}
    for f in items[item]:
        by_label.setdefault(f.label, []).append(f)
    duplicates = {lbl: [x.section or op_mapping.NO_SECTION for x in fs]
                  for lbl, fs in by_label.items() if len({x.value for x in fs}) > 1}
    return {"item": item, "labels": sorted(by_label), "duplicate_labels": duplicates,
            "sections": op_mapping.describe_items(items)[item]}


# ------------------------------------------------------------------ #
# Serve frontend
# ------------------------------------------------------------------ #

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"

@app.get("/", response_class=HTMLResponse)
async def root():
    index = FRONTEND_DIR / "index.html"
    if index.exists():
        return HTMLResponse(index.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Auth Scheme Tester</h1><p>Frontend not found.</p>")

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

# ------------------------------------------------------------------ #
# Helpers
# ------------------------------------------------------------------ #

def _get_driver(driver_id: str) -> DriverInfo:
    if driver_id not in _drivers:
        raise HTTPException(404, f"Driver '{driver_id}' not found. Load it first.")
    return _drivers[driver_id]

def _get_job(job_id: str) -> TestJob:
    if job_id not in _jobs:
        raise HTTPException(404, f"Job '{job_id}' not found.")
    return _jobs[job_id]

def _job_to_dict(j: TestJob) -> dict:
    return {
        "job_id": j.job_id,
        "driver_id": j.driver_id,
        "status": j.status.value,
        "total_cases": j.total_cases,
        "completed_cases": j.completed_cases,
        "passed": j.passed,
        "failed": j.failed,
        "errors": j.errors,
        "inconclusive": j.inconclusive,
        "skipped": j.skipped,
        "driver_version": j.driver_version,
        "progress_pct": round(j.completed_cases / max(j.total_cases, 1) * 100, 1),
        "created_at": j.created_at,
        "started_at": j.started_at,
        "completed_at": j.completed_at,
        "error": j.error,
    }

def _result_to_dict(r) -> dict:
    return {
        "case_id": r.case_id,
        "label": r.label,
        "auth_scheme": r.auth_scheme,
        "catalog": r.catalog,
        "schema": r.schema,
        "mutation_type": r.mutation_type.value,
        "mutated_property": r.mutated_property,
        "expected_outcome": r.expected_outcome.value,
        "actual_connected": r.actual_connected,
        "test_status": r.test_status.value,
        "error_message": r.error_message,
        "reason": r.reason,
        "probe_query": r.probe_query,
        "duration_ms": r.duration_ms,
        "timestamp": r.timestamp,
    }

def _now() -> str:
    return datetime.datetime.utcnow().isoformat(timespec="seconds") + "Z"
