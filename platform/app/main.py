"""The Platform API. Run it with:  uvicorn app.main:app --port 8000 --reload
Dashboard:        http://localhost:8000/
Interactive docs: http://localhost:8000/docs"""
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse

from . import db, pipeline
from .errors import PlatformError
from .schemas import ApprovalRequest, LogEvent

VERSION = "0.2.0"
DASHBOARD_FILE = Path(__file__).parent / "static" / "index.html"


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="AI SOC Analyst - Platform", version=VERSION, lifespan=lifespan)


# ---- errors always use the contract format: {"error": {"code": ..., "message": ...}} ----
def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message}})


@app.exception_handler(PlatformError)
async def platform_error_handler(request, exc: PlatformError):
    return _error(exc.status, exc.code, exc.message)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request, exc: RequestValidationError):
    first = exc.errors()[0]
    where = ".".join(str(p) for p in first["loc"] if p != "body")
    return _error(400, "invalid_input", f"{where}: {first['msg']}")


@app.exception_handler(Exception)
async def unexpected_error_handler(request, exc: Exception):
    return _error(500, "internal_error", "Something broke inside the Platform")


# ---- dashboard ----
@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(DASHBOARD_FILE)


# ---- endpoints (contract section 8) ----
@app.get("/health")
def health():
    return {"status": "ok", "module": "platform", "version": VERSION}


@app.post("/events")
def post_event(event: LogEvent):
    return pipeline.process_event(event)


@app.get("/alerts")
def get_alerts(limit: int = 100):
    return db.list_alerts(limit)


@app.get("/incidents")
def get_incidents(limit: int = 100):
    return db.list_incidents(limit)


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    return pipeline.get_incident_detail(incident_id)


@app.post("/incidents/{incident_id}/approval")
def post_approval(incident_id: str, req: ApprovalRequest):
    return pipeline.record_decision(incident_id, req)
