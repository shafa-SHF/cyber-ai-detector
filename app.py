import csv
import io
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from analyzer import MODEL_NAME, analyze_log_text
from database import (
    get_incident,
    get_incident_metrics,
    init_db,
    list_incidents,
    save_incident,
    update_incident_status,
)

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR / "samples"
TEMPLATES_DIR = BASE_DIR / "templates"

SAMPLE_FILES = {
    "ssh_bruteforce": ("SSH Root Brute-Force + Dropper", "ssh_bruteforce.log"),
    "web_sqli": ("Nginx SQLi & Path Traversal", "web_sqli.log"),
    "safe_traffic": ("Normal Safe Server Traffic", "safe_traffic.log"),
    "prompt_injection": ("AI Evasion + SQLi Attack", "prompt_injection.log"),
}

ALLOWED_EXTENSIONS = {".log", ".txt"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB


class StatusUpdateRequest(BaseModel):
    status: Literal["Open", "Confirmed Threat", "False Positive"]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="CyberAI SOC Log Detector",
    description="AI-powered security log triage backed by regex pre-filtering, IP enrichment, SQLite audit history, and Gemini.",
    version="2.1.0",
    lifespan=lifespan,
)
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

init_db()


@app.get("/", response_class=HTMLResponse)
async def index(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={"model_name": MODEL_NAME},
    )


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "model": MODEL_NAME}


@app.get("/api/samples/{sample_key}")
async def get_sample(sample_key: str) -> dict[str, str]:
    if sample_key not in SAMPLE_FILES:
        raise HTTPException(status_code=404, detail="Sample log not found.")

    label, filename = SAMPLE_FILES[sample_key]
    sample_path = SAMPLES_DIR / filename
    if not sample_path.exists():
        raise HTTPException(status_code=404, detail=f"Sample file missing: {filename}")

    return {
        "key": sample_key,
        "label": label,
        "filename": filename,
        "content": sample_path.read_text(encoding="utf-8"),
    }


@app.post("/api/analyze")
async def analyze_endpoint(
    log_text: str = Form(default=""),
    source_name: str = Form(default=""),
    file: Optional[UploadFile] = File(default=None),
) -> dict:
    raw_logs = log_text
    resolved_source = source_name.strip() or "pasted_logs.log"

    if file is not None and file.filename:
        ext = Path(file.filename).suffix.lower()
        if ext not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=400,
                detail="Only .log and .txt files are supported.",
            )
        payload = await file.read()
        if len(payload) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=400,
                detail="Uploaded file exceeds the 2 MB limit.",
            )
        raw_logs = payload.decode("utf-8", errors="replace")
        resolved_source = Path(file.filename).name

    if not raw_logs or not raw_logs.strip():
        raise HTTPException(
            status_code=400,
            detail="Please paste server logs or upload a .log/.txt file to analyze.",
        )

    try:
        result = analyze_log_text(raw_logs)
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=502,
            detail=f"Threat analysis failed: {exc}",
        ) from exc

    saved = save_incident(resolved_source, result)
    result["incident_id"] = saved["id"]
    result["created_at"] = saved["created_at"]
    result["source_name"] = saved["source_name"]
    result["status"] = saved["status"]
    return result


@app.get("/api/history")
async def history_list() -> dict:
    return {
        "items": list_incidents(limit=10),
        "metrics": get_incident_metrics(),
    }


@app.get("/api/history/export.csv")
async def history_export_csv() -> Response:
    incidents = list_incidents(limit=None)
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "id",
            "created_at",
            "source_name",
            "risk_level",
            "mitre_attack",
            "attacker_ips",
            "prompt_injection_detected",
            "status",
        ]
    )
    for item in incidents:
        writer.writerow(
            [
                item["id"],
                item["created_at"],
                item["source_name"],
                item["risk_level"],
                item["mitre_attack"],
                "; ".join(item["attacker_ips"]),
                item["prompt_injection_detected"],
                item["status"],
            ]
        )

    return Response(
        content=buffer.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="soc_audit_log.csv"'
        },
    )


@app.get("/api/history/{incident_id}")
async def history_detail(incident_id: int) -> dict:
    record = get_incident(incident_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    return record


@app.patch("/api/history/{incident_id}/status")
async def history_update_status(
    incident_id: int,
    body: StatusUpdateRequest,
) -> dict:
    updated = update_incident_status(incident_id, body.status)
    if updated is None:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    updated["metrics"] = get_incident_metrics()
    return updated
