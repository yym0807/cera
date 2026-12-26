import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from backend.agent.orchestrator import orchestrator
from backend.schemas import AnalyzeRequest, ForensicReport

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_DIR = PROJECT_ROOT / "mock_phishing_sites"
DASHBOARD_BASE_URL = "http://localhost:8501"

app = FastAPI(
    title="CERA Forensic API",
    version="0.3.0",
    description="結合 SSL 深度鑑識、RapidOCR 視覺辨識與雙階段跨模態推理之防釣魚／防詐 Agent 後端服務",
)

# 允許本機 Streamlit 與 Chrome 擴充功能跨域呼叫
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


class SnapshotSaveRequest(BaseModel):
    report: ForensicReport
    screenshot_base64: Optional[str] = None
    source_type: Literal["extension", "dashboard", "api"] = "extension"


class SnapshotSaveResponse(BaseModel):
    filename: str
    case_id: str
    dashboard_url: str


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "CERA", "version": "0.3.0"}


@app.post("/analyze", response_model=ForensicReport)
def analyze_url(req: AnalyzeRequest) -> ForensicReport:
    print(
        f"[CERA API] 收到 /analyze：{req.url} | "
        f"has_img={bool(req.screenshot_base64)} | has_html={bool(req.html_content)}",
        flush=True,
    )
    report = orchestrator.analyze(req)
    print(
        f"[CERA API] 完成 /analyze：{req.url} | "
        f"score={report.risk_score} | level={report.risk_level}",
        flush=True,
    )
    return report


@app.post("/snapshots", response_model=SnapshotSaveResponse)
def save_snapshot(req: SnapshotSaveRequest) -> SnapshotSaveResponse:
    """將擴充功能或 API 的分析結果與截圖存為離線快照，供 Streamlit 儀表板一鍵開啟。"""
    try:
        SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        host = (urlparse(req.report.url).hostname or "site").lower()
        slug = re.sub(r"[^a-z0-9._-]+", "_", host).strip("_")[:50] or "site"
        out_path = SNAPSHOT_DIR / f"{ts}_{slug}.json"

        payload = {
            "case_id": out_path.stem,
            "source_type": req.source_type,
            "saved_at_utc": datetime.now(timezone.utc).isoformat(),
            "screenshot_base64": req.screenshot_base64,
            "report": req.report.model_dump(),
        }
        out_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return SnapshotSaveResponse(
            filename=out_path.name,
            case_id=out_path.stem,
            dashboard_url=f"{DASHBOARD_BASE_URL}/?snapshot={out_path.name}",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"快照寫入失敗：{e}")