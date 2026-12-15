from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.agent.orchestrator import orchestrator
from backend.schemas import AnalyzeRequest, ForensicReport

app = FastAPI(
    title="TrustLens Forensic API",
    version="0.2.0",
    description="結合 SSL 深度鑑識、RapidOCR 視覺辨識與雙階段跨模態推理之防釣魚／防詐 Agent 後端服務",
)

# 允許本機 Streamlit 與 Chrome 擴充功能跨域呼叫
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok", "service": "TrustLens", "version": "0.2.0"}


@app.post("/analyze", response_model=ForensicReport)
def analyze_url(req: AnalyzeRequest) -> ForensicReport:
    return orchestrator.analyze(req)