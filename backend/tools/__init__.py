import json
import time
import warnings
from typing import Any, Callable

import urllib3
from pydantic import BaseModel

from backend.config import settings
from backend.schemas import ToolTraceItem
from backend.tools.ct_logs import query_ct_logs
from backend.tools.domain_tracer import trace_domain
from backend.tools.form_scanner import scan_forms
from backend.tools.ssl_inspector import inspect_ssl
from backend.tools.visual_ocr import run_visual_ocr
from backend.tools.brand_verifier import (
    should_verify_brand,
    verify_brand_official_domain,
)

# 統一抑制鑑識工具刻意對異常憑證目標發起非驗證請求時的警告
warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)


def serialize_for_llm(result: BaseModel | dict[str, Any], max_chars: int | None = None) -> str:
    """將工具 Pydantic 輸出轉為精簡 JSON 字串並強制截斷，防止撐爆 LLM 上下文。"""
    limit = max_chars or settings.MAX_TOOL_OUTPUT_CHARS
    payload = result.model_dump() if isinstance(result, BaseModel) else result
    raw_json = json.dumps(payload, ensure_ascii=False)
    if len(raw_json) <= limit:
        return raw_json
    return raw_json[:limit] + f"... [已截斷，原始長度 {len(raw_json)} 字元]"


def execute_forensic_tool(
    stage: str,
    tool_name: str,
    func: Callable[..., BaseModel],
    summary_builder: Callable[[Any], str],
    *args: Any,
    **kwargs: Any,
) -> tuple[Any, ToolTraceItem]:
    """統一執行鑑識工具、計算耗時並產出標準 ToolTraceItem。"""
    t0 = time.perf_counter()
    res = func(*args, **kwargs)
    duration_ms = int((time.perf_counter() - t0) * 1000)

    err = getattr(res, "error", None)
    status = "error" if err else "success"
    trace = ToolTraceItem(
        stage=stage,  # type: ignore[arg-type]
        tool_name=tool_name,
        status=status,
        duration_ms=duration_ms,
        summary=summary_builder(res),
    )
    return res, trace


__all__ = [
    "inspect_ssl",
    "trace_domain",
    "query_ct_logs",
    "scan_forms",
    "run_visual_ocr",
    "serialize_for_llm",
    "execute_forensic_tool",
    "should_verify_brand",
    "verify_brand_official_domain",
]