import json
import re
from typing import Any, Optional

import httpx
from openai import OpenAI

from backend.config import settings


def _strip_think_tags(text: str) -> str:
    """移除模型輸出的思考區塊，相容成對 <think>...</think> 與僅含結尾 </think> 的 Qwen3 模板。"""
    cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL)
    if "</think>" in cleaned:
        cleaned = cleaned.rsplit("</think>", 1)[-1]
    if "<think>" in cleaned:
        cleaned = cleaned.split("<think>", 1)[0]
    return cleaned.strip()


def extract_json_object(
    raw_text: str,
    preferred_keys: Optional[set[str]] = None,
) -> dict[str, Any]:
    """從模型回覆中精準萃取出合法 JSON 物件，避免多個大括號或思考殘留導致 Extra data。"""
    cleaned = _strip_think_tags(raw_text)
    if not cleaned:
        raise ValueError("模型回覆為空（深度推理可能已耗盡 max_tokens 額度）")

    decoder = json.JSONDecoder()
    candidates: list[dict[str, Any]] = []

    # 1. 優先解析 Markdown ```json ... ``` 區塊
    for match in re.finditer(r"```(?:json)?\s*(.*?)\s*```", cleaned, flags=re.DOTALL):
        block = match.group(1).strip()
        try:
            obj = json.loads(block)
            if isinstance(obj, dict):
                candidates.append(obj)
        except json.JSONDecodeError:
            pass

    # 2. 若無 code fence，使用 raw_decode 逐一抽出所有完整合法的 JSON dict
    if not candidates:
        idx = 0
        length = len(cleaned)
        while idx < length:
            brace_pos = cleaned.find("{", idx)
            if brace_pos == -1:
                break
            try:
                obj, end_pos = decoder.raw_decode(cleaned, brace_pos)
                if isinstance(obj, dict):
                    candidates.append(obj)
                    idx = end_pos
                    continue
            except json.JSONDecodeError:
                pass
            idx = brace_pos + 1

    if not candidates:
        preview = cleaned[:160].replace("\n", " ")
        raise ValueError(f"回覆中找不到合法 JSON 物件（內容前段：{preview}）")

    # 若指定預期欄位，從後往前挑出最符合結構的物件；否則取最後一個物件
    if preferred_keys:
        for cand in reversed(candidates):
            if preferred_keys.intersection(cand.keys()):
                return cand
    return candidates[-1]


class LLMClient:
    def __init__(self) -> None:
        if not settings.LLM_API_KEY:
            raise ValueError(
                "找不到 NMLAB_API_KEY，請確認專案根目錄的 .env 已填入你們這組的 API Key。"
            )
        self._http_client = httpx.Client(
            verify=settings.build_ssl_context(),
            timeout=httpx.Timeout(settings.LLM_TIMEOUT_SECONDS),
        )
        self._client = OpenAI(
            api_key=settings.LLM_API_KEY,
            base_url=settings.LLM_BASE_URL,
            http_client=self._http_client,
            max_retries=2,
        )

    def chat(
        self,
        messages: list[dict[str, Any]],
        enable_thinking: bool = False,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
    ) -> str:
        """
        呼叫課程 LLM（非串流）。
        - Stage 1 工具調度：enable_thinking=False（求快）
        - Stage 2 跨模態交叉判決：enable_thinking=True（預設給足 4096 tokens 防止截斷）
        """
        resolved_max_tokens = max_tokens or (4096 if enable_thinking else 1200)
        kwargs: dict[str, Any] = {
            "model": settings.LLM_MODEL,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": resolved_max_tokens,
            "extra_body": {
                "chat_template_kwargs": {"enable_thinking": enable_thinking}
            },
        }

        resp = self._client.chat.completions.create(**kwargs)
        content = resp.choices[0].message.content or ""
        return content.strip()