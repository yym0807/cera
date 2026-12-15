import json
import re
from typing import Any, Optional

import httpx
from openai import OpenAI

from backend.config import settings


def _strip_think_tags(text: str) -> str:
    """移除模型在 content 中輸出的 <think>...</think> 推理區塊。"""
    return re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()


def extract_json_object(raw_text: str) -> dict[str, Any]:
    """從模型回覆中安全萃取出 JSON 物件，容錯處理 Markdown code fence。"""
    cleaned = _strip_think_tags(raw_text)
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end != -1 and end > start:
            cleaned = cleaned[start : end + 1]
    return json.loads(cleaned)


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
        呼叫課程 LLM（非串流，Gateway 不支援 stream）。
        - Stage 1 工具調度：enable_thinking=False（預設關閉，回應快）
        - Stage 2 跨模態交叉判決：enable_thinking=True（開啟深度推理）
        """
        resolved_max_tokens = max_tokens or (2500 if enable_thinking else 1024)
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


if __name__ == "__main__":
    print(f"測試連線模型: {settings.LLM_MODEL} @ {settings.LLM_BASE_URL}")
    client = LLMClient()

    fast_reply = client.chat(
        messages=[
            {"role": "system", "content": "你是資安助理，請用繁體中文簡短回覆。"},
            {"role": "user", "content": "請用一句話確認你已上線，並說出你的任務是防釣魚鑑識。"},
        ],
        enable_thinking=False,
    )
    print("✅ [快速模式] 回應成功:\n", _strip_think_tags(fast_reply))

    think_reply = client.chat(
        messages=[
            {"role": "system", "content": "你是資安鑑識專家，僅輸出合法 JSON。"},
            {
                "role": "user",
                "content": '網域註冊 2 天、無組織欄位、畫面自稱中華郵政，請輸出 {"mismatch": true/false, "reason": "簡述"}',
            },
        ],
        enable_thinking=True,
    )
    print("✅ [深度推理模式] JSON 解析成功:\n", extract_json_object(think_reply))