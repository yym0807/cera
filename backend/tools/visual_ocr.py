import base64
import io
from typing import Optional
from urllib.parse import urlparse

import numpy as np
from PIL import Image

from backend.schemas import OCRBox, VisualOCRResult
from backend.tools.ssrf_guard import check_url_ssrf, make_playwright_route_guard

_ocr_engine = None


def _get_ocr_engine():
    """延遲載入並快取 RapidOCR 實例，避免每次請求重複初始化模型。"""
    global _ocr_engine
    if _ocr_engine is not None:
        return _ocr_engine

    try:
        from rapidocr import RapidOCR
        _ocr_engine = RapidOCR()
        return _ocr_engine
    except ImportError:
        from rapidocr_onnxruntime import RapidOCR
        _ocr_engine = RapidOCR()
        return _ocr_engine


def _decode_base64_image(b64_str: str) -> np.ndarray:
    """將 Base64 圖片字串（含或不含 data:image 前綴）轉為 RGB numpy 陣列。"""
    cleaned = b64_str.strip()
    if "," in cleaned and cleaned.startswith("data:"):
        cleaned = cleaned.split(",", 1)[1]
    img_bytes = base64.b64decode(cleaned)
    pil_img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
    return np.array(pil_img)


def _capture_with_playwright(
    url: str, timeout_ms: int = 10000, allow_private: bool = False
) -> bytes:
    """選配備援：當前端未提供截圖時，透過含反 SSRF route 攔截的 Playwright 擷取網頁可視畫面。"""
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            context = browser.new_context(
                viewport={"width": 1280, "height": 800},
                ignore_https_errors=True,
                accept_downloads=False,
            )
            if not allow_private:
                context.route("**/*", make_playwright_route_guard(fail_closed_on_dns_error=True))
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            page.wait_for_timeout(1200)
            return page.screenshot(type="png", full_page=False)
        finally:
            browser.close()


def _normalize_ocr_outputs(raw_output) -> list[OCRBox]:
    """統一處理不同 RapidOCR 版本的回傳格式，轉為標準 OCRBox 清單。"""
    boxes: list[OCRBox] = []
    if raw_output is None:
        return boxes

    # rapidocr >= 2.0 物件格式 (具備 .boxes, .txts, .scores)
    if hasattr(raw_output, "txts") and hasattr(raw_output, "boxes"):
        txts = raw_output.txts or []
        raw_boxes = raw_output.boxes if raw_output.boxes is not None else []
        scores = raw_output.scores if getattr(raw_output, "scores", None) is not None else []
        for idx, text in enumerate(txts):
            if not text or not str(text).strip():
                continue
            conf = float(scores[idx]) if idx < len(scores) else 0.0
            pts = raw_boxes[idx].tolist() if idx < len(raw_boxes) and hasattr(raw_boxes[idx], "tolist") else (
                list(raw_boxes[idx]) if idx < len(raw_boxes) else []
            )
            boxes.append(
                OCRBox(
                    text=str(text).strip(),
                    confidence=round(conf, 4),
                    bbox=[[float(p[0]), float(p[1])] for p in pts],
                )
            )
        return boxes

    # rapidocr_onnxruntime 傳統 list 格式: [[bbox, text, score], ...]
    items = raw_output[0] if isinstance(raw_output, tuple) else raw_output
    if not items:
        return boxes

    for item in items:
        if not isinstance(item, (list, tuple)) or len(item) < 3:
            continue
        pts, text, score = item[0], item[1], item[2]
        if not text or not str(text).strip():
            continue
        boxes.append(
            OCRBox(
                text=str(text).strip(),
                confidence=round(float(score), 4),
                bbox=[[float(p[0]), float(p[1])] for p in pts],
            )
        )
    return boxes


def run_visual_ocr(
    url: str = "",
    screenshot_base64: Optional[str] = None,
    enable_playwright_fallback: bool = False,
    max_text_chars: int = 2000,
    allow_private: bool = False,
) -> VisualOCRResult:
    """
    手法 3：多媒體網頁截圖與 RapidOCR 文字辨識工具。
    優先辨識前端傳入的截圖 Base64；若未提供且啟用備援，則嘗試用 Playwright 截圖。
    """
    img_array: Optional[np.ndarray] = None
    source: str = "none"

    if screenshot_base64 and screenshot_base64.strip():
        try:
            img_array = _decode_base64_image(screenshot_base64)
            source = "extension_screenshot"
        except Exception as e:
            return VisualOCRResult(
                source="none",
                error=f"Base64 截圖解碼失敗: {e}",
            )
    elif enable_playwright_fallback and url:
        target = url.strip() if "://" in url.strip() else f"https://{url.strip()}"
        blocked, block_reason, _ = check_url_ssrf(target, allow_private=allow_private)
        if blocked:
            return VisualOCRResult(source="none", error=block_reason)
        try:
            png_bytes = _capture_with_playwright(target, allow_private=allow_private)
            pil_img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
            img_array = np.array(pil_img)
            source = "playwright_fallback"
        except Exception as e:
            return VisualOCRResult(
                source="none",
                error=f"Playwright 備援截圖失敗: {e}",
            )
    else:
        return VisualOCRResult(
            source="none",
            extracted_text="",
            detected_boxes=[],
            error=None,
        )

    try:
        engine = _get_ocr_engine()
        raw_result = engine(img_array)
        boxes = _normalize_ocr_outputs(raw_result)
        full_text = "\n".join(b.text for b in boxes)
        truncated_text = full_text[:max_text_chars]

        return VisualOCRResult(
            source=source,  # type: ignore[arg-type]
            extracted_text=truncated_text,
            detected_boxes=boxes,
            error=None,
        )
    except Exception as e:
        return VisualOCRResult(
            source=source,  # type: ignore[arg-type]
            error=f"RapidOCR 辨識執行失敗: {e}",
        )


if __name__ == "__main__":
    import json
    from PIL import ImageDraw

    # 在記憶體動態產生一張模擬釣魚圖片，測試 RapidOCR 端到端辨識與座標輸出
    canvas = Image.new("RGB", (640, 220), color=(255, 255, 255))
    draw = ImageDraw.Draw(canvas)
    draw.text((30, 40), "CHUNGHWA POST DELIVERY NOTICE", fill=(0, 0, 0))
    draw.text((30, 95), "Account Verification Required Within 24H", fill=(200, 0, 0))
    draw.text((30, 150), "Ref ID: TW-884920-EXPRESS", fill=(0, 0, 128))

    buf = io.BytesIO()
    canvas.save(buf, format="PNG")
    sample_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

    print("=" * 20, "測試：模擬圖片藏字 RapidOCR 辨識", "=" * 20)
    res = run_visual_ocr(screenshot_base64=sample_b64)
    print(json.dumps(res.model_dump(), indent=2, ensure_ascii=False))