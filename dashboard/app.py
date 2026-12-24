"""
CERA（Certificate & Evidence Reasoning Agent）鑑識儀表板 — Streamlit 前端介面
功能：內建靶機一鍵實測（本地 HTML ＋ Playwright 自動截圖快取）、即時網址審查（含無痕自動截圖）、
      離線快照重播與一鍵存檔、風險燈號（含 Stage 2 錯誤降級呈現）、品牌身分對撞卡、SSL 卡片、
      工具軌跡、OCR 紅框對照、證據鏈、JSON 匯出
啟動方式：streamlit run dashboard/app.py --server.headless true
"""

import base64
import html
import io
import ipaddress
import json
import re
import socket
import subprocess
import sys
import tempfile
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import streamlit as st

# 確保專案根目錄在 sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.agent.orchestrator import orchestrator
from backend.schemas import AnalyzeRequest, ForensicReport

MOCK_DIR = PROJECT_ROOT / "mock_phishing_sites"
MOCK_SCREENSHOT_DIR = MOCK_DIR / "screenshots"

# 內建 5 支高仿真靶機設定（對應 mock_phishing_sites/ 下的靜態 HTML）
MOCK_TARGETS: dict[str, dict] = {
    "01｜中華郵政包裹補繳詐騙（信用卡＋OTP＋跨域外傳）": {
        "file": "01_post_delivery_scam.html",
        "url": "https://post-tw-redelivery.top/pay",
        "title": "中華郵政 - 包裹異常補繳運費通知",
        "wait_ms": 800,
        "desc": "模擬仿冒中華郵政補繳 NT$23，索取身分證、信用卡、CVV 與 OTP，且表單跨域外傳至 post-tw-payment-gateway.xyz。",
    },
    "02｜國泰世華網銀登入釣魚（帳密竊取＋假鎖頭提示）": {
        "file": "02_bank_login_phish.html",
        "url": "https://cathaybk-secure-login.top/mybank",
        "title": "國泰世華銀行 - 網路銀行登入",
        "wait_ms": 800,
        "desc": "模擬仿冒國泰世華個人網銀，以假冒 256-bit SSL 標語誘導輸入身分證字號與網銀密碼。",
    },
    "03｜蝦皮 Dyson 一頁式購物詐騙（無 <form> JS 外傳）": {
        "file": "03_oneclick_shopping_scam.html",
        "url": "https://shopee-flash-deals.xyz/dyson",
        "title": "蝦皮限時特賣 - Dyson V15 吸塵器限量 $1,299",
        "wait_ms": 800,
        "desc": "模擬異常低價一頁式詐騙，刻意不使用 <form> 標籤包裹信用卡與 CVV 欄位，測 form_scanner 背景外傳規則。",
    },
    "04｜LINE 帳號異常登入（SVG 圖片藏字＋隱藏提示詞注入）": {
        "file": "04_image_text_evasion.html",
        "url": "https://line-security-center.xyz/verify",
        "title": "LINE 帳號安全中心 - 異常登入驗證",
        "wait_ms": 800,
        "desc": "使用 SVG 圖片藏字躲避傳統關鍵字審查，並埋藏隱藏英文提示詞注入指令，測試 OCR 與 Stage 2 防注入能力。",
    },
    "05｜PayPal 帳號驗證釣魚（三層子網域偽冒＋延遲跳轉表單）": {
        "file": "05_redirect_chain_phish.html",
        "url": "https://login.paypal.com.verify-account.xyz",
        "title": "PayPal - Verify Your Account",
        "wait_ms": 3600,
        "desc": "結合三層子網域視覺欺騙與 3 秒延遲跳轉表單，索取 PayPal 帳密、信用卡、CVV 與 SSN，跨域送往 paypal-account-verify.xyz。",
    },
}

# ── 頁面設定 ─────────────────────────────────────────────
st.set_page_config(
    page_title="CERA 鑑識儀表板",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── 自訂樣式（相容深淺色主題）─────────────────────────────
st.markdown(
    """
<style>
.risk-gauge-card {
    background: rgba(128, 128, 128, 0.06);
    border-radius: 12px;
    padding: 12px 12px 14px;
    text-align: center;
}
.gauge-svg       { width: 100%; max-width: 260px; height: auto; display: block; margin: 0 auto; }
.gauge-score     { font-size: 40px; font-weight: 800; line-height: 1.05; margin-top: -6px; }
.gauge-badge     { display: inline-block; padding: 4px 14px; border-radius: 999px; font-size: 14px; font-weight: 700; margin-top: 8px; }

.risk-error      { background:#e9ecef; color:#495057; padding:18px 20px; border-radius:12px; text-align:center; border:1px dashed #adb5bd; }
.risk-label      { font-size:14px; }
.risk-score      { font-size:44px; font-weight:bold; line-height:1.2; }
.risk-level-text { font-size:16px; font-weight:600; margin-top:4px; }

.ssl-table { width:100%; border-collapse:collapse; }
.ssl-table td { padding:6px 10px; font-size:14px; border-bottom:1px solid rgba(128,128,128,0.2); }
.ssl-table td:first-child { font-weight:600; opacity:0.78; white-space:nowrap; width:170px; }

.identity-box {
    border:1px solid rgba(128,128,128,0.25);
    border-radius:8px;
    padding:10px 14px;
    margin-top:6px;
}
.identity-label { font-size:12px; opacity:0.7; margin-bottom:4px; }
.identity-value { font-size:15px; font-weight:600; line-height:1.45; }
</style>
""",
    unsafe_allow_html=True,
)


# ── 輔助函式 ─────────────────────────────────────────────
# 四級制風險分級設定（僅作用於前端視覺呈現，相容後端 3 級 schemas）
RISK_TIERS: list[tuple[int, dict[str, str]]] = [
    (
        29,
        {
            "label": "安全",
            "icon": "🟢",
            "accent": "#16a34a",
            "badge_bg": "#198754",
            "badge_fg": "#ffffff",
            "border": "rgba(25, 135, 84, 0.45)",
        },
    ),
    (
        54,
        {
            "label": "輕微異常",
            "icon": "🟡",
            "accent": "#ca8a04",
            "badge_bg": "#eab308",
            "badge_fg": "#1f2937",
            "border": "rgba(234, 179, 8, 0.55)",
        },
    ),
    (
        74,
        {
            "label": "高度可疑",
            "icon": "🟠",
            "accent": "#ea580c",
            "badge_bg": "#ea580c",
            "badge_fg": "#ffffff",
            "border": "rgba(234, 88, 12, 0.50)",
        },
    ),
    (
        100,
        {
            "label": "極高風險",
            "icon": "🔴",
            "accent": "#dc3545",
            "badge_bg": "#dc3545",
            "badge_fg": "#ffffff",
            "border": "rgba(220, 53, 69, 0.50)",
        },
    ),
]


def _get_risk_tier(score: int) -> dict[str, str]:
    clamped = max(0, min(100, int(score)))
    for upper, info in RISK_TIERS:
        if clamped <= upper:
            return info
    return RISK_TIERS[-1][1]


def _arc_point(cx: float, cy: float, r: float, value: float) -> tuple[float, float]:
    angle_rad = math.radians(180.0 - (value / 100.0) * 180.0)
    return cx + r * math.cos(angle_rad), cy - r * math.sin(angle_rad)


def _render_risk_gauge_html(score: int) -> str:
    """繪製四級分段半圓形指針儀表（純 SVG，免額外套件，自動適配深淺色主題）。"""
    s = max(0, min(100, int(score)))
    tier = _get_risk_tier(s)
    cx, cy, r = 130.0, 128.0, 90.0

    # 四段色弧（預留 1.6 單位間隙讓分區界線清晰）
    segments = [
        (0.0, 29.2, "#198754"),
        (30.8, 54.2, "#eab308"),
        (55.8, 74.2, "#f97316"),
        (75.8, 100.0, "#dc3545"),
    ]
    arcs_svg = []
    for start, end, color in segments:
        x1, y1 = _arc_point(cx, cy, r, start)
        x2, y2 = _arc_point(cx, cy, r, end)
        arcs_svg.append(
            f'<path d="M {x1:.1f} {y1:.1f} A {r:.1f} {r:.1f} 0 0 1 {x2:.1f} {y2:.1f}" '
            f'fill="none" stroke="{color}" stroke-width="18" stroke-linecap="butt"/>'
        )

    # 刻度數字（對應 4 級切點：0 / 30 / 55 / 75 / 100）
    ticks_svg = []
    for tv in (0, 30, 55, 75, 100):
        tx, ty = _arc_point(cx, cy, 108.0, float(tv))
        if tv in (0, 100):
            ty += 4.0
        ticks_svg.append(
            f'<text x="{tx:.1f}" y="{ty:.1f}" text-anchor="middle" dominant-baseline="middle" '
            f'font-size="10.5" fill="currentColor" opacity="0.62">{tv}</text>'
        )

    # 指針多邊形與中心軸點
    angle_rad = math.radians(180.0 - (s / 100.0) * 180.0)
    tip_x = cx + 74.0 * math.cos(angle_rad)
    tip_y = cy - 74.0 * math.sin(angle_rad)
    perp_x = 4.5 * math.sin(angle_rad)
    perp_y = 4.5 * math.cos(angle_rad)
    needle_pts = (
        f"{cx - perp_x:.1f},{cy - perp_y:.1f} "
        f"{tip_x:.1f},{tip_y:.1f} "
        f"{cx + perp_x:.1f},{cy + perp_y:.1f}"
    )

    return "".join([
        f'<div class="risk-gauge-card" style="border:1px solid {tier["border"]}; border-top:4px solid {tier["accent"]};">',
        '<div style="font-size:12px; opacity:0.68; margin-bottom:2px;">風險評分（0–100）</div>',
        '<svg class="gauge-svg" viewBox="0 0 260 150" role="img" aria-label="風險評分儀表">',
        *arcs_svg,
        *ticks_svg,
        f'<polygon points="{needle_pts}" fill="currentColor"/>',
        '<circle cx="130" cy="128" r="7.5" fill="currentColor"/>',
        f'<circle cx="130" cy="128" r="3.5" fill="{tier["accent"]}"/>',
        '</svg>',
        f'<div class="gauge-score" style="color:{tier["accent"]};">{s}</div>',
        f'<div class="gauge-badge" style="background:{tier["badge_bg"]}; color:{tier["badge_fg"]};">'
        f'{tier["icon"]} {tier["label"]}</div>',
        '</div>',
    ])


def _sev_icon(sev: str) -> str:
    return {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵"}.get(sev, "⚪")


def _status_icon(status: str) -> str:
    return {"success": "✅", "error": "❌", "skipped": "⏭️"}.get(status, "❓")


def _bool_icon(val: bool) -> str:
    return "✅" if val else "❌"


def _escape_md_dollars(text: str) -> str:
    """跳脫 $ 符號，避免金額文字（如 NT$ 1,299）被 Streamlit 誤渲染為 LaTeX 數學公式。"""
    return text.replace("$", r"\$")


def _decode_b64_bytes(screenshot_b64: str) -> bytes:
    cleaned = screenshot_b64.strip()
    if "," in cleaned and cleaned.startswith("data:"):
        cleaned = cleaned.split(",", 1)[1]
    return base64.b64decode(cleaned)


def _extract_playwright_error(proc: subprocess.CompletedProcess) -> str:
    raw_err = (proc.stderr or proc.stdout or "Playwright 截圖失敗").strip()
    useful_lines = [
        line.strip()
        for line in raw_err.splitlines()
        if line.strip() and not line.strip().startswith("- [pid=")
    ]
    return " | ".join(useful_lines[-3:]) if useful_lines else raw_err[-200:]


def _is_safe_public_http_url(url: str) -> tuple[bool, str]:
    """反 SSRF 預檢：僅允許解析為公網 IP 的 http/https 網址啟動無頭瀏覽器截圖。"""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"不支援的協定（{parsed.scheme or '無'}），略過瀏覽器自動截圖"

    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "網址缺少有效主機名稱"
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        return False, "本機或內網主機受反 SSRF 保護，已略過瀏覽器截圖"

    try:
        addr_infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, "網域 DNS 解析失敗，無法載入畫面截圖"
    except Exception as e:
        return False, f"主機解析異常（{e}）"

    for info in addr_infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return False, f"目標解析至非公網位址（{ip_str}），反 SSRF 已攔截瀏覽器截圖"
        except ValueError:
            continue

    return True, ""


def _render_ocr_overlay(screenshot_b64: str, boxes: list) -> bytes:
    """在截圖上繪製 OCR 辨識紅框與紅底白字編號標籤（避開 Pillow 預設字型無法顯示中文的問題）。"""
    from PIL import Image, ImageDraw

    img = Image.open(io.BytesIO(_decode_b64_bytes(screenshot_b64))).convert("RGB")
    draw = ImageDraw.Draw(img)

    for idx, box in enumerate(boxes, 1):
        pts = box.bbox
        if len(pts) >= 4:
            flat = [(int(p[0]), int(p[1])) for p in pts]
            flat.append(flat[0])
            draw.line(flat, fill="#dc3545", width=3)

            tag = f"#{idx}"
            tx = max(0, flat[0][0])
            ty = max(0, flat[0][1] - 18)
            draw.rectangle([tx, ty, tx + 10 + 7 * len(tag), ty + 18], fill="#dc3545")
            draw.text((tx + 5, ty + 3), tag, fill="white")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _render_mock_html_to_png(
    html_path: Path, out_png: Path, wait_ms: int = 800
) -> tuple[bool, str]:
    """透過獨立子行程呼叫 Playwright 渲染本地靶機 HTML 為截圖，避免與 Streamlit asyncio 迴圈衝突。"""
    out_png.parent.mkdir(parents=True, exist_ok=True)
    file_uri = html_path.resolve().as_uri()
    script = (
        "import sys\n"
        "from playwright.sync_api import sync_playwright\n"
        "uri, out_path, wait_ms = sys.argv[1], sys.argv[2], int(sys.argv[3])\n"
        "with sync_playwright() as p:\n"
        "    browser = p.chromium.launch(\n"
        "        headless=True,\n"
        "        args=['--no-sandbox', '--disable-dev-shm-usage'],\n"
        "    )\n"
        "    page = browser.new_page(viewport={'width': 1100, 'height': 900})\n"
        "    page.goto(uri, wait_until='load', timeout=15000)\n"
        "    page.wait_for_timeout(wait_ms)\n"
        "    page.screenshot(path=out_path, full_page=True)\n"
        "    browser.close()\n"
    )
    try:
        proc = subprocess.run(
            [sys.executable, "-c", script, file_uri, str(out_png), str(wait_ms)],
            capture_output=True,
            text=True,
            timeout=35,
        )
        if proc.returncode == 0 and out_png.exists():
            return True, ""
        return False, _extract_playwright_error(proc)
    except Exception as e:
        return False, str(e)


def _capture_live_url_to_b64(
    url: str, wait_ms: int = 1800
) -> tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    is_safe, block_reason = _is_safe_public_http_url(url)
    if not is_safe:
        return None, None, None, block_reason

    script = (
        "import ipaddress, json, socket, sys\n"
        "from urllib.parse import urlparse\n"
        "from playwright.sync_api import sync_playwright\n"
        "url, out_png, out_meta, out_html, wait_ms = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])\n"
        "def _is_private_host(host):\n"
        "    h = (host or '').lower().rstrip('.')\n"
        "    if not h or h in ('localhost', 'localhost.localdomain') or h.endswith(('.localhost', '.local', '.internal')):\n"
        "        return True\n"
        "    try:\n"
        "        for info in socket.getaddrinfo(h, None):\n"
        "            ip = ipaddress.ip_address(info[4][0])\n"
        "            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:\n"
        "                ip = ip.ipv4_mapped\n"
        "            if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified:\n"
        "                return True\n"
        "    except Exception:\n"
        "        return False\n"
        "    return False\n"
        "def guard_route(route):\n"
        "    p = urlparse(route.request.url)\n"
        "    if p.scheme in ('data', 'blob'):\n"
        "        route.continue_()\n"
        "    elif p.scheme not in ('http', 'https') or _is_private_host(p.hostname):\n"
        "        route.abort()\n"
        "    else:\n"
        "        route.continue_()\n"
        "with sync_playwright() as p:\n"
        "    browser = p.chromium.launch(\n"
        "        headless=True,\n"
        "        args=['--no-sandbox', '--disable-dev-shm-usage'],\n"
        "    )\n"
        "    context = browser.new_context(\n"
        "        viewport={'width': 1280, 'height': 900},\n"
        "        ignore_https_errors=True,\n"
        "        accept_downloads=False,\n"
        "        user_agent=(\n"
        "            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '\n"
        "            'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'\n"
        "        ),\n"
        "    )\n"
        "    context.route('**/*', guard_route)\n"
        "    page = context.new_page()\n"
        "    try:\n"
        "        page.goto(url, wait_until='domcontentloaded', timeout=15000)\n"
        "    except Exception:\n"
        "        pass\n"
        "    page.wait_for_timeout(wait_ms)\n"
        "    INTERSTITIAL_KWS = ('verifying secure connection', 'establishing encrypted', 'checking your browser', 'just a moment', 'redirecting', 'please wait', '驗證中', '正在跳轉')\n"
        "    prev_url = page.url\n"
        "    saw_interstitial = False\n"
        "    for _ in range(5):\n"
        "        try:\n"
        "            body_snip = (page.inner_text('body') or '')[:500].lower()\n"
        "            title_snip = (page.title() or '').lower()\n"
        "            combined = f'{title_snip} {body_snip}'\n"
        "        except Exception:\n"
        "            page.wait_for_timeout(1200)\n"
        "            continue\n"
        "        matched_kw = any(kw in combined for kw in INTERSTITIAL_KWS)\n"
        "        if matched_kw:\n"
        "            saw_interstitial = True\n"
        "        if matched_kw or len(body_snip.strip()) < 40:\n"
        "            page.wait_for_timeout(1200)\n"
        "            if page.url != prev_url:\n"
        "                prev_url = page.url\n"
        "                page.wait_for_timeout(1000)\n"
        "        else:\n"
        "            break\n"
        "    title = (page.title() or '').strip()[:120]\n"
        "    rendered_html = page.evaluate('''() => {\n"
        "        const clone = document.documentElement.cloneNode(true);\n"
        "        clone.querySelectorAll('script, style, svg, noscript').forEach(el => el.remove());\n"
        "        return clone.outerHTML || '';\n"
        "    }''')[:300000]\n"
        "    if saw_interstitial:\n"
        "        rendered_html = '<meta name=\"cera-interstitial-bypassed\" content=\"true\">\\n' + rendered_html\n"
        "    page.screenshot(path=out_png, full_page=False)\n"
        "    with open(out_meta, 'w', encoding='utf-8') as f:\n"
        "        json.dump({'title': title, 'final_url': page.url}, f, ensure_ascii=False)\n"
        "    with open(out_html, 'w', encoding='utf-8') as f:\n"
        "        f.write(rendered_html)\n"
        "    context.close()\n"
        "    browser.close()\n"
    )
    try:
        with tempfile.TemporaryDirectory(prefix="cera_cap_") as tmpdir:
            out_png = Path(tmpdir) / "capture.png"
            out_meta = Path(tmpdir) / "meta.json"
            out_html = Path(tmpdir) / "rendered.html"
            proc = subprocess.run(
                [sys.executable, "-c", script, url, str(out_png), str(out_meta), str(out_html), str(wait_ms)],
                capture_output=True,
                text=True,
                timeout=45,
            )
            if proc.returncode == 0 and out_png.exists():
                b64 = base64.b64encode(out_png.read_bytes()).decode("ascii")
                detected_title: Optional[str] = None
                rendered_html: Optional[str] = None
                if out_meta.exists():
                    meta = json.loads(out_meta.read_text(encoding="utf-8"))
                    detected_title = meta.get("title") or None
                if out_html.exists():
                    rendered_html = out_html.read_text(encoding="utf-8") or None
                return b64, detected_title, rendered_html, None
            return None, None, None, _extract_playwright_error(proc)
    except subprocess.TimeoutExpired:
        return None, None, None, "網頁載入逾時（超過 45 秒），已略過自動截圖"
    except Exception as e:
        return None, None, None, str(e)


def _get_or_create_mock_screenshot(
    html_path: Path, wait_ms: int = 800, force_refresh: bool = False
) -> tuple[Optional[str], Optional[str]]:
    """優先讀取已快取的靶機截圖；若不存在則自動以 Playwright 渲染並存檔。"""
    cached_png = MOCK_SCREENSHOT_DIR / f"{html_path.stem}.png"
    if cached_png.exists() and not force_refresh:
        return base64.b64encode(cached_png.read_bytes()).decode("ascii"), None

    ok, err = _render_mock_html_to_png(html_path, cached_png, wait_ms=wait_ms)
    if ok:
        return base64.b64encode(cached_png.read_bytes()).decode("ascii"), None
    return None, err


def _list_saved_snapshots() -> list[Path]:
    if not MOCK_DIR.exists():
        return []
    return sorted(MOCK_DIR.glob("*.json"), reverse=True)


def _save_report_snapshot(
    report: ForensicReport, screenshot_b64: Optional[str] = None
) -> Path:
    """將目前儀表板上的報告與截圖存為離線快照 JSON，供「離線快照重播」模式秒開。"""
    MOCK_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    host = (urlparse(report.url).hostname or "site").lower()
    slug = re.sub(r"[^a-z0-9._-]+", "_", host).strip("_")[:50] or "site"
    out_path = MOCK_DIR / f"{ts}_{slug}.json"

    payload = {
        "case_id": out_path.stem,
        "source_type": "dashboard",
        "saved_at_utc": datetime.now(timezone.utc).isoformat(),
        "screenshot_base64": screenshot_b64,
        "report": report.model_dump(),
    }
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return out_path


def _format_stage1_reference_lines(report: ForensicReport) -> list[str]:
    """當 Stage 2 未順利呼叫時，將第一階段鑑識工具採集的客觀資料轉為精簡條列，顯示於錯誤訊息旁供參考。"""
    lines: list[str] = []
    if report.domain_info:
        d = report.domain_info
        age = f"{d.domain_age_days} 天" if d.domain_age_days is not None else "未知"
        sig_note = (
            f"｜⚠️ {len(d.suspicious_url_signals)} 項異常（{_escape_md_dollars('；'.join(d.suspicious_url_signals[:2]))}）"
            if d.suspicious_url_signals
            else "｜無異常 URL 訊號"
        )
        lines.append(
            f"- **🌐 網域追蹤**：主網域 `{d.registered_domain or '未知'}`｜年齡 `{age}`{sig_note}"
        )
    if report.ssl_info:
        s = report.ssl_info
        age = f"{s.cert_age_days} 天" if s.cert_age_days is not None else "未知"
        lines.append(
            f"- **🔒 SSL 憑證**：等級 `{s.validation_level}`｜憑證鏈有效 `{_bool_icon(s.is_valid_chain)}`｜"
            f"組織 `{s.subject_org or '無'}`｜發行商 `{s.issuer_org or s.issuer_cn or '未知'}`｜年齡 `{age}`"
        )
    if report.ct_logs:
        c = report.ct_logs
        lines.append(
            f"- **📜 CT Logs**：歷史憑證 `{c.total_certs_found}` 筆｜"
            f"發行商 `{', '.join(c.distinct_issuers) or '無'}`"
        )
    if report.form_info:
        f = report.form_info
        ext_txt = ", ".join(f.external_action_domains) if f.external_action_domains else "無"
        lines.append(
            f"- **📝 表單掃描**：表單 `{f.form_count}` 個｜密碼欄 `{_bool_icon(f.has_password_field)}`｜"
            f"金融個資 `{_bool_icon(f.has_sensitive_financial_field)}`｜跨域外傳 `{ext_txt}`"
        )
    if report.ocr_info and report.ocr_info.source != "none":
        lines.append(
            f"- **👁️ 視覺 OCR**：辨識 `{len(report.ocr_info.detected_boxes)}` 個區塊（共 `{len(report.ocr_info.extracted_text or '')}` 字）"
        )
    return lines


# ── 初始化 Session State ─────────────────────────────────
if "report" not in st.session_state:
    st.session_state.report = None
if "screenshot_b64" not in st.session_state:
    st.session_state.screenshot_b64 = None
if "live_url_input" not in st.session_state:
    st.session_state.live_url_input = ""


# ── 側邊欄：三模式切換 ───────────────────────────────────
st.sidebar.title("🔍 CERA")
st.sidebar.caption("結合憑證鑑識與跨模態證據推理的防釣魚 Agent")
st.sidebar.markdown("---")

mode = st.sidebar.radio(
    "操作模式",
    ["🌐 即時網址鑑識", "🎯 內建靶機一鍵實測", "💾 離線快照重播"],
    index=0,
)
st.sidebar.markdown("---")

# === 模式 1：內建 5 支靶機一鍵載入 ===
if mode == "🎯 內建靶機一鍵實測":
    selected_label = st.sidebar.selectbox("選擇測試靶機", list(MOCK_TARGETS.keys()))
    cfg = MOCK_TARGETS[selected_label]
    html_path = MOCK_DIR / cfg["file"]

    st.sidebar.caption(cfg["desc"])
    st.sidebar.markdown(f"**模擬網址：** `{cfg['url']}`")

    auto_capture = st.sidebar.checkbox(
        "自動以 Playwright 渲染靶機截圖供 OCR 辨識",
        value=True,
        help="首次執行會自動將本地 HTML 渲染並快取於 mock_phishing_sites/screenshots/",
    )
    force_recapture = st.sidebar.checkbox("強制重新渲染截圖（忽略快取）", value=False)
    manual_override_img = st.sidebar.file_uploader(
        "或手動上傳覆蓋截圖（選填）",
        type=["png", "jpg", "jpeg"],
        key="mock_upload",
    )

    run_mock_clicked = st.sidebar.button(
        "🚀 一鍵載入靶機並執行鑑識", type="primary", use_container_width=True
    )

    if run_mock_clicked:
        if not html_path.exists():
            st.sidebar.error(f"找不到靶機檔案：{html_path}")
        else:
            local_html = html_path.read_text(encoding="utf-8")
            screenshot_b64: Optional[str] = None

            if manual_override_img is not None:
                screenshot_b64 = base64.b64encode(manual_override_img.getvalue()).decode("ascii")
            elif auto_capture:
                with st.spinner("📸 正在渲染靶機網頁截圖（首次執行將快取供後續秒開）⋯⋯"):
                    screenshot_b64, cap_err = _get_or_create_mock_screenshot(
                        html_path,
                        wait_ms=cfg["wait_ms"],
                        force_refresh=force_recapture,
                    )
                if cap_err:
                    st.warning(
                        f"Playwright 自動截圖未啟用（{cap_err}），將略過視覺 OCR 繼續完成網域＋本地 HTML 表單分析。"
                    )

            st.session_state["screenshot_b64"] = screenshot_b64

            req = AnalyzeRequest(
                url=cfg["url"],
                page_title=cfg["title"],
                screenshot_base64=screenshot_b64,
                html_content=local_html,
                source="dashboard",
            )

            with st.spinner(
                "🔍 CERA 雙階段鑑識中⋯⋯（假網域 DNS／WHOIS 查詢可能需 15～30 秒，請稍候）"
            ):
                try:
                    st.session_state.report = orchestrator.analyze(req)
                except Exception as e:
                    st.error(f"分析失敗：{e}")
                    st.session_state.report = None

# === 模式 2：即時網址與無痕自動截圖鑑識 ===
elif mode == "🌐 即時網址鑑識":
    c_q1, c_q2 = st.sidebar.columns(2)
    if c_q1.button("🟢 安全對照組", use_container_width=True, help="載入 DigiCert 官網"):
        st.session_state.live_url_input = "https://www.digicert.com"
    if c_q2.button("🛡️ SSRF 攔截測試", use_container_width=True, help="測試本機保留 IP 防護"):
        st.session_state.live_url_input = "http://127.0.0.1:8000"

    target_url = st.sidebar.text_input(
        "目標網址",
        key="live_url_input",
        placeholder="https://example.com",
        help="輸入要審查的真實網址（如 OpenPhish 清單中的釣魚連結）",
    )
    auto_capture_live = st.sidebar.checkbox(
        "自動以 Playwright 無痕截圖供 OCR 辨識",
        value=True,
        help="由後端在乾淨無 Cookie 的無頭瀏覽器中截圖，無需自行開啟可疑網頁（若已手動上傳圖片則優先使用上傳圖）",
    )
    uploaded_screenshot = st.sidebar.file_uploader(
        "或手動上傳覆蓋截圖（選填）",
        type=["png", "jpg", "jpeg"],
        key="live_upload",
        help="手動上傳截圖時將優先使用此圖片，不啟動 Playwright",
    )

    analyze_clicked = st.sidebar.button(
        "🚀 開始鑑識分析", type="primary", use_container_width=True
    )

    if analyze_clicked:
        raw_url = target_url.strip()
        if not raw_url:
            st.sidebar.error("請輸入目標網址")
        else:
            normalized_url = raw_url if "://" in raw_url else f"https://{raw_url}"
            screenshot_b64: Optional[str] = None
            resolved_title: Optional[str] = None
            rendered_html: Optional[str] = None

            if uploaded_screenshot is not None:
                screenshot_b64 = base64.b64encode(uploaded_screenshot.getvalue()).decode("ascii")
            elif auto_capture_live:
                with st.spinner("📸 正在於無痕沙盒瀏覽器擷取網頁畫面供 OCR 辨識⋯⋯"):
                    screenshot_b64, resolved_title, rendered_html, cap_err = _capture_live_url_to_b64(
                        normalized_url
                    )
                if cap_err:
                    st.info(f"ℹ️ 自動截圖已略過（{cap_err}），將繼續執行網路層與表單鑑識。")

            st.session_state["screenshot_b64"] = screenshot_b64

            req = AnalyzeRequest(
                url=normalized_url,
                page_title=resolved_title,
                screenshot_base64=screenshot_b64,
                html_content=rendered_html,
                source="dashboard",
            )

            with st.spinner(
                "🔍 CERA 雙階段鑑識分析中⋯⋯（網域追蹤 → SSL 鑑識 → 動態工具調度 → 品牌查證 → 跨模態推理）"
            ):
                try:
                    st.session_state.report = orchestrator.analyze(req)
                except Exception as e:
                    st.error(f"分析失敗：{e}")
                    st.session_state.report = None

# === 模式 3：離線真實快照重播 ===
else:
    snapshots = _list_saved_snapshots()
    if not snapshots:
        st.sidebar.info(
            "尚未在 `mock_phishing_sites/` 找到 `.json` 離線快照。\n\n"
            "可在「即時網址鑑識」測完後到 **Tab 8 一鍵存入快照庫**，或執行：\n"
            "`python scripts/forensic_cli.py --openphish 2 --analyze --capture`"
        )
    else:
        snap_names = [p.name for p in snapshots]
        chosen_name = st.sidebar.selectbox("選擇離線快照（免呼叫 LLM 秒開）", snap_names)
        if st.sidebar.button("📂 載入快照報告", type="primary", use_container_width=True):
            try:
                raw_data = json.loads((MOCK_DIR / chosen_name).read_text(encoding="utf-8"))
                st.session_state.report = ForensicReport.model_validate(raw_data["report"])
                st.session_state["screenshot_b64"] = raw_data.get("screenshot_base64")
            except Exception as e:
                st.sidebar.error(f"快照載入失敗：{e}")


# ── 無報告時的引導畫面 ───────────────────────────────────
report: Optional[ForensicReport] = st.session_state.report

if report is None:
    st.markdown("## 🔍 CERA 鑑識儀表板")
    st.markdown(
        "**CERA（Certificate & Evidence Reasoning Agent）**：結合 **憑證深度鑑識**、**敏感表單與跳板掃描**、**品牌官方網域查證** 與 **RapidOCR 跨模態證據推理** 的防釣魚 Agent 系統。\n\n"
        "- **🌐 即時網址鑑識**：貼上真實可疑連結，自動由無痕沙盒瀏覽器截圖並完成六大鑑識工具與雙階段跨模態推理。\n"
        "- **🎯 內建靶機一鍵實測**：直接載入 `mock_phishing_sites/` 的 5 支高仿真釣魚網頁，自動餵給表單掃描並渲染截圖跑 OCR。\n"
        "- **💾 離線快照重播**：秒開已保存的真實釣魚案例快照與 OCR 紅框圖。"
    )
    st.stop()


# ══════════════════════════════════════════════════════════
# 報告呈現
# ══════════════════════════════════════════════════════════

st.markdown(f"### 🔍 鑑識報告 — `{report.url}`")
st.caption(f"分析時間：{report.analyzed_at_utc}")

is_stage2_failed = (report.risk_level == "error") or (report.risk_score is None)

col_score, col_summary = st.columns([1, 3])

with col_score:
    if is_stage2_failed:
        st.markdown(
            '<div class="risk-error">'
            '<div class="risk-label">Stage 2 未執行</div>'
            '<div class="risk-score">N/A</div>'
            '<div class="risk-level-text">⚠️ 未順利呼叫 Agent</div>'
            "</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            _render_risk_gauge_html(report.risk_score),
            unsafe_allow_html=True,
        )

with col_summary:
    if is_stage2_failed:
        err_detail = report.stage2_error or "LLM API 回應逾時、遭到阻擋或 JSON 格式解析失敗"
        st.error(
            f"⚠️ **未順利呼叫 Stage 2 推理 Agent，本次不輸出風險評分**\n\n"
            f"錯誤原因：`{err_detail}`\n\n"
            "第一階段鑑識工具已完成採集，以下客觀證據供您參考，建議稍後重新分析。"
        )
        s1_lines = _format_stage1_reference_lines(report)
        if s1_lines:
            st.warning("**Stage 1 鑑識工具已採集的客觀參考證據：**\n" + "\n".join(s1_lines))
    else:
        st.markdown("**風險摘要**")
        st.info(_escape_md_dollars(report.executive_summary))

        if report.brand_identity_mismatch:
            st.error("⚠️ **跨模態身分對撞異常**：網頁視覺／標題宣稱的品牌與 SSL 憑證及註冊網域的真實身分不符！")

        c1, c2 = st.columns([1, 2])
        with c1:
            st.markdown(
                f'<div class="identity-box">'
                f'<div class="identity-label">宣稱品牌（視覺／標題）</div>'
                f'<div class="identity-value">{html.escape(report.claimed_brand or "未識別")}</div>'
                f"</div>",
                unsafe_allow_html=True,
            )
        with c2:
            st.markdown(
                f'<div class="identity-box">'
                f'<div class="identity-label">驗證真實身分（SSL／網域）</div>'
                f'<div class="identity-value">{html.escape(report.verified_identity or "無法驗證")}</div>'
                f"</div>",
                unsafe_allow_html=True,
            )

st.markdown("---")

tabs = st.tabs(
    [
        "📋 證據鏈",
        "⚙️ 工具執行軌跡",
        "🔒 SSL 憑證鑑識",
        "🌐 網域追蹤",
        "📜 CT Logs",
        "📝 表單掃描",
        "👁️ 視覺 OCR",
        "📦 JSON 匯出",
    ]
)

# ── Tab 1：證據鏈 ─────────────────────────────────────────
with tabs[0]:
    if is_stage2_failed:
        st.info("ℹ️ Stage 2 推理 Agent 未順利執行，以下僅列出 Stage 1 各工具採集的客觀參考證據：")
    if not report.evidences:
        st.warning("目前無可顯示的證據項目。")
    else:
        for ev in report.evidences:
            icon = _sev_icon(ev.severity)
            with st.expander(
                f"{icon} [{ev.category}] {_escape_md_dollars(ev.title)}",
                expanded=(ev.severity in ("high", "medium") or is_stage2_failed),
            ):
                st.markdown(f"**嚴重度：** `{ev.severity.upper()}`")
                st.markdown(_escape_md_dollars(ev.detail))

# ── Tab 2：工具執行軌跡 ───────────────────────────────────
with tabs[1]:
    st.markdown("##### 雙階段工具調度時序")
    for trace in report.tool_traces:
        icon = _status_icon(trace.status)
        stage_label = "Stage 1 優先" if trace.stage == "stage1_priority" else "Stage 1 動態"
        col_a, col_b, col_c = st.columns([2, 6, 2])
        col_a.markdown(f"{icon} **{trace.tool_name}**")
        col_b.markdown(f"`{stage_label}` — {_escape_md_dollars(trace.summary)}")
        col_c.markdown(f"`{trace.duration_ms} ms`")

    total_ms = sum(t.duration_ms for t in report.tool_traces)
    st.caption(f"鑑識工具總耗時（不含 LLM 推理）：{total_ms:,} ms")

# ── Tab 3：SSL 憑證鑑識卡片 ───────────────────────────────
with tabs[2]:
    ssl = report.ssl_info
    if ssl is None:
        st.info("無 SSL 鑑識資料。")
    else:
        if ssl.error:
            st.warning(f"⚠️ {ssl.error}")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("HTTPS", _bool_icon(ssl.has_https))
        c2.metric("憑證鏈有效", _bool_icon(ssl.is_valid_chain))
        c3.metric("網域名稱匹配", _bool_icon(ssl.hostname_matches_cert))
        c4.metric("驗證等級", ssl.validation_level)

        st.markdown("##### 憑證詳細資訊")
        info_rows = [
            ("主機名稱", ssl.hostname),
            ("Subject CN", ssl.subject_cn or "—"),
            ("Subject 組織 (O)", ssl.subject_org or "—"),
            ("Subject 國家 (C)", ssl.subject_country or "—"),
            ("Issuer CN", ssl.issuer_cn or "—"),
            ("Issuer 組織", ssl.issuer_org or "—"),
            ("簽發日期", ssl.not_before_utc or "—"),
            ("到期日期", ssl.not_after_utc or "—"),
            ("憑證年齡", f"{ssl.cert_age_days} 天" if ssl.cert_age_days is not None else "—"),
            ("SAN 數量", str(ssl.san_count)),
        ]
        table_html = '<table class="ssl-table">'
        for k, v in info_rows:
            table_html += (
                f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
            )
        table_html += "</table>"
        st.markdown(table_html, unsafe_allow_html=True)

        if ssl.san_domains:
            with st.expander(f"SAN 網域清單（前 {len(ssl.san_domains)} 筆）"):
                st.code("\n".join(ssl.san_domains))

# ── Tab 4：網域追蹤 ───────────────────────────────────────
with tabs[3]:
    dom = report.domain_info
    if dom is None:
        st.info("無網域追蹤資料。")
    else:
        if dom.error:
            st.warning(f"⚠️ {dom.error}")
        if dom.ssrf_blocked:
            st.error("🛡️ 反 SSRF 安全機制已攔截此請求！")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("子網域", dom.subdomain or "—")
        c2.metric("註冊主網域", dom.registered_domain or "—")
        c3.metric("TLD", f".{dom.tld}" if dom.tld else "—")
        c4.metric(
            "網域年齡",
            f"{dom.domain_age_days} 天" if dom.domain_age_days is not None else "未知",
        )

        if dom.redirect_chain and len(dom.redirect_chain) > 1:
            st.markdown("##### 跳轉鏈")
            for i, hop in enumerate(dom.redirect_chain):
                prefix = "🏁" if i == len(dom.redirect_chain) - 1 else f"↳ {i + 1}."
                st.code(f"{prefix} {hop}", language=None)
        else:
            st.markdown(f"**最終網址：** `{dom.final_url}`")

        if dom.suspicious_url_signals:
            st.markdown("##### ⚠️ 可疑 URL 訊號")
            for sig in dom.suspicious_url_signals:
                st.markdown(f"- {_escape_md_dollars(sig)}")

        if dom.domain_created_utc:
            st.caption(f"網域建立時間：{dom.domain_created_utc}")

        bv = getattr(report, "brand_verification", None)
        if bv is not None:
            st.markdown("##### 🔎 品牌官方網域查證")
            if bv.error:
                st.warning(f"⚠️ 查證未完成：{bv.error}")
            elif not bv.queried:
                st.info(f"略過外部搜尋：{bv.skip_reason or '未達觸發條件'}")
            else:
                match_txt = (
                    "✅ 吻合" if bv.matches_official_domain is True
                    else ("❌ 不吻合" if bv.matches_official_domain is False else "➖ 無法判定")
                )
                st.markdown(
                    f"**候選品牌：** `{bv.candidate_brand}` ｜ **搜尋來源：** `{bv.provider}` ｜ "
                    f"**官方網域比對：** {match_txt}"
                )
                if bv.official_domain_candidates:
                    st.markdown(f"**候選官方主網域：** `{', '.join(bv.official_domain_candidates)}`")
                if bv.hits:
                    with st.expander(f"檢視搜尋結果摘要（{len(bv.hits)} 筆）"):
                        for h in bv.hits:
                            st.markdown(f"- **[{html.escape(h.domain)}]** {_escape_md_dollars(h.title)} — `{h.url}`")

# ── Tab 5：CT Logs ────────────────────────────────────────
with tabs[4]:
    ct = report.ct_logs
    if ct is None:
        st.info("CT Logs 查詢未執行（Agent 評估免查）。")
    else:
        if ct.error:
            st.warning(f"⚠️ {ct.error}")

        c1, c2 = st.columns(2)
        c1.metric("歷史憑證數量", ct.total_certs_found)
        c2.metric("查詢網域", ct.domain)

        if ct.earliest_cert_date or ct.latest_cert_date:
            c3, c4 = st.columns(2)
            c3.metric("最早發證", (ct.earliest_cert_date or "—")[:10])
            c4.metric("最近發證", (ct.latest_cert_date or "—")[:10])

        if ct.distinct_issuers:
            st.markdown("##### 歷史發行商")
            for issuer in ct.distinct_issuers:
                st.markdown(f"- {issuer}")

# ── Tab 6：表單掃描 ───────────────────────────────────────
with tabs[5]:
    form = report.form_info
    if form is None:
        st.info("表單掃描未執行。")
    else:
        if form.error:
            st.warning(f"⚠️ {form.error}")

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("表單數量", form.form_count)
        c2.metric("密碼欄位", _bool_icon(form.has_password_field))
        c3.metric("金融個資欄位", _bool_icon(form.has_sensitive_financial_field))
        c4.metric(
            "跨域外傳",
            f"{len(form.external_action_domains)} 個"
            if form.external_action_domains
            else "無",
        )

        if form.external_action_domains:
            st.markdown("##### 🚨 跨域外傳目標")
            for d in form.external_action_domains:
                st.error(f"表單資料將提交至：**{d}**")

        if form.suspicious_signals:
            st.markdown("##### ⚠️ 可疑行為訊號")
            for sig in form.suspicious_signals:
                st.markdown(f"- {_escape_md_dollars(sig)}")

# ── Tab 7：視覺 OCR ───────────────────────────────────────
with tabs[6]:
    ocr = report.ocr_info
    if ocr is None or ocr.source == "none":
        st.info("視覺 OCR 未執行（未提供截圖或 Agent 評估免查）。")
    else:
        if ocr.error:
            st.warning(f"⚠️ {ocr.error}")

        st.markdown(
            f"**截圖來源：** `{ocr.source}` ｜ **辨識區塊數：** {len(ocr.detected_boxes)}"
        )

        screenshot_b64 = st.session_state.get("screenshot_b64")
        if screenshot_b64 and ocr.detected_boxes:
            st.markdown("##### 📸 OCR 辨識紅框對照")
            try:
                overlay_png = _render_ocr_overlay(screenshot_b64, ocr.detected_boxes)
                st.image(overlay_png, caption="紅框標示 OCR 辨識區塊", use_container_width=True)
            except Exception as e:
                st.warning(f"紅框繪製失敗：{e}")
        elif screenshot_b64:
            st.image(
                _decode_b64_bytes(screenshot_b64),
                caption="網頁截圖（無 OCR 辨識區塊）",
                use_container_width=True,
            )

        if ocr.extracted_text:
            with st.expander("OCR 辨識純文字", expanded=True):
                st.text(ocr.extracted_text)

        if ocr.detected_boxes:
            with st.expander(f"辨識區塊明細（{len(ocr.detected_boxes)} 個）"):
                for i, box in enumerate(ocr.detected_boxes, 1):
                    st.markdown(f"**#{i}** `{box.text}` — 信心度 {box.confidence:.2%}")

# ── Tab 8：JSON 匯出與快照存檔 ─────────────────────────────
with tabs[7]:
    report_json = report.model_dump_json(indent=2)

    parsed = urlparse(report.url)
    safe_slug = (
        re.sub(r"[^a-zA-Z0-9._-]+", "_", f"{parsed.hostname or 'report'}{parsed.path}")
        .strip("_")[:50]
        or "report"
    )
    c_dl, c_snap = st.columns(2)
    with c_dl:
        st.download_button(
            label="📥 下載完整 JSON 報告",
            data=report_json,
            file_name=f"cera_report_{safe_slug}.json",
            mime="application/json",
            use_container_width=True,
        )
    with c_snap:
        if st.button(
            "💾 存入離線快照庫（含截圖）",
            use_container_width=True,
            help="存進 mock_phishing_sites/，之後可在「離線快照重播」模式免連網秒開",
        ):
            try:
                saved = _save_report_snapshot(report, st.session_state.get("screenshot_b64"))
                st.success(f"已存檔至：`mock_phishing_sites/{saved.name}`")
            except Exception as e:
                st.error(f"快照存檔失敗：{e}")

    with st.expander("預覽 JSON", expanded=False):
        st.json(json.loads(report_json))