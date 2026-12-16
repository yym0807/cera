"""
TrustLens 鑑識儀表板 — Streamlit 前端介面
功能：URL 審查、截圖上傳、風險燈號、SSL 卡片、工具軌跡、OCR 紅框對照、證據鏈、JSON 匯出
啟動方式：streamlit run dashboard/app.py
"""

import base64
import io
import json
import sys
from pathlib import Path

import streamlit as st

# 確保專案根目錄在 sys.path
_project_root = str(Path(__file__).resolve().parent.parent)
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

from backend.agent.orchestrator import orchestrator
from backend.schemas import AnalyzeRequest, ForensicReport

# ── 頁面設定 ─────────────────────────────────────────────
st.set_page_config(
    page_title="TrustLens 鑑識儀表板",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── 自訂樣式 ─────────────────────────────────────────────
st.markdown("""
<style>
/* 風險燈號色塊 */
.risk-safe       { background:#d4edda; color:#155724; padding:12px 20px; border-radius:8px; text-align:center; }
.risk-suspicious { background:#fff3cd; color:#856404; padding:12px 20px; border-radius:8px; text-align:center; }
.risk-high       { background:#f8d7da; color:#721c24; padding:12px 20px; border-radius:8px; text-align:center; }
.risk-label      { font-size:14px; }
.risk-score      { font-size:48px; font-weight:bold; line-height:1.2; }
.risk-level-text { font-size:16px; font-weight:600; margin-top:4px; }

/* 證據嚴重度 */
.sev-high   { color:#dc3545; font-weight:bold; }
.sev-medium { color:#fd7e14; font-weight:bold; }
.sev-low    { color:#ffc107; font-weight:bold; }
.sev-info   { color:#0d6efd; font-weight:bold; }

/* SSL 卡片 KV 表格 */
.ssl-table td { padding:4px 10px; font-size:14px; }
.ssl-table td:first-child { font-weight:600; color:#495057; white-space:nowrap; }

/* 工具軌跡 */
.trace-success { color:#28a745; }
.trace-error   { color:#dc3545; }
.trace-skipped { color:#6c757d; }
</style>
""", unsafe_allow_html=True)


# ── 側邊欄：輸入區 ───────────────────────────────────────
st.sidebar.title("🔍 TrustLens")
st.sidebar.caption("SSL 深度鑑識 × 跨圖文推理 防釣魚 Agent")
st.sidebar.markdown("---")

target_url = st.sidebar.text_input(
    "目標網址",
    placeholder="https://example.com",
    help="輸入要審查的可疑網址",
)
page_title_input = st.sidebar.text_input(
    "網頁標題（選填）",
    placeholder="網頁分頁標題",
    help="提供標題可增強跨模態品牌辨識準確度",
)
uploaded_screenshot = st.sidebar.file_uploader(
    "上傳網頁截圖（選填）",
    type=["png", "jpg", "jpeg"],
    help="上傳截圖可啟用 RapidOCR 圖片藏字辨識",
)

analyze_clicked = st.sidebar.button("🚀 開始鑑識分析", type="primary", use_container_width=True)

st.sidebar.markdown("---")
st.sidebar.markdown(
    "**快速測試靶機**\n"
    "- `https://post-tw-redelivery.top/pay`\n"
    "- `https://cathaybk-secure-login.top/mybank`\n"
    "- `https://shopee-flash-deals.xyz/dyson`\n"
    "- `https://line-security-center.xyz/verify`\n"
    "- `https://login.paypal.com.verify-account.xyz`"
)


# ── 輔助函式 ─────────────────────────────────────────────

def _risk_class(level: str) -> str:
    return {"safe": "risk-safe", "suspicious": "risk-suspicious", "high_risk": "risk-high"}.get(level, "risk-suspicious")

def _risk_icon(level: str) -> str:
    return {"safe": "🟢", "suspicious": "🟡", "high_risk": "🔴"}.get(level, "⚪")

def _risk_label(level: str) -> str:
    return {"safe": "安全", "suspicious": "可疑", "high_risk": "高風險"}.get(level, level)

def _sev_class(sev: str) -> str:
    return f"sev-{sev}"

def _sev_icon(sev: str) -> str:
    return {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "🔵"}.get(sev, "⚪")

def _status_icon(status: str) -> str:
    return {"success": "✅", "error": "❌", "skipped": "⏭️"}.get(status, "❓")

def _bool_icon(val: bool) -> str:
    return "✅" if val else "❌"

def _render_ocr_overlay(screenshot_b64: str, boxes: list) -> bytes:
    """在截圖上繪製 OCR 辨識紅框，回傳 PNG bytes。"""
    from PIL import Image, ImageDraw, ImageFont

    img_bytes = base64.b64decode(screenshot_b64)
    img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
    draw = ImageDraw.Draw(img)

    for box in boxes:
        pts = box.bbox
        if len(pts) >= 4:
            flat = [(int(p[0]), int(p[1])) for p in pts]
            flat.append(flat[0])  # 閉合
            draw.line(flat, fill="red", width=2)
            # 標註辨識文字
            draw.text((flat[0][0], max(0, flat[0][1] - 14)), box.text[:20], fill="red")

    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# ── 主畫面 ───────────────────────────────────────────────

if "report" not in st.session_state:
    st.session_state.report = None

# 執行分析
if analyze_clicked:
    if not target_url.strip():
        st.sidebar.error("請輸入目標網址")
    else:
        screenshot_b64 = None
        if uploaded_screenshot is not None:
            screenshot_b64 = base64.b64encode(uploaded_screenshot.getvalue()).decode("ascii")
            st.session_state["screenshot_b64"] = screenshot_b64

        req = AnalyzeRequest(
            url=target_url.strip(),
            page_title=page_title_input.strip() or None,
            screenshot_base64=screenshot_b64,
            source="dashboard",
        )

        with st.spinner("🔍 TrustLens 雙階段鑑識分析中⋯⋯（SSL 鑑識 → 網域追蹤 → 動態工具調度 → 跨模態推理）"):
            try:
                report = orchestrator.analyze(req)
                st.session_state.report = report
            except Exception as e:
                st.error(f"分析失敗：{e}")
                st.session_state.report = None

# 無報告時顯示引導畫面
report: ForensicReport | None = st.session_state.report

if report is None:
    st.markdown("## 🔍 TrustLens 鑑識儀表板")
    st.markdown(
        "結合 **SSL 憑證深度鑑識** 與 **跨圖文推理** 的防釣魚 Agent 系統。\n\n"
        "👈 在左側輸入可疑網址後點擊「開始鑑識分析」。"
    )
    st.stop()


# ══════════════════════════════════════════════════════════
# 報告呈現
# ══════════════════════════════════════════════════════════

# ── 頂部：風險總覽 ────────────────────────────────────────
st.markdown(f"### 🔍 鑑識報告 — `{report.url}`")
st.caption(f"分析時間：{report.analyzed_at_utc}")

col_score, col_summary = st.columns([1, 3])

with col_score:
    css = _risk_class(report.risk_level)
    icon = _risk_icon(report.risk_level)
    label = _risk_label(report.risk_level)
    st.markdown(
        f'<div class="{css}">'
        f'<div class="risk-label">風險評分</div>'
        f'<div class="risk-score">{report.risk_score}</div>'
        f'<div class="risk-level-text">{icon} {label}</div>'
        f'</div>',
        unsafe_allow_html=True,
    )

with col_summary:
    st.markdown("**風險摘要**")
    st.info(report.executive_summary)

    # 品牌對撞摘要
    c1, c2, c3 = st.columns(3)
    c1.metric("宣稱品牌", report.claimed_brand or "—")
    c2.metric("真實身分", (report.verified_identity or "—")[:40])
    c3.metric("品牌矛盾", "⚠️ 是" if report.brand_identity_mismatch else "✅ 否")

st.markdown("---")

# ── 分頁呈現各模組細節 ────────────────────────────────────
tabs = st.tabs([
    "📋 證據鏈",
    "⚙️ 工具執行軌跡",
    "🔒 SSL 憑證鑑識",
    "🌐 網域追蹤",
    "📜 CT Logs",
    "📝 表單掃描",
    "👁️ 視覺 OCR",
    "📦 JSON 匯出",
])

# ── Tab 1：證據鏈 ─────────────────────────────────────────
with tabs[0]:
    if not report.evidences:
        st.warning("Stage 2 未產出具體證據項目（可能因推理降級）。")
    else:
        for ev in report.evidences:
            icon = _sev_icon(ev.severity)
            with st.expander(f"{icon} [{ev.category}] {ev.title}", expanded=(ev.severity in ("high", "medium"))):
                st.markdown(f"**嚴重度：** `{ev.severity.upper()}`")
                st.markdown(ev.detail)

# ── Tab 2：工具執行軌跡 ───────────────────────────────────
with tabs[1]:
    st.markdown("##### 雙階段工具調度時序")

    for trace in report.tool_traces:
        icon = _status_icon(trace.status)
        stage_label = "Stage 1 優先" if trace.stage == "stage1_priority" else "Stage 1 動態"
        col_a, col_b, col_c = st.columns([2, 6, 2])
        col_a.markdown(f"{icon} **{trace.tool_name}**")
        col_b.markdown(f"`{stage_label}` — {trace.summary[:120]}")
        col_c.markdown(f"`{trace.duration_ms} ms`")

    total_ms = sum(t.duration_ms for t in report.tool_traces)
    st.caption(f"工具總耗時：{total_ms:,} ms")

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
        html = '<table class="ssl-table">'
        for k, v in info_rows:
            html += f"<tr><td>{k}</td><td>{v}</td></tr>"
        html += "</table>"
        st.markdown(html, unsafe_allow_html=True)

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

        c1, c2, c3 = st.columns(3)
        c1.metric("註冊主網域", dom.registered_domain or "—")
        c2.metric("TLD", f".{dom.tld}" if dom.tld else "—")
        c3.metric("網域年齡", f"{dom.domain_age_days} 天" if dom.domain_age_days is not None else "未知")

        # 跳轉鏈
        if dom.redirect_chain and len(dom.redirect_chain) > 1:
            st.markdown("##### 跳轉鏈")
            for i, hop in enumerate(dom.redirect_chain):
                prefix = "🏁" if i == len(dom.redirect_chain) - 1 else f"↳ {i+1}."
                st.markdown(f"`{prefix}` {hop}")
        else:
            st.markdown(f"**最終網址：** `{dom.final_url}`")

        # 可疑訊號
        if dom.suspicious_url_signals:
            st.markdown("##### ⚠️ 可疑 URL 訊號")
            for sig in dom.suspicious_url_signals:
                st.markdown(f"- {sig}")

        if dom.domain_created_utc:
            st.caption(f"網域建立時間：{dom.domain_created_utc}")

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
            c3.metric("最早發證", ct.earliest_cert_date or "—")
            c4.metric("最近發證", ct.latest_cert_date or "—")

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
        c4.metric("跨域外傳", f"{len(form.external_action_domains)} 個" if form.external_action_domains else "無")

        if form.external_action_domains:
            st.markdown("##### 🚨 跨域外傳目標")
            for d in form.external_action_domains:
                st.error(f"表單資料將提交至：**{d}**")

        if form.suspicious_signals:
            st.markdown("##### ⚠️ 可疑行為訊號")
            for sig in form.suspicious_signals:
                st.markdown(f"- {sig}")

# ── Tab 7：視覺 OCR ───────────────────────────────────────
with tabs[6]:
    ocr = report.ocr_info
    if ocr is None or ocr.source == "none":
        st.info("視覺 OCR 未執行（未提供截圖或 Agent 評估免查）。")
    else:
        if ocr.error:
            st.warning(f"⚠️ {ocr.error}")

        st.markdown(f"**截圖來源：** `{ocr.source}` ｜ **辨識區塊數：** {len(ocr.detected_boxes)}")

        # OCR 紅框對照牆
        screenshot_b64 = st.session_state.get("screenshot_b64")
        if screenshot_b64 and ocr.detected_boxes:
            st.markdown("##### 📸 OCR 辨識紅框對照")
            try:
                overlay_png = _render_ocr_overlay(screenshot_b64, ocr.detected_boxes)
                st.image(overlay_png, caption="紅框標示 OCR 辨識區塊", use_container_width=True)
            except Exception as e:
                st.warning(f"紅框繪製失敗：{e}")
        elif screenshot_b64:
            img_bytes = base64.b64decode(screenshot_b64)
            st.image(img_bytes, caption="上傳截圖（無 OCR 區塊）", use_container_width=True)

        # 辨識純文字
        if ocr.extracted_text:
            with st.expander("OCR 辨識純文字", expanded=True):
                st.text(ocr.extracted_text)

        # 區塊明細
        if ocr.detected_boxes:
            with st.expander(f"辨識區塊明細（{len(ocr.detected_boxes)} 個）"):
                for i, box in enumerate(ocr.detected_boxes, 1):
                    st.markdown(f"**#{i}** `{box.text}` — 信心度 {box.confidence:.2%}")

# ── Tab 8：JSON 匯出 ──────────────────────────────────────
with tabs[7]:
    report_json = report.model_dump_json(indent=2)

    st.download_button(
        label="📥 下載完整 JSON 報告",
        data=report_json,
        file_name=f"trustlens_report_{report.url.replace('://', '_').replace('/', '_')[:50]}.json",
        mime="application/json",
        use_container_width=True,
    )
    with st.expander("預覽 JSON", expanded=False):
        st.json(json.loads(report_json))
