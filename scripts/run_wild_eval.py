"""
CERA 真實網址實證評估與凍結快照消融腳本。

使用方式（請於專案根目錄執行）：
  1. 批量採集與凍結快照：
     python -m scripts.run_wild_eval collect --dataset eval/wild_dataset.json --delay 2.0
     # 若中途停止，可指定同目錄續跑：
     python -m scripts.run_wild_eval collect --dataset eval/wild_dataset.json --out-dir logs/eval_wild/<run_id> --resume
     # 若只想先抽測 2 筆確認流程：
     python -m scripts.run_wild_eval collect --dataset eval/wild_dataset.json --ids phish_01,benign_13

  2. 人工覆核：
     打開輸出目錄中的 review.html 對照截圖與摘要，於 review.csv 填入 human_label 欄位：
       - active_phishing  : 截圖與報告確認為存活釣魚／品牌冒充
       - benign_official  : 確認為正常官方網站
       - benign_lots      : 確認為合法共享託管頁面（困難負樣本）
       - benign_clone     : 灰區（例如學生靜態練習頁，無竊密意圖）
       - dead_or_blocked  : 已下架、Out of service、停權頁、404、逾時或 WAF 阻擋（移出準確率分母）

  3. 計算量化指標與產出 Markdown 報告：
     python -m scripts.run_wild_eval score --run-dir logs/eval_wild/<run_id>

  4. 凍結快照消融對照（僅重跑已確認存活樣本，不連回原始釣魚站）：
     python -m scripts.run_wild_eval ablation --run-dir logs/eval_wild/<run_id> --variant no_ocr
     python -m scripts.run_wild_eval ablation --run-dir logs/eval_wild/<run_id> --variant no_brand_verifier
"""

from __future__ import annotations

import argparse
import base64
import csv
import html
import json
import statistics
import sys
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from unittest.mock import patch

from playwright.sync_api import sync_playwright

from backend.agent.orchestrator import orchestrator
from backend.schemas import (
    AnalyzeRequest,
    CTLogResult,
    DomainTraceResult,
    ForensicReport,
    FormScanResult,
    SSLInspectionResult,
)
from backend.tools.domain_tracer import build_url_signals
from backend.tools.ssrf_guard import check_url_ssrf, make_playwright_route_guard

# 與 extension/content_extractor.js 一致的 DOM 清洗與脫敏腳本
SANITIZE_DOM_JS = """() => {
  const clone = document.documentElement.cloneNode(true);
  clone.querySelectorAll("script, style, svg, noscript").forEach((el) => el.remove());
  clone.querySelectorAll("input").forEach((el) => {
    const t = (el.getAttribute("type") || "text").toLowerCase();
    if (!["submit", "button", "reset"].includes(t)) {
      el.removeAttribute("value");
      try { el.value = ""; } catch (_) {}
    }
  });
  clone.querySelectorAll("textarea").forEach((el) => {
    el.textContent = "";
    try { el.value = ""; } catch (_) {}
  });
  return {
    url: window.location.href,
    page_title: (document.title || "").trim().slice(0, 120) || null,
    html_content: (clone.outerHTML || "").slice(0, 300000) || null,
  };
}"""

VALID_HUMAN_LABELS = {
    "active_phishing",
    "benign_official",
    "benign_lots",
    "benign_clone",
    "dead_or_blocked",
}


def is_non_retryable_report(report: ForensicReport) -> bool:
    """偵測是否遭遇 400/401/403 不可重試 API 錯誤，觸發批次熔斷以免重複累計違規。"""
    err = report.stage2_error or ""
    return any(
        tok in err
        for tok in ("HTTP 400", "HTTP 401", "HTTP 403", "403", "PermissionDenied", "權限阻擋", "不可重試")
    )


def get_extension_tier(score: Optional[int]) -> str:
    if score is None:
        return "error"
    if score <= 29:
        return "safe(0-29)"
    if score <= 54:
        return "mild(30-54)"
    if score <= 74:
        return "high(55-74)"
    return "critical(75-100)"


def capture_with_sandbox_playwright(
    browser: Any,
    url: str,
    timeout_ms: int = 15000,
    wait_after_load_ms: int = 2000,
) -> dict[str, Any]:
    """在無痕且掛載反 SSRF 路由防護的 Playwright 環境中安全擷取網頁截圖、標題與脫敏 DOM。"""
    result: dict[str, Any] = {
        "capture_ok": False,
        "http_status": None,
        "final_url": url,
        "page_title": None,
        "html_content": None,
        "screenshot_bytes": None,
        "capture_error": None,
    }

    blocked, reason, _ = check_url_ssrf(url, fail_closed_on_dns_error=False)
    if blocked:
        result["capture_error"] = reason
        return result

    context = None
    try:
        context = browser.new_context(
            viewport={"width": 1366, "height": 768},
            ignore_https_errors=True,
            accept_downloads=False,
            user_agent=(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/131.0.0.0 Safari/537.36"
            ),
        )
        context.route("**/*", make_playwright_route_guard(fail_closed_on_dns_error=True))
        page = context.new_page()
        page.set_default_timeout(10000)  # 避免 page.evaluate / title 卡滿預設 30 秒
        resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        if resp is not None:
            result["http_status"] = resp.status

        # 等待前端 SPA 或跳轉稍微穩定
        try:
            page.wait_for_timeout(wait_after_load_ms)
        except Exception:
            pass

        result["final_url"] = page.url or url
        try:
            dom_data = page.evaluate(SANITIZE_DOM_JS)
            if isinstance(dom_data, dict):
                result["page_title"] = dom_data.get("page_title")
                result["html_content"] = dom_data.get("html_content")
        except Exception as dom_err:
            result["capture_error"] = f"DOM 萃取異常: {dom_err}"
            try:
                result["page_title"] = (page.title() or "").strip()[:120] or None
            except Exception:
                pass

        try:
            result["screenshot_bytes"] = page.screenshot(
                type="jpeg", quality=80, full_page=False, timeout=8000
            )
            result["capture_ok"] = True
        except Exception as shot_err:
            prev = result["capture_error"]
            result["capture_error"] = f"{prev}; 截圖異常: {shot_err}" if prev else f"截圖異常: {shot_err}"

    except Exception as exc:
        result["capture_error"] = str(exc)[:300]
    finally:
        if context is not None:
            try:
                # 關鍵：先卸載所有 route handler，避免 pending 請求導致 context.close() 死鎖
                context.unroute_all(behavior="ignoreErrors")
            except Exception:
                pass
            try:
                context.close()
            except Exception:
                pass

    return result


def build_review_artifacts(run_dir: Path, dataset: list[dict[str, Any]]) -> None:
    """根據 snapshots/ 內已完成的紀錄，產出 review.csv 與視覺化 review.html。"""
    snap_dir = run_dir / "snapshots"
    shot_dir = run_dir / "screenshots"
    csv_path = run_dir / "review.csv"
    html_path = run_dir / "review.html"

    # 若使用者先前已填過 review.csv，重新生成時保留其手動標註與備註
    existing_labels: dict[str, tuple[str, str]] = {}
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                existing_labels[row["id"]] = (
                    (row.get("human_label") or "").strip(),
                    (row.get("notes") or "").strip(),
                )

    rows: list[dict[str, Any]] = []
    cards_html: list[str] = []

    for item in dataset:
        cid = item["id"]
        snap_file = snap_dir / f"{cid}.json"
        if not snap_file.exists():
            continue

        snap = json.loads(snap_file.read_text(encoding="utf-8"))
        report = snap["report"]
        cap = snap["capture_meta"]
        shot_rel = f"screenshots/{cid}.jpg"
        has_shot = (shot_dir / f"{cid}.jpg").exists()

        ocr_info = report.get("ocr_info") or {}
        ocr_boxes = len(ocr_info.get("detected_boxes") or [])
        dom_info = report.get("domain_info") or {}
        ssl_info = report.get("ssl_info") or {}

        # 自動提示僅供人工參考，human_label 仍須由研究者確認填寫
        http_status = cap.get("http_status")
        if not cap.get("capture_ok") or (isinstance(http_status, int) and http_status >= 400):
            auto_hint = "check_dead_or_blocked"
        elif item["group"] == "benign":
            auto_hint = "benign_lots" if item.get("subgroup") == "lots_hard_negative" else "benign_official"
        elif item.get("subgroup") == "lots_github_clone":
            auto_hint = "check_clone_vs_phishing"
        else:
            auto_hint = "check_active_phishing"

        prev_label, prev_note = existing_labels.get(cid, ("", ""))

        row = {
            "id": cid,
            "group": item["group"],
            "subgroup": item.get("subgroup", ""),
            "url": item["url"],
            "capture_ok": cap.get("capture_ok", False),
            "http_status": http_status if http_status is not None else "",
            "capture_error": cap.get("capture_error") or "",
            "page_title": cap.get("page_title") or "",
            "risk_score": report.get("risk_score") if report.get("risk_score") is not None else "",
            "risk_level": report.get("risk_level", ""),
            "ext_tier": get_extension_tier(report.get("risk_score")),
            "brand_mismatch": report.get("brand_identity_mismatch", False),
            "claimed_brand": report.get("claimed_brand") or "",
            "registered_domain": dom_info.get("registered_domain") or "",
            "ssl_level": ssl_info.get("validation_level") or "",
            "ocr_boxes": ocr_boxes,
            "wall_ms": snap.get("wall_ms", 0),
            "auto_hint": auto_hint,
            "human_label": prev_label,
            "notes": prev_note,
        }
        rows.append(row)

        # 建立單張審查卡片（所有不可信字串一律經 html.escape）
        score = report.get("risk_score")
        score_txt = "ERR" if score is None else str(score)
        level = report.get("risk_level", "error")
        badge_cls = f"badge-{level}"
        ev_items = "".join(
            f"<li><strong>[{html.escape(str(e.get('category', '')))} / "
            f"{html.escape(str(e.get('severity', '')))}]</strong> "
            f"{html.escape(str(e.get('title', '')))}: "
            f"{html.escape(str(e.get('detail', '')))}</li>"
            for e in (report.get("evidences") or [])
        )
        img_block = (
            f'<a href="{shot_rel}" target="_blank"><img src="{shot_rel}" alt="{html.escape(cid)}" /></a>'
            if has_shot
            else f'<div class="no-img">無截圖<br/><small>{html.escape(str(cap.get("capture_error") or "capture failed"))}</small></div>'
        )
        cards_html.append(
            f"""
            <div class="card">
              <div class="card-head">
                <div>
                  <span class="cid">{html.escape(cid)}</span>
                  <span class="tag">{html.escape(item["group"])} / {html.escape(item.get("subgroup", ""))}</span>
                  <span class="tag hint">建議檢核：{html.escape(auto_hint)}</span>
                </div>
                <div class="score {badge_cls}">分數 {html.escape(score_txt)} ({html.escape(level)})</div>
              </div>
              <div class="url">{html.escape(item["url"])}</div>
              <div class="grid">
                <div class="shot">{img_block}</div>
                <div class="meta">
                  <div><b>擷取狀態：</b>HTTP {html.escape(str(http_status))}｜標題：{html.escape(str(cap.get("page_title") or "（無）"))}</div>
                  <div><b>宣稱品牌：</b>{html.escape(str(report.get("claimed_brand") or "無"))}｜<b>品牌對撞：</b>{html.escape(str(report.get("brand_identity_mismatch")))}｜<b>OCR：</b>{ocr_boxes} 區</div>
                  <div><b>真實身分：</b>{html.escape(str(report.get("verified_identity") or "—"))}</div>
                  <div class="summary"><b>摘要：</b>{html.escape(str(report.get("executive_summary") or "—"))}</div>
                  <ul class="ev">{ev_items}</ul>
                </div>
              </div>
            </div>
            """
        )

    if rows:
        with csv_path.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    doc = f"""<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<title>CERA 真實網站評估審查表</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans TC", sans-serif; background: #f3f4f6; margin: 20px; color: #111827; }}
  h1 {{ margin-bottom: 6px; }}
  .guide {{ background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 12px 16px; margin-bottom: 18px; font-size: 13px; }}
  .card {{ background: #fff; border: 1px solid #d1d5db; border-radius: 10px; padding: 14px; margin-bottom: 16px; }}
  .card-head {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
  .cid {{ font-weight: 800; font-size: 15px; margin-right: 8px; }}
  .tag {{ background: #e5e7eb; padding: 2px 8px; border-radius: 999px; font-size: 12px; margin-right: 6px; }}
  .hint {{ background: #dbeafe; color: #1e40af; }}
  .score {{ font-weight: 700; padding: 4px 10px; border-radius: 6px; font-size: 13px; }}
  .badge-safe {{ background: #dcfce7; color: #166534; }}
  .badge-suspicious {{ background: #fef9c3; color: #854d0e; }}
  .badge-high_risk {{ background: #fee2e2; color: #991b1b; }}
  .badge-error {{ background: #e5e7eb; color: #374151; }}
  .url {{ font-family: monospace; font-size: 12px; color: #4b5563; word-break: break-all; margin: 6px 0 10px; }}
  .grid {{ display: grid; grid-template-columns: 380px 1fr; gap: 14px; align-items: start; }}
  .shot img {{ width: 100%; border: 1px solid #d1d5db; border-radius: 6px; }}
  .no-img {{ height: 210px; display: flex; flex-direction: column; align-items: center; justify-content: center; background: #f9fafb; border: 1px dashed #9ca3af; border-radius: 6px; color: #6b7280; text-align: center; padding: 10px; }}
  .meta {{ font-size: 13px; line-height: 1.5; }}
  .summary {{ margin: 8px 0; padding: 8px; background: #f9fafb; border-radius: 6px; }}
  .ev {{ margin: 6px 0 0; padding-left: 18px; font-size: 12px; color: #374151; }}
  .ev li {{ margin-bottom: 4px; }}
</style>
</head>
<body>
  <h1>CERA 真實網址實證審查表（共 {len(rows)} 筆）</h1>
  <div class="guide">
    請對照下方截圖與 CERA 判決結果，在同資料夾的 <code>review.csv</code> 填入 <code>human_label</code>：
    <code>active_phishing</code>（存活釣魚）、<code>benign_official</code>（官方正常站）、
    <code>benign_lots</code>（合法共享託管困難負樣本）、<code>benign_clone</code>（灰區無惡意靜態克隆）、
    <code>dead_or_blocked</code>（已下架／Out of service／404／逾時／WAF 阻擋）。
  </div>
  {"".join(cards_html)}
</body>
</html>"""
    html_path.write_text(doc, encoding="utf-8")


def cmd_collect(args: argparse.Namespace) -> None:
    dataset_path = Path(args.dataset)
    dataset: list[dict[str, Any]] = json.loads(dataset_path.read_text(encoding="utf-8"))

    if args.group != "all":
        dataset = [x for x in dataset if x["group"] == args.group]
    if args.ids:
        wanted = {x.strip() for x in args.ids.split(",") if x.strip()}
        dataset = [x for x in dataset if x["id"] in wanted]

    if not dataset:
        print("找不到符合篩選條件的測試樣本。")
        sys.exit(1)

    if args.out_dir:
        run_dir = Path(args.out_dir)
    else:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        run_dir = Path("logs/eval_wild") / ts

    snap_dir = run_dir / "snapshots"
    shot_dir = run_dir / "screenshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    shot_dir.mkdir(parents=True, exist_ok=True)

    # 保存本次採集使用的資料集副本，確保後續 score / ablation 可追溯
    (run_dir / "dataset_used.json").write_text(
        json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    jsonl_path = run_dir / "raw_results.jsonl"

    print(f"=== CERA 真實網址批量實測（共 {len(dataset)} 筆）===")
    print(f"輸出目錄：{run_dir}")

    completed = 0
    aborted_403 = False

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        try:
            for idx, item in enumerate(dataset, start=1):
                cid = item["id"]
                url = item["url"].strip()
                snap_file = snap_dir / f"{cid}.json"

                if args.resume and snap_file.exists():
                    print(f"[{idx}/{len(dataset)}] ⏭️ 略過已完成：{cid}")
                    completed += 1
                    continue

                print(f"[{idx}/{len(dataset)}] 🔍 採集中：{cid} | {url}", flush=True)
                cap = capture_with_sandbox_playwright(
                    browser=browser,
                    url=url,
                    timeout_ms=args.playwright_timeout_ms,
                )

                screenshot_b64: Optional[str] = None
                if cap["screenshot_bytes"]:
                    (shot_dir / f"{cid}.jpg").write_bytes(cap["screenshot_bytes"])
                    screenshot_b64 = base64.b64encode(cap["screenshot_bytes"]).decode("ascii")

                req = AnalyzeRequest(
                    url=url,
                    page_title=cap["page_title"],
                    screenshot_base64=screenshot_b64,
                    html_content=cap["html_content"],
                    source="api",
                )

                t0 = time.perf_counter()
                report = orchestrator.analyze(req)
                wall_ms = round((time.perf_counter() - t0) * 1000)

                # 存檔時移除重複二進位圖檔，HTML 獨立保留供凍結重播
                snapshot_obj = {
                    "id": cid,
                    "group": item["group"],
                    "subgroup": item.get("subgroup", ""),
                    "url": url,
                    "collected_at_utc": datetime.now(timezone.utc).isoformat(),
                    "wall_ms": wall_ms,
                    "capture_meta": {
                        "capture_ok": cap["capture_ok"],
                        "http_status": cap["http_status"],
                        "final_url": cap["final_url"],
                        "page_title": cap["page_title"],
                        "capture_error": cap["capture_error"],
                        "has_screenshot": bool(screenshot_b64),
                        "has_html": bool(cap["html_content"]),
                    },
                    "html_content": cap["html_content"],
                    "report": report.model_dump(mode="json"),
                }
                snap_file.write_text(
                    json.dumps(snapshot_obj, ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )

                summary_line = {
                    "id": cid,
                    "group": item["group"],
                    "url": url,
                    "capture_ok": cap["capture_ok"],
                    "risk_score": report.risk_score,
                    "risk_level": report.risk_level,
                    "brand_mismatch": report.brand_identity_mismatch,
                    "wall_ms": wall_ms,
                    "stage2_error": report.stage2_error,
                }
                with jsonl_path.open("a", encoding="utf-8") as jf:
                    jf.write(json.dumps(summary_line, ensure_ascii=False) + "\n")

                print(
                    f"    -> score={report.risk_score} | level={report.risk_level} | "
                    f"mismatch={report.brand_identity_mismatch} | img={bool(screenshot_b64)} | {wall_ms} ms",
                    flush=True,
                )
                completed += 1

                if is_non_retryable_report(report):
                    print(
                        f"🛑 偵測到不可重試 LLM API 錯誤（{report.stage2_error}），立即熔斷停止批次！",
                        flush=True,
                    )
                    aborted_403 = True
                    break

                if idx < len(dataset) and args.delay > 0:
                    time.sleep(args.delay)
        finally:
            browser.close()

    build_review_artifacts(run_dir, dataset)
    print("\n=== 採集結束 ===")
    print(f"已完成筆數：{completed}/{len(dataset)}" + ("（因 403/401/400 熔斷中止）" if aborted_403 else ""))
    print(f"視覺審查表：{run_dir / 'review.html'}")
    print(f"人工標註檔：{run_dir / 'review.csv'}")


def _compute_metrics_from_reports(
    labeled_rows: list[dict[str, Any]],
    report_loader: Any,
    threshold: int = 40,
) -> dict[str, Any]:
    """依據人工標註與指定報告載入器計算分類、誤報、合約一致性與耗時指標。"""
    counts_by_label: dict[str, int] = {}
    tp = tn = fp = fn = 0
    lots_tn = lots_fp = 0
    stage2_errors = 0
    clone_stats = {"total": 0, "flagged_ge_40": 0, "flagged_ge_70": 0, "scores": []}
    phish_scores: list[int] = []
    benign_scores: list[int] = []
    lots_scores: list[int] = []
    wall_times: list[int] = []

    # 證據標籤合約一致性
    no_ocr_total = 0
    no_ocr_leak = 0
    with_ocr_total = 0
    with_ocr_present = 0

    # 各工具耗時與略過率
    tool_durations: dict[str, list[int]] = {}
    tool_status_counts: dict[str, dict[str, int]] = {}
    misclassified: list[dict[str, Any]] = []

    for row in labeled_rows:
        lbl = (row.get("human_label") or "").strip()
        counts_by_label[lbl] = counts_by_label.get(lbl, 0) + 1
        if lbl in ("", "dead_or_blocked"):
            continue

        loaded = report_loader(row["id"])
        if loaded is None:
            continue
        report, wall_ms = loaded
        wall_times.append(wall_ms)

        for tr in report.get("tool_traces") or []:
            tname = tr.get("tool_name", "unknown")
            tstat = tr.get("status", "unknown")
            tool_status_counts.setdefault(tname, {})
            tool_status_counts[tname][tstat] = tool_status_counts[tname].get(tstat, 0) + 1
            if tstat == "success":
                tool_durations.setdefault(tname, []).append(int(tr.get("duration_ms") or 0))

        score = report.get("risk_score")
        level = report.get("risk_level")
        if score is None or level == "error":
            stage2_errors += 1
            continue

        # 檢查 Visual_OCR 證據合約
        ocr_info = report.get("ocr_info")
        has_ocr = bool(ocr_info and ocr_info.get("source") not in (None, "none"))
        ev_cats = [e.get("category") for e in (report.get("evidences") or [])]
        if not has_ocr:
            no_ocr_total += 1
            if "Visual_OCR" in ev_cats:
                no_ocr_leak += 1
        else:
            with_ocr_total += 1
            if "Visual_OCR" in ev_cats:
                with_ocr_present += 1

        pred_malicious = int(score) >= threshold

        if lbl == "benign_clone":
            clone_stats["total"] += 1
            clone_stats["scores"].append(int(score))
            if int(score) >= 40:
                clone_stats["flagged_ge_40"] += 1
            if int(score) >= 70:
                clone_stats["flagged_ge_70"] += 1
            continue

        if lbl == "active_phishing":
            phish_scores.append(int(score))
            if pred_malicious:
                tp += 1
            else:
                fn += 1
                misclassified.append(
                    {"id": row["id"], "type": "FN", "url": row["url"], "score": score, "level": level}
                )
        elif lbl in ("benign_official", "benign_lots"):
            benign_scores.append(int(score))
            if lbl == "benign_lots":
                lots_scores.append(int(score))
            if pred_malicious:
                fp += 1
                if lbl == "benign_lots":
                    lots_fp += 1
                misclassified.append(
                    {"id": row["id"], "type": "FP", "url": row["url"], "score": score, "level": level}
                )
            else:
                tn += 1
                if lbl == "benign_lots":
                    lots_tn += 1

    evaluated = tp + tn + fp + fn
    acc = (tp + tn) / evaluated if evaluated else 0.0
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    lots_fpr = lots_fp / (lots_fp + lots_tn) if (lots_fp + lots_tn) else 0.0
    coverage = evaluated / (evaluated + stage2_errors) if (evaluated + stage2_errors) else 0.0

    def _p95(vals: list[int]) -> float:
        if not vals:
            return 0.0
        s = sorted(vals)
        idx = min(len(s) - 1, max(0, int(round(0.95 * (len(s) - 1)))))
        return float(s[idx])

    tool_summary: dict[str, Any] = {}
    for tname, stat_map in tool_status_counts.items():
        total_t = sum(stat_map.values())
        durs = tool_durations.get(tname, [])
        tool_summary[tname] = {
            "total": total_t,
            "success": stat_map.get("success", 0),
            "skipped": stat_map.get("skipped", 0),
            "error": stat_map.get("error", 0),
            "skip_rate": round(stat_map.get("skipped", 0) / total_t, 4) if total_t else 0.0,
            "avg_ms_on_success": round(statistics.mean(durs), 1) if durs else 0.0,
        }

    return {
        "threshold": threshold,
        "counts_by_label": counts_by_label,
        "valid_evaluated": evaluated,
        "stage2_errors": stage2_errors,
        "coverage_rate": round(coverage, 4),
        "confusion_matrix": {"TP": tp, "TN": tn, "FP": fp, "FN": fn},
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr_overall": round(fpr, 4),
        "lots_hard_negative": {"TN": lots_tn, "FP": lots_fp, "fpr": round(lots_fpr, 4)},
        "score_stats": {
            "active_phishing_mean": round(statistics.mean(phish_scores), 2) if phish_scores else None,
            "benign_all_mean": round(statistics.mean(benign_scores), 2) if benign_scores else None,
            "benign_lots_mean": round(statistics.mean(lots_scores), 2) if lots_scores else None,
        },
        "benign_clone_grayzone": clone_stats,
        "evidence_contract": {
            "no_ocr_samples": no_ocr_total,
            "no_ocr_visual_leak": no_ocr_leak,
            "with_ocr_samples": with_ocr_total,
            "with_ocr_visual_present": with_ocr_present,
        },
        "latency_ms": {
            "mean": round(statistics.mean(wall_times), 1) if wall_times else 0.0,
            "median": round(statistics.median(wall_times), 1) if wall_times else 0.0,
            "p95": round(_p95(wall_times), 1),
        },
        "tool_summary": tool_summary,
        "misclassified": misclassified,
    }


def cmd_score(args: argparse.Namespace) -> None:
    run_dir = Path(args.run_dir)
    csv_path = Path(args.csv) if getattr(args, "csv", "") else (run_dir / "review.csv")
    snap_dir = run_dir / "snapshots"

    if not csv_path.exists():
        print(f"找不到 {csv_path}，請先執行 collect。")
        sys.exit(1)

    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    unlabeled = [r["id"] for r in rows if (r.get("human_label") or "").strip() == ""]
    invalid = [
        (r["id"], r["human_label"])
        for r in rows
        if (r.get("human_label") or "").strip() not in ("", *VALID_HUMAN_LABELS)
    ]
    if invalid:
        print(f"❌ review.csv 含有不合法的 human_label：{invalid}")
        print(f"合法值：{sorted(VALID_HUMAN_LABELS)}")
        sys.exit(1)
    if unlabeled:
        print(f"⚠️ 尚有 {len(unlabeled)} 筆未填寫 human_label（將暫時略過）：{unlabeled[:8]}")

    def load_full(cid: str) -> Optional[tuple[dict[str, Any], int]]:
        p = snap_dir / f"{cid}.json"
        if not p.exists():
            return None
        d = json.loads(p.read_text(encoding="utf-8"))
        return d["report"], int(d.get("wall_ms") or 0)

    m40 = _compute_metrics_from_reports(rows, load_full, threshold=40)
    m70 = _compute_metrics_from_reports(rows, load_full, threshold=70)

    out_metrics = {"threshold_40": m40, "threshold_70": m70}
    (run_dir / "metrics.json").write_text(
        json.dumps(out_metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    cm = m40["confusion_matrix"]
    ec = m40["evidence_contract"]
    md_lines = [
        "# CERA 真實網址量化評估摘要",
        "",
        "## 1. 樣本分流與資料篩選",
        f"- 原始清單總數：{len(rows)} 筆",
        f"- 人工覆核標籤分布：`{json.dumps(m40['counts_by_label'], ensure_ascii=False)}`",
        f"- 有效納入分類評估：{m40['valid_evaluated']} 筆（Stage 2 失敗：{m40['stage2_errors']} 筆，有效完成率：{m40['coverage_rate']*100:.1f}%）",
        "",
        "## 2. 分類效能（主切線 `risk_score >= 40` vs. 嚴格高危 `>= 70`）",
        "| 指標 | `>= 40`（Suspicious + High Risk） | `>= 70`（僅 High Risk） |",
        "| :--- | :---: | :---: |",
        f"| Confusion Matrix (TP / TN / FP / FN) | {cm['TP']} / {cm['TN']} / {cm['FP']} / {cm['FN']} | "
        f"{m70['confusion_matrix']['TP']} / {m70['confusion_matrix']['TN']} / {m70['confusion_matrix']['FP']} / {m70['confusion_matrix']['FN']} |",
        f"| Accuracy | {m40['accuracy']*100:.2f}% | {m70['accuracy']*100:.2f}% |",
        f"| Precision | {m40['precision']*100:.2f}% | {m70['precision']*100:.2f}% |",
        f"| Recall（釣魚檢出率） | {m40['recall']*100:.2f}% | {m70['recall']*100:.2f}% |",
        f"| F1-Score | {m40['f1']*100:.2f}% | {m70['f1']*100:.2f}% |",
        f"| 總誤報率（FPR） | {m40['fpr_overall']*100:.2f}% | {m70['fpr_overall']*100:.2f}% |",
        f"| LOTS 困難負樣本 FPR | {m40['lots_hard_negative']['fpr']*100:.2f}% ({m40['lots_hard_negative']['FP']}/{m40['lots_hard_negative']['FP']+m40['lots_hard_negative']['TN']}) | "
        f"{m70['lots_hard_negative']['fpr']*100:.2f}% |",
        "",
        "## 3. 分數分布與灰區分析",
        f"- 存活釣魚平均分：`{m40['score_stats']['active_phishing_mean']}`",
        f"- 正常網站平均分：`{m40['score_stats']['benign_all_mean']}`（其中 LOTS 困難負樣本平均分：`{m40['score_stats']['benign_lots_mean']}`）",
        f"- 灰區靜態克隆（`benign_clone`）：共 {m40['benign_clone_grayzone']['total']} 筆，分數分布 `{m40['benign_clone_grayzone']['scores']}`",
        "",
        "## 4. 證據合約一致性與系統效能",
        f"- 無 OCR 時誤標 `[Visual_OCR]`：{ec['no_ocr_visual_leak']} / {ec['no_ocr_samples']}（目標 0%）",
        f"- 有 OCR 時獨立產出 `[Visual_OCR]`：{ec['with_ocr_visual_present']} / {ec['with_ocr_samples']}",
        f"- 端到端耗時：平均 {m40['latency_ms']['mean']} ms｜中位數 {m40['latency_ms']['median']} ms｜P95 {m40['latency_ms']['p95']} ms",
        "",
        "| 工具名稱 | 成功次數 | 略過次數 | 失敗次數 | 略過率 | 成功平均耗時 (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for tname, info in m40["tool_summary"].items():
        md_lines.append(
            f"| `{tname}` | {info['success']} | {info['skipped']} | {info['error']} | "
            f"{info['skip_rate']*100:.1f}% | {info['avg_ms_on_success']} |"
        )

    if m40["misclassified"]:
        md_lines += ["", "## 5. 誤判案例清單（`>= 40`）"]
        for mc in m40["misclassified"]:
            md_lines.append(f"- **{mc['type']}** `{mc['id']}` (score={mc['score']}, {mc['level']}): {mc['url']}")

    summary_path = run_dir / "summary.md"
    summary_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
    print("\n".join(md_lines))
    print(f"\n✅ 已輸出統計報表：{summary_path}")


def build_ablation_review_artifacts(
    run_dir: Path,
    target_rows: list[dict[str, Any]],
    variant: str,
) -> tuple[Path, Path]:
    """依據 ablation_<variant>/*.json 與原凍結截圖，產出視覺化審查表與對照 CSV（免重跑 LLM）。"""
    snap_dir = run_dir / "snapshots"
    shot_dir = run_dir / "screenshots"
    ab_dir = run_dir / f"ablation_{variant}"
    csv_out = run_dir / f"ablation_{variant}_review.csv"
    html_out = run_dir / f"ablation_{variant}_review.html"

    rows: list[dict[str, Any]] = []
    cards_html: list[str] = []

    for r in target_rows:
        cid = r["id"]
        ab_file = ab_dir / f"{cid}.json"
        snap_file = snap_dir / f"{cid}.json"
        if not ab_file.exists():
            continue

        ab_data = json.loads(ab_file.read_text(encoding="utf-8"))
        snap_data = json.loads(snap_file.read_text(encoding="utf-8")) if snap_file.exists() else {}
        cap = snap_data.get("capture_meta") or {}
        report = ab_data["report"]

        shot_rel = f"screenshots/{cid}.jpg"
        has_shot = (shot_dir / f"{cid}.jpg").exists()

        ocr_info = report.get("ocr_info") or {}
        ocr_boxes = len(ocr_info.get("detected_boxes") or [])
        dom_info = report.get("domain_info") or {}
        ssl_info = report.get("ssl_info") or {}

        orig_score = ab_data.get("orig_score")
        new_score = report.get("risk_score")
        level = report.get("risk_level", "error")
        badge_cls = f"badge-{level}"
        delta_txt = (
            f"{int(new_score) - int(orig_score):+d}"
            if orig_score is not None and new_score is not None
            else "N/A"
        )

        rows.append(
            {
                "id": cid,
                "group": r.get("group", ""),
                "subgroup": r.get("subgroup", ""),
                "human_label": r.get("human_label", ""),
                "url": r.get("url", ""),
                "orig_score": orig_score if orig_score is not None else "",
                "new_score": new_score if new_score is not None else "",
                "score_delta": delta_txt,
                "risk_level": level,
                "ext_tier": get_extension_tier(new_score),
                "brand_mismatch": report.get("brand_identity_mismatch", False),
                "claimed_brand": report.get("claimed_brand") or "",
                "registered_domain": dom_info.get("registered_domain") or "",
                "ssl_level": ssl_info.get("validation_level") or "",
                "ocr_boxes": ocr_boxes,
                "wall_ms": ab_data.get("wall_ms", 0),
                "notes": r.get("notes", ""),
            }
        )

        ev_items = "".join(
            f"<li><strong>[{html.escape(str(e.get('category', '')))} / "
            f"{html.escape(str(e.get('severity', '')))}]</strong> "
            f"{html.escape(str(e.get('title', '')))}: "
            f"{html.escape(str(e.get('detail', '')))}</li>"
            for e in (report.get("evidences") or [])
        )
        img_block = (
            f'<a href="{shot_rel}" target="_blank"><img src="{shot_rel}" alt="{html.escape(cid)}" /></a>'
            if has_shot
            else '<div class="no-img">無截圖</div>'
        )
        cards_html.append(
            f"""
            <div class="card">
              <div class="card-head">
                <div>
                  <span class="cid">{html.escape(cid)}</span>
                  <span class="tag">{html.escape(str(r.get("group", "")))} / {html.escape(str(r.get("subgroup", "")))}</span>
                  <span class="tag hint">人工標註：{html.escape(str(r.get("human_label", "")))}</span>
                </div>
                <div class="score {badge_cls}">
                  {html.escape(str(orig_score))} → {html.escape(str(new_score))} ({html.escape(delta_txt)})｜{html.escape(level)}
                </div>
              </div>
              <div class="url">{html.escape(str(r.get("url", "")))}</div>
              <div class="grid">
                <div class="shot">{img_block}</div>
                <div class="meta">
                  <div><b>擷取狀態：</b>HTTP {html.escape(str(cap.get("http_status")))}｜標題：{html.escape(str(cap.get("page_title") or "（無）"))}</div>
                  <div><b>宣稱品牌：</b>{html.escape(str(report.get("claimed_brand") or "無"))}｜<b>品牌對撞：</b>{html.escape(str(report.get("brand_identity_mismatch")))}｜<b>OCR：</b>{ocr_boxes} 區</div>
                  <div><b>真實身分：</b>{html.escape(str(report.get("verified_identity") or "—"))}</div>
                  <div class="summary"><b>摘要：</b>{html.escape(str(report.get("executive_summary") or "—"))}</div>
                  <ul class="ev">{ev_items}</ul>
                </div>
              </div>
            </div>
            """
        )

    if rows:
        with csv_out.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(rows)

    doc = f"""<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8" />
<title>CERA 凍結重測審查表 ({html.escape(variant)})</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans TC", sans-serif; background: #f3f4f6; margin: 20px; color: #111827; }}
  h1 {{ margin-bottom: 6px; }}
  .guide {{ background: #fff; border: 1px solid #d1d5db; border-radius: 8px; padding: 12px 16px; margin-bottom: 18px; font-size: 13px; }}
  .card {{ background: #fff; border: 1px solid #d1d5db; border-radius: 10px; padding: 14px; margin-bottom: 16px; }}
  .card-head {{ display: flex; justify-content: space-between; align-items: center; gap: 10px; }}
  .cid {{ font-weight: 800; font-size: 15px; margin-right: 8px; }}
  .tag {{ background: #e5e7eb; padding: 2px 8px; border-radius: 999px; font-size: 12px; margin-right: 6px; }}
  .hint {{ background: #dbeafe; color: #1e40af; }}
  .score {{ font-weight: 700; padding: 4px 10px; border-radius: 6px; font-size: 13px; }}
  .badge-safe {{ background: #dcfce7; color: #166534; }}
  .badge-suspicious {{ background: #fef9c3; color: #854d0e; }}
  .badge-high_risk {{ background: #fee2e2; color: #991b1b; }}
  .badge-error {{ background: #e5e7eb; color: #374151; }}
  .url {{ font-family: monospace; font-size: 12px; color: #4b5563; word-break: break-all; margin: 6px 0 10px; }}
  .grid {{ display: grid; grid-template-columns: 380px 1fr; gap: 14px; align-items: start; }}
  .shot img {{ width: 100%; border: 1px solid #d1d5db; border-radius: 6px; }}
  .no-img {{ height: 210px; display: flex; align-items: center; justify-content: center; background: #f9fafb; border: 1px dashed #9ca3af; border-radius: 6px; color: #6b7280; }}
  .meta {{ font-size: 13px; line-height: 1.5; }}
  .summary {{ margin: 8px 0; padding: 8px; background: #f9fafb; border-radius: 6px; }}
  .ev {{ margin: 6px 0 0; padding-left: 18px; font-size: 12px; color: #374151; }}
  .ev li {{ margin-bottom: 4px; }}
</style>
</head>
<body>
  <h1>CERA 凍結快照重測審查表：{html.escape(variant)}（共 {len(rows)} 筆）</h1>
  <div class="guide">
    右上角分數格式為 <code>修改前 (full) → 修改後 ({html.escape(variant)}) (變化量)｜新風險等級</code>，截圖沿用原凍結快照。
  </div>
  {"".join(cards_html)}
</body>
</html>"""
    html_out.write_text(doc, encoding="utf-8")
    return html_out, csv_out


def cmd_ablation(args: argparse.Namespace) -> None:
    """從已凍結快照重播指定消融組，確保不因網站事後下架影響公平比較。"""
    run_dir = Path(args.run_dir)
    csv_path = run_dir / "review.csv"
    snap_dir = run_dir / "snapshots"
    shot_dir = run_dir / "screenshots"
    variant = args.variant

    if not csv_path.exists():
        print(f"找不到 {csv_path}，請先執行 collect 並完成人工標註。")
        sys.exit(1)

    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    # 僅針對人工確認有效（非 dead_or_blocked、非空）的樣本做消融，節省時間與 API 次數
    target_rows = [
        r for r in rows if (r.get("human_label") or "").strip() in ("active_phishing", "benign_official", "benign_lots")
    ]
    if not target_rows:
        print("找不到已標註為 active_phishing / benign_official / benign_lots 的樣本，請先填寫 review.csv。")
        sys.exit(1)

    ab_dir = run_dir / f"ablation_{variant}"
    ab_dir.mkdir(parents=True, exist_ok=True)
    print(f"=== 凍結快照消融實驗：{variant}（共 {len(target_rows)} 筆存活樣本）===")

    for idx, row in enumerate(target_rows, start=1):
        cid = row["id"]
        out_file = ab_dir / f"{cid}.json"
        if args.resume and out_file.exists():
            print(f"[{idx}/{len(target_rows)}] ⏭️ 略過已完成：{cid}")
            continue

        snap = json.loads((snap_dir / f"{cid}.json").read_text(encoding="utf-8"))
        orig_report = snap["report"]
        cap = snap["capture_meta"]

        screenshot_b64: Optional[str] = None
        shot_file = shot_dir / f"{cid}.jpg"
        if variant != "no_ocr" and shot_file.exists():
            screenshot_b64 = base64.b64encode(shot_file.read_bytes()).decode("ascii")

        req = AnalyzeRequest(
            url=snap["url"],
            page_title=cap.get("page_title"),
            screenshot_base64=screenshot_b64,
            html_content=snap.get("html_content"),
            source="api",
        )

        # 凍結網路層工具回傳，避免連回原始釣魚站或受網路波動影響
        dom_fixture = DomainTraceResult(**orig_report["domain_info"])
        if variant == "full_replay":
            # 套用新版 domain_tracer 規則重算網址異常訊號，避免沿用舊快照的 LOTS 外溢雜訊
            dom_fixture = dom_fixture.model_copy(
                update={
                    "suspicious_url_signals": build_url_signals(
                        original_url=dom_fixture.original_url,
                        final_url=dom_fixture.final_url,
                        redirect_chain=dom_fixture.redirect_chain,
                        page_title=cap.get("page_title"),
                    )
                }
            )
        ssl_fixture = SSLInspectionResult(**orig_report["ssl_info"])
        ct_fixture = (
            CTLogResult(**orig_report["ct_logs"])
            if orig_report.get("ct_logs")
            else CTLogResult(domain=dom_fixture.registered_domain or "", error="frozen: not originally queried")
        )
        form_fixture = (
            FormScanResult(**orig_report["form_info"])
            if orig_report.get("form_info")
            else FormScanResult(error="frozen: not originally queried")
        )

        with ExitStack() as stack:
            stack.enter_context(patch("backend.agent.orchestrator.trace_domain", return_value=dom_fixture))
            stack.enter_context(patch("backend.agent.orchestrator.inspect_ssl", return_value=ssl_fixture))
            stack.enter_context(patch("backend.agent.orchestrator.query_ct_logs", return_value=ct_fixture))
            stack.enter_context(patch("backend.agent.orchestrator.scan_forms", return_value=form_fixture))
            if variant == "no_brand_verifier":
                stack.enter_context(
                    patch(
                        "backend.agent.orchestrator.should_verify_brand",
                        return_value=(False, "ablation: brand_verifier disabled"),
                    )
                )

            t0 = time.perf_counter()
            new_report = orchestrator.analyze(req)
            wall_ms = round((time.perf_counter() - t0) * 1000)

        out_file.write_text(
            json.dumps(
                {
                    "id": cid,
                    "variant": variant,
                    "wall_ms": wall_ms,
                    "orig_score": orig_report.get("risk_score"),
                    "new_score": new_report.risk_score,
                    "report": new_report.model_dump(mode="json"),
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        print(
            f"[{idx}/{len(target_rows)}] {cid}: full={orig_report.get('risk_score')} -> "
            f"{variant}={new_report.risk_score} ({new_report.risk_level}) | {wall_ms} ms",
            flush=True,
        )

        if is_non_retryable_report(new_report):
            print(f"🛑 偵測到不可重試錯誤（{new_report.stage2_error}），立即中止消融實驗！")
            break
        if idx < len(target_rows) and args.delay > 0:
            time.sleep(args.delay)

    # 輸出 full vs ablation 比較表
    def load_full(cid: str) -> Optional[tuple[dict[str, Any], int]]:
        p = snap_dir / f"{cid}.json"
        if not p.exists():
            return None
        d = json.loads(p.read_text(encoding="utf-8"))
        return d["report"], int(d.get("wall_ms") or 0)

    def load_ab(cid: str) -> Optional[tuple[dict[str, Any], int]]:
        p = ab_dir / f"{cid}.json"
        if not p.exists():
            return None
        d = json.loads(p.read_text(encoding="utf-8"))
        return d["report"], int(d.get("wall_ms") or 0)

    m_full = _compute_metrics_from_reports(target_rows, load_full, threshold=40)
    m_ab = _compute_metrics_from_reports(target_rows, load_ab, threshold=40)

    cm_full = m_full["confusion_matrix"]
    cm_ab = m_ab["confusion_matrix"]
    comp_lines = [
        f"# CERA 消融／重測實驗對照：`full` vs. `{variant}`（`risk_score >= 40`）",
        "",
        "| 指標 | `full`（修改前） | `" + variant + "` | 變化量 |",
        "| :--- | :---: | :---: | :---: |",
        f"| Confusion Matrix (TP/TN/FP/FN) | {cm_full['TP']}/{cm_full['TN']}/{cm_full['FP']}/{cm_full['FN']} | {cm_ab['TP']}/{cm_ab['TN']}/{cm_ab['FP']}/{cm_ab['FN']} | — |",
        f"| Accuracy | {m_full['accuracy']*100:.2f}% | {m_ab['accuracy']*100:.2f}% | {(m_ab['accuracy']-m_full['accuracy'])*100:+.2f}% |",
        f"| Precision | {m_full['precision']*100:.2f}% | {m_ab['precision']*100:.2f}% | {(m_ab['precision']-m_full['precision'])*100:+.2f}% |",
        f"| Recall | {m_full['recall']*100:.2f}% | {m_ab['recall']*100:.2f}% | {(m_ab['recall']-m_full['recall'])*100:+.2f}% |",
        f"| F1-Score | {m_full['f1']*100:.2f}% | {m_ab['f1']*100:.2f}% | {(m_ab['f1']-m_full['f1'])*100:+.2f}% |",
        f"| Overall FPR | {m_full['fpr_overall']*100:.2f}% | {m_ab['fpr_overall']*100:.2f}% | {(m_ab['fpr_overall']-m_full['fpr_overall'])*100:+.2f}% |",
        f"| LOTS FPR | {m_full['lots_hard_negative']['fpr']*100:.2f}% | {m_ab['lots_hard_negative']['fpr']*100:.2f}% | {(m_ab['lots_hard_negative']['fpr']-m_full['lots_hard_negative']['fpr'])*100:+.2f}% |",
        f"| 平均耗時 (ms) | {m_full['latency_ms']['mean']} | {m_ab['latency_ms']['mean']} | {m_ab['latency_ms']['mean']-m_full['latency_ms']['mean']:+.1f} |",
    ]
    if m_ab["misclassified"]:
        comp_lines += ["", f"## `{variant}` 剩餘誤判案例（`>= 40`）"]
        for mc in m_ab["misclassified"]:
            comp_lines.append(f"- **{mc['type']}** `{mc['id']}` (score={mc['score']}, {mc['level']}): {mc['url']}")
    else:
        comp_lines += ["", f"## `{variant}` 剩餘誤判案例（`>= 40`）", "- 無（0 FP / 0 FN）"]

    comp_md = "\n".join(comp_lines)
    comp_path = run_dir / f"ablation_{variant}_summary.md"
    comp_path.write_text(comp_md + "\n", encoding="utf-8")
    (run_dir / f"ablation_{variant}_metrics.json").write_text(
        json.dumps({"full": m_full, variant: m_ab}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    review_html, review_csv = build_ablation_review_artifacts(run_dir, target_rows, variant)
    print("\n" + comp_md)
    print(f"\n✅ 已輸出消融報告：{comp_path}")
    print(f"✅ 已輸出視覺審查表：{review_html}")
    print(f"✅ 已輸出對照標註檔：{review_csv}")


def main() -> None:
    parser = argparse.ArgumentParser(description="CERA 真實網址實證評估與凍結快照消融工具")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_col = sub.add_parser("collect", help="以無頭 Playwright 採集截圖與 HTML 並執行 CERA 分析")
    p_col.add_argument("--dataset", default="eval/wild_dataset.json", help="資料集 JSON 路徑")
    p_col.add_argument("--group", choices=["all", "phishing", "benign"], default="all")
    p_col.add_argument("--ids", default="", help="僅執行指定 ID（以逗號分隔，適合先小規模抽測）")
    p_col.add_argument("--out-dir", default="", help="指定輸出目錄（搭配 --resume 續跑用）")
    p_col.add_argument("--resume", action="store_true", help="略過輸出目錄內已完成的樣本")
    p_col.add_argument("--delay", type=float, default=2.0, help="每筆分析間隔秒數")
    p_col.add_argument("--playwright-timeout-ms", type=int, default=15000, help="單頁載入逾時毫秒")

    p_score = sub.add_parser("score", help="依據人工標註之 review.csv 計算量化指標")
    p_score.add_argument("--run-dir", required=True, help="collect 產生的輸出目錄路徑")

    p_ab = sub.add_parser("ablation", help="從凍結快照重播消融或規則更新後重測實驗")
    p_ab.add_argument("--run-dir", required=True, help="collect 產生的輸出目錄路徑")
    p_ab.add_argument("--csv", default="", help="選填：指定人工標註 CSV 路徑（預設使用 run-dir 內的 review.csv）")
    p_ab.add_argument("--variant", choices=["no_ocr", "no_brand_verifier", "full_replay"], required=True)
    p_ab.add_argument("--resume", action="store_true", help="略過已完成的消融樣本")
    p_ab.add_argument("--delay", type=float, default=1.5, help="每筆間隔秒數")

    args = parser.parse_args()
    if args.cmd == "collect":
        cmd_collect(args)
    elif args.cmd == "score":
        cmd_score(args)
    elif args.cmd == "ablation":
        cmd_ablation(args)


if __name__ == "__main__":
    main()