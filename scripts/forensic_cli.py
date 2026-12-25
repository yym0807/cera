import argparse
import base64
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

# 確保從專案根目錄直接執行 python scripts/forensic_cli.py 時可正確匯入 backend
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.schemas import AnalyzeRequest, ForensicReport
from backend.tools.ssrf_guard import check_url_ssrf, read_response_text_limited

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
SNAPSHOT_DIR = ROOT_DIR / "mock_phishing_sites"
PROBE_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
}


def _slugify_filename(url: str) -> str:
    host = (urlparse(url).hostname or "unknown").lower()
    slug = re.sub(r"[^a-z0-9._-]+", "_", host).strip("_")
    return slug[:60] or "site"


def _probe_live_url(
    url: str, timeout: float = 5.0, max_redirects: int = 8, max_bytes: int = 512 * 1024
) -> tuple[bool, Optional[str]]:
    """
    輕量探測目標是否存活（純文字 GET，不執行任何 JS；含逐跳反 SSRF 檢查與大小上限），
    若回傳 HTTP 200~399 則順便抽出網頁 <title> 供跨模態比對。
    """
    current_url = url.strip()
    blocked, _, _ = check_url_ssrf(current_url, allow_private=False)
    if blocked:
        return False, None

    try:
        with httpx.Client(
            timeout=timeout, follow_redirects=False, verify=False
        ) as client:
            for _ in range(max_redirects):
                with client.stream("GET", current_url, headers=PROBE_HEADERS) as resp:
                    if resp.is_redirect and "location" in resp.headers:
                        next_url = urljoin(current_url, resp.headers["location"])
                        hop_blocked, _, _ = check_url_ssrf(next_url, allow_private=False)
                        if hop_blocked or next_url == current_url:
                            return False, None
                        current_url = next_url
                        continue
                    if not (200 <= resp.status_code < 400):
                        return False, None
                    content_type = resp.headers.get("content-type", "").lower()
                    body_text = read_response_text_limited(resp, max_bytes=max_bytes)
                    if "text/html" not in content_type and len(body_text) < 200:
                        return False, None

                    soup = BeautifulSoup(body_text, "html.parser")
                    title_tag = soup.find("title")
                    page_title = title_tag.get_text(" ", strip=True)[:120] if title_tag else None
                    return True, page_title
            return False, None
    except Exception:
        return False, None


def _try_playwright_screenshot(url: str) -> Optional[str]:
    """選配：嘗試使用 Playwright 乾淨無痕環境截圖（含反 SSRF 檢查與 route 攔截）並回傳 Base64。"""
    blocked, reason, _ = check_url_ssrf(url, allow_private=False, fail_closed_on_dns_error=True)
    if blocked:
        print(f"  [略過自動截圖] {reason}")
        return None
    try:
        from backend.tools.visual_ocr import _capture_with_playwright

        png_bytes = _capture_with_playwright(url, timeout_ms=10000)
        return base64.b64encode(png_bytes).decode("ascii")
    except Exception as e:
        print(f"  [略過自動截圖] Playwright 未安裝或連線逾時：{e}")
        return None


def fetch_live_openphish_targets(
    limit: int = 2, max_probe: int = 35
) -> list[tuple[str, Optional[str]]]:
    """從 OpenPhish 公開清單篩選出目前存活的 HTTPS 網域釣魚站。"""
    print(f"[*] 正在下載 OpenPhish 即時清單: {OPENPHISH_FEED_URL}")
    with httpx.Client(timeout=15.0, follow_redirects=True) as client:
        resp = client.get(OPENPHISH_FEED_URL, headers=PROBE_HEADERS)
        resp.raise_for_status()
        raw_lines = [line.strip() for line in resp.text.splitlines() if line.strip()]

    # 優先挑 HTTPS 且非純 IP 位址的目標（能同時測 SSL、WHOIS 與 CT Logs）
    candidates: list[str] = []
    seen_hosts: set[str] = set()
    for line in raw_lines:
        if not line.startswith("https://"):
            continue
        host = (urlparse(line).hostname or "").lower()
        if not host or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host):
            continue
        if host in seen_hosts:
            continue
        seen_hosts.add(host)
        candidates.append(line)

    live_targets: list[tuple[str, Optional[str]]] = []
    print(f"[*] 共取得 {len(candidates)} 筆不重複 HTTPS 候選，開始輕量探測存活站點（上限 {max_probe} 筆）...")

    for idx, url in enumerate(candidates[:max_probe], start=1):
        alive, title = _probe_live_url(url)
        if alive:
            print(f"  [+] 發現存活目標 #{len(live_targets) + 1}: {url} | 標題: {title or '(無標題)'}")
            live_targets.append((url, title))
            if len(live_targets) >= limit:
                break
        elif idx % 10 == 0:
            print(f"  ...已探測 {idx} 筆，目前找到 {len(live_targets)} 筆存活目標")

    return live_targets


def save_snapshot(
    report: ForensicReport,
    source_type: str,
    screenshot_b64: Optional[str] = None,
) -> Path:
    """將完整鑑識報告與選配截圖存成 JSON 快照，供日後 Streamlit 離線重播。"""
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    filename = f"{ts}_{_slugify_filename(report.url)}.json"
    out_path = SNAPSHOT_DIR / filename

    payload = {
        "case_id": out_path.stem,
        "source_type": source_type,
        "saved_at_utc": datetime.now(timezone.utc).isoformat(),
        "screenshot_base64": screenshot_b64,
        "report": report.model_dump(),
    }
    out_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    return out_path


def print_report_summary(report: ForensicReport) -> None:
    print("\n" + "=" * 68)
    print(f"目標網址 ：{report.url}")
    print(f"風險評分 ：{report.risk_score} / 100  [{report.risk_level.upper()}]")
    print(f"宣稱品牌 ：{report.claimed_brand or '未識別'}")
    print(f"真實身分 ：{report.verified_identity or '未知'}")
    print(f"身分矛盾 ：{report.brand_identity_mismatch}")
    print(f"總結建議 ：{report.executive_summary}")
    print("-" * 68)
    print("關鍵證據：")
    for ev in report.evidences:
        print(f"  - [{ev.severity.upper()}][{ev.category}] {ev.title}：{ev.detail}")
    print("-" * 68)
    print("工具軌跡：")
    for tr in report.tool_traces:
        print(f"  - ({tr.stage}) {tr.tool_name} [{tr.status}, {tr.duration_ms}ms]: {tr.summary}")
    print("=" * 68 + "\n")


def run_single_target(
    url: str,
    page_title: Optional[str] = None,
    screenshot_path: Optional[str] = None,
    capture_playwright: bool = False,
    should_save: bool = False,
    source_type: str = "manual",
) -> ForensicReport:
    target_url = url.strip()
    if "://" not in target_url:
        target_url = f"https://{target_url}"

    # 若手動測試未提供標題，先輕量抓取一次純文字 <title>
    if not page_title:
        _, detected_title = _probe_live_url(target_url, timeout=5.0)
        page_title = detected_title

    screenshot_b64: Optional[str] = None
    if screenshot_path:
        img_file = Path(screenshot_path)
        if not img_file.exists():
            raise FileNotFoundError(f"找不到截圖檔案: {img_file}")
        screenshot_b64 = base64.b64encode(img_file.read_bytes()).decode("ascii")
    elif capture_playwright:
        print(f"[*] 嘗試以無痕 Playwright 擷取畫面: {target_url}")
        screenshot_b64 = _try_playwright_screenshot(target_url)

    print(f"[*] 開始執行 CERA 雙階段鑑識: {target_url}")
    from backend.agent.orchestrator import orchestrator
    req = AnalyzeRequest(
        url=target_url,
        page_title=page_title,
        screenshot_base64=screenshot_b64,
        source="api",
    )
    report = orchestrator.analyze(req)
    print_report_summary(report)

    if should_save:
        saved_path = save_snapshot(report, source_type=source_type, screenshot_b64=screenshot_b64)
        print(f"✅ 快照已保存至: {saved_path}")

    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="CERA 命令列鑑識與真實釣魚連結採集工具"
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--openphish",
        type=int,
        metavar="N",
        help="從 OpenPhish 抓取 N 筆目前存活的 HTTPS 釣魚連結（預設僅輸出清單供 Dashboard 測試）",
    )
    group.add_argument(
        "--url",
        type=str,
        help="直接輸入你要測試的單一網址（不經瀏覽器，純 Python 後端掃描）",
    )
    parser.add_argument(
        "--max-probe",
        type=int,
        default=40,
        help="使用 --openphish 時最多探測幾筆候選網址（預設 40）",
    )
    parser.add_argument(
        "--analyze",
        action="store_true",
        help="搭配 --openphish 使用：找到連結後一併於後端執行完整鑑識並存成快照",
    )
    parser.add_argument("--title", type=str, default=None, help="手動指定網頁標題（選填）")
    parser.add_argument(
        "--screenshot",
        type=str,
        default=None,
        help="附加本機截圖檔路徑（PNG/JPG）一併跑 RapidOCR 跨模態分析（選填）",
    )
    parser.add_argument(
        "--capture",
        action="store_true",
        help="啟用 Playwright 無頭瀏覽器自動截圖（需已安裝 playwright 與 chromium）",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="將 --url 單筆測試結果一併存進 mock_phishing_sites/ 作為離線快照",
    )

    args = parser.parse_args()

    if args.openphish:
        targets = fetch_live_openphish_targets(
            limit=max(1, args.openphish),
            max_probe=max(args.openphish, args.max_probe),
        )
        if not targets:
            print("[!] 本次探測未找到存活的 HTTPS 釣魚站，請提高 --max-probe 或稍後重試。")
            return

        print("\n" + "=" * 68)
        print(f"已找到 {len(targets)} 筆存活 HTTPS 釣魚連結（可直接複製至 Dashboard 測試）：")
        print("=" * 68)
        for idx, (url, title) in enumerate(targets, start=1):
            print(f"[{idx}] 網址：{url}")
            print(f"    標題：{title or '(無標題)'}")
        print("=" * 68 + "\n")

        # 預設到此結束，不呼叫後端分析；只有明確加 --analyze 才自動跑完並存快照
        if not args.analyze:
            return

        for url, title in targets:
            run_single_target(
                url=url,
                page_title=title,
                capture_playwright=args.capture,
                should_save=True,
                source_type="openphish",
            )
    else:
        run_single_target(
            url=args.url,
            page_title=args.title,
            screenshot_path=args.screenshot,
            capture_playwright=args.capture,
            should_save=args.save,
            source_type="manual",
        )


if __name__ == "__main__":
    main()