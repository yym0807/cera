import ipaddress
import re
import socket
import unicodedata
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import unquote, urljoin, urlparse

import httpx
import tldextract
import whois

from backend.schemas import DomainTraceResult
from backend.tools.ssrf_guard import (
    check_ssrf_blocked as _check_ssrf_blocked,
    check_url_ssrf,
)

# 常見高風險／免洗濫用 TLD（可依台灣與國際詐騙趨勢持續擴充）
HIGH_RISK_TLDS = {
    "xyz", "top", "click", "loan", "tk", "ml", "ga", "cf", "gq",
    "icu", "vip", "buzz", "work", "support", "surf", "rest", "fit",
}

# 常見遭偽冒品牌關鍵字（用於偵測「子網域出現品牌名，但主網域並非該品牌」）
IMPERSONATED_BRANDS = {
    "google", "apple", "microsoft", "paypal", "amazon", "netflix",
    "facebook", "instagram", "line", "shopee", "momoshop", "pchome",
    "esunbank", "ctbcbank", "cathaybk", "taishinbank", "firstbank",
    "post", "chunghwa", "fetnet", "taiwanmobile",
}

# 常見被釣魚集團濫用的免費靜態託管／文件／建站平台（LOTS）
SHARED_HOSTING_DOMAINS = {
    "gitbook.io",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "webflow.io",
    "wixsite.com",
    "sites.google.com",
    "blogspot.com",
    "firebaseapp.com",
    "web.app",
    "notion.site",
    "canva.site",
    "r2.dev",
    "azurewebsites.net",
    "herokuapp.com",
}

# 允許與拉丁字母正常混排的東亞文字腳本（避免中英、日英正常雙語標題誤報）
_BENIGN_NON_LATIN_SCRIPTS = {
    "CJK", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO", "IDEOGRAPHIC",
}


def detect_mixed_script_obfuscation(text: Optional[str]) -> list[str]:
    """
    偵測單一詞彙中夾雜「拉丁字母 + 異質非 CJK 字母（如 Loᘜin*、西里爾同形字）」
    或藏有不可見格式字元 (Cf) 的混淆攻擊，回傳可疑詞彙清單。
    """
    if not text or not text.strip():
        return []

    suspicious_tokens: list[str] = []
    tokens = re.split(r"[\s/\\|:;,()\[\]{}<>\"'?!]+", text)

    for token in tokens:
        if not token:
            continue
        has_latin = False
        exotic_scripts: set[str] = set()
        has_invisible = False

        for ch in token:
            cat = unicodedata.category(ch)
            if cat == "Cf":  # 零寬空白、方向控制等不可見格式字元
                has_invisible = True
                continue
            if not cat.startswith("L"):  # 略過數字與 ®、™、* 等符號
                continue
            char_name = unicodedata.name(ch, "")
            script = char_name.split(" ", 1)[0] if char_name else "UNKNOWN"
            if script == "LATIN":
                has_latin = True
            elif script not in _BENIGN_NON_LATIN_SCRIPTS:
                exotic_scripts.add(script)

        if (has_latin and exotic_scripts) or (has_latin and has_invisible):
            clean_tok = token[:40]
            if clean_tok not in suspicious_tokens:
                suspicious_tokens.append(clean_tok)

    return suspicious_tokens

def _normalize_url(raw_url: str) -> str:
    target = raw_url.strip()
    if not target:
        return ""
    if "://" not in target:
        target = f"https://{target}"
    return target


def _analyze_url_signals(
    url: str,
    ext: tldextract.ExtractResult,
    is_initial_redirect_source: bool = False,
) -> list[str]:
    """萃取 URL 結構與網域層級的疑似混淆／釣魚特徵。"""
    signals: list[str] = []
    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    # 1. 直接使用純 IP 位址作為網址
    try:
        ipaddress.ip_address(hostname)
        signals.append(f"直接使用純 IP 位址架站 ({hostname})，缺乏正式品牌網域")
    except ValueError:
        pass

    # 2. 網址含 @ 符號（利用瀏覽器忽略 @ 前方字串的視覺欺騙手法）
    if "@" in (parsed.netloc or ""):
        signals.append("網址包含 '@' 符號，疑似利用權限語法隱藏真實跳轉網域")

    # 3. Punycode 國際化域名同形異義字攻擊 (IDN Homograph)
    if "xn--" in hostname.lower():
        signals.append(f"網域包含 Punycode 編碼 ({hostname})，疑似視覺同形字偽冒")

    # 4. 高風險免洗 TLD
    suffix_parts = ext.suffix.lower().split(".")
    if any(part in HIGH_RISK_TLDS for part in suffix_parts):
        signals.append(f"使用高風險／高濫用率頂級網域 (.{ext.suffix})")

    # 5. 異常多層子網域（常見於免費託管或刻意把假品牌塞進左側）
    if ext.subdomain:
        sub_labels = [s for s in ext.subdomain.split(".") if s]
        if len(sub_labels) >= 3:
            signals.append(f"子網域層級異常過多 ({len(sub_labels)} 層: {ext.subdomain})")

    # 6. 子網域或路徑夾帶知名品牌關鍵字，但註冊主網域並非該品牌
    reg_domain = ext.domain.lower()
    sub_and_path = f"{ext.subdomain}.{parsed.path}".lower()
    for brand in IMPERSONATED_BRANDS:
        if brand in sub_and_path and brand != reg_domain:
            if is_initial_redirect_source:
                signals.append(
                    f"[初始轉址來源] 原始網址子網域或路徑包含品牌關鍵字 '{brand}'"
                    f"（來源主網域為 '{ext.top_domain_under_public_suffix}'），請以最終落地網域作為主要身分依據"
                )
            else:
                signals.append(
                    f"網址子網域或路徑包含品牌關鍵字 '{brand}'，但實際註冊主網域為 '{ext.top_domain_under_public_suffix}'"
                )
            break

    # 7. 免費／共享公有託管平台（LOTS）偵測
    reg_full = (ext.top_domain_under_public_suffix or "").lower()
    host_lower = hostname.lower()
    for platform in SHARED_HOSTING_DOMAINS:
        if reg_full == platform or host_lower == platform or host_lower.endswith(f".{platform}"):
            if is_initial_redirect_source:
                signals.append(
                    f"[初始轉址來源] 原始連結來自共享／免費公有平台（{platform}），"
                    "目前已跳轉至最終落地網域；以下 WHOIS 網齡、SSL 憑證與 CT Logs 反映的是最終落地網域本身"
                )
            else:
                signals.append(
                    f"託管於共享／免費公有平台（{platform}）："
                    "網域年齡、萬用 SSL 憑證與 CT Logs 僅代表平台本身，無法證明子網域內容之品牌真實性"
                )
            break

    # 8. URL 主機名與路徑是否夾雜非 ASCII 異質字元混排
    url_obfuscated = detect_mixed_script_obfuscation(unquote(f"{hostname}{parsed.path}"))
    if url_obfuscated:
        signals.append(
            f"網址包含異質字元混排混淆（{', '.join(url_obfuscated[:3])}），疑似同形字規避偵測"
        )

    return signals


def build_url_signals(
    original_url: str,
    final_url: str,
    redirect_chain: list[str],
    page_title: Optional[str] = None,
) -> list[str]:
    """彙整初始網址與最終落點網址的混淆訊號（區分跨網域跳轉起點與落點，避免 LOTS 訊號外溢）。"""
    normalized = _normalize_url(original_url)
    final_norm = _normalize_url(final_url) if final_url else normalized
    init_ext = tldextract.extract(normalized)
    ext = tldextract.extract(final_norm)

    init_reg = (init_ext.top_domain_under_public_suffix or "").lower()
    final_reg = (ext.top_domain_under_public_suffix or "").lower()
    cross_domain_redirect = bool(init_reg and final_reg and init_reg != final_reg)

    raw_signals = _analyze_url_signals(
        normalized, init_ext, is_initial_redirect_source=cross_domain_redirect
    ) + _analyze_url_signals(
        final_norm, ext, is_initial_redirect_source=False
    )

    if len(redirect_chain) > 2:
        raw_signals.append(f"偵測到多層跳轉（共 {len(redirect_chain) - 1} 次轉址）")
    if cross_domain_redirect:
        raw_signals.append(
            f"跨網域轉址：從 '{init_ext.top_domain_under_public_suffix}' 跳轉至 '{ext.top_domain_under_public_suffix}'"
        )

    if page_title:
        title_obfuscated = detect_mixed_script_obfuscation(page_title)
        if title_obfuscated:
            raw_signals.append(
                f"網頁標題包含異質字元混排混淆（{', '.join(title_obfuscated[:3])}），疑似規避關鍵字審查"
            )

    return list(dict.fromkeys(raw_signals))


def _parse_whois_creation_date(raw_date) -> Optional[datetime]:
    """統一處理 python-whois 可能回傳 datetime、list 或字串的格式差異。"""
    if not raw_date:
        return None
    candidates = raw_date if isinstance(raw_date, list) else [raw_date]
    parsed_dates: list[datetime] = []

    for item in candidates:
        dt: Optional[datetime] = None
        if isinstance(item, datetime):
            dt = item
        elif isinstance(item, str):
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y.%m.%d"):
                try:
                    dt = datetime.strptime(item.strip()[:19], fmt)
                    break
                except ValueError:
                    continue
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            parsed_dates.append(dt)

    return min(parsed_dates) if parsed_dates else None


def _lookup_domain_age(registered_domain: str) -> tuple[Optional[str], Optional[int]]:
    """查詢主網域 WHOIS 建立時間與網域年齡（天）。"""
    if not registered_domain:
        return None, None
    try:
        w = whois.whois(registered_domain)
        created_dt = _parse_whois_creation_date(w.creation_date)
        if not created_dt:
            return None, None
        age_days = max(0, (datetime.now(timezone.utc) - created_dt).days)
        return created_dt.isoformat(), age_days
    except Exception:
        return None, None


def trace_domain(
    url: str,
    timeout: float = 6.0,
    max_redirects: int = 8,
    allow_private: bool = False,
    page_title: Optional[str] = None,
) -> DomainTraceResult:
    """
    手法 2：網域特徵、跳轉鏈與反 SSRF 追蹤工具。
    逐跳追蹤 HTTP Redirect（每跳皆做反 SSRF 檢查）、拆解網域結構並查詢 WHOIS 年齡。
    """
    normalized = _normalize_url(url)
    parsed_init = urlparse(normalized)

    # 初始網址協定與反 SSRF 檢查
    init_blocked, init_reason, _ = check_url_ssrf(normalized, allow_private=allow_private)
    if init_blocked:
        return DomainTraceResult(
            original_url=url,
            final_url=normalized,
            redirect_chain=[normalized],
            ssrf_blocked=True,
            error=init_reason,
        )

    # 手動逐跳追蹤 HTTP Redirect（使用 stream 不下載完整 body），防止短網址跳轉至內網 IP 的 SSRF 繞過
    current_url = normalized
    redirect_chain: list[str] = [current_url]
    trace_error: Optional[str] = None

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
    }

    try:
        # 停用憑證驗證以確保即使目標憑證過期／自簽，仍能完整追蹤跳轉目的地
        with httpx.Client(follow_redirects=False, timeout=timeout, verify=False) as client:
            for _ in range(max_redirects):
                with client.stream("GET", current_url, headers=headers) as resp:
                    if resp.is_redirect and "location" in resp.headers:
                        next_url = urljoin(current_url, resp.headers["location"])
                        hop_blocked, hop_reason, _ = check_url_ssrf(
                            next_url, allow_private=allow_private
                        )
                        if hop_blocked:
                            redirect_chain.append(next_url)
                            return DomainTraceResult(
                                original_url=url,
                                final_url=next_url,
                                redirect_chain=redirect_chain,
                                ssrf_blocked=True,
                                error=hop_reason,
                            )

                        redirect_chain.append(next_url)
                        if next_url == current_url:
                            break
                        current_url = next_url
                    else:
                        break
    except httpx.TimeoutException:
        trace_error = f"HTTP 連線逾時（超過 {timeout} 秒）"
    except httpx.RequestError as e:
        trace_error = f"HTTP 請求失敗: {e}"

    final_url = redirect_chain[-1]
    ext = tldextract.extract(final_url)
    registered_domain = ext.top_domain_under_public_suffix or (urlparse(final_url).hostname or "")

    # 彙整初始網址與最終落點網址的混淆訊號（區分跨網域跳轉起點與落點）
    dedup_signals = build_url_signals(
        original_url=normalized,
        final_url=final_url,
        redirect_chain=redirect_chain,
        page_title=page_title,
    )
    created_utc, age_days = _lookup_domain_age(ext.top_domain_under_public_suffix)

    return DomainTraceResult(
        original_url=url,
        final_url=final_url,
        redirect_chain=redirect_chain,
        subdomain=ext.subdomain,
        registered_domain=registered_domain,
        tld=ext.suffix,
        domain_created_utc=created_utc,
        domain_age_days=age_days,
        suspicious_url_signals=dedup_signals,
        ssrf_blocked=False,
        error=trace_error,
    )


if __name__ == "__main__":
    import json

    test_targets = [
        ("正常網站＋HTTP 轉 HTTPS 跳轉", "http://github.com"),
        ("高風險子網域偽冒與高危 TLD 測試", "https://login.paypal.com.verify-account.xyz/auth"),
        ("反 SSRF 安全測試（攔截本機位址）", "http://127.0.0.1:8000/admin"),
        ("反 SSRF 安全測試（攔截內網 IP）", "http://192.168.1.1/login"),
    ]

    for label, target_url in test_targets:
        print(f"\n{'=' * 20} {label}: {target_url} {'=' * 20}")
        result = trace_domain(target_url)
        print(json.dumps(result.model_dump(), indent=2, ensure_ascii=False))