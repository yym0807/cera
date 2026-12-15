import re
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx
import tldextract

from backend.schemas import CTLogResult

DEFAULT_HEADERS = {
    "User-Agent": "TrustLens-Forensic-Agent/0.1 (Academic Security Research)",
    "Accept": "application/json",
}


def _extract_target_domain(url_or_domain: str) -> str:
    """從網址或網域中萃取出註冊主網域（top_domain_under_public_suffix）。"""
    target = url_or_domain.strip()
    if not target:
        return ""
    if "://" not in target:
        target = f"https://{target}"
    ext = tldextract.extract(target)
    if ext.top_domain_under_public_suffix:
        return ext.top_domain_under_public_suffix.lower()
    return (urlparse(target).hostname or "").lower()


def _parse_issuer_label(issuer_name: str) -> str:
    """從 X.500 Issuer 字串中萃取出易讀的 CA 組織名稱（O 或 CN）。"""
    if not issuer_name:
        return "Unknown CA"
    org_match = re.search(r"(?:^|,\s*)O=([^,]+)", issuer_name)
    if org_match:
        return org_match.group(1).strip().strip('"')
    cn_match = re.search(r"(?:^|,\s*)CN=([^,]+)", issuer_name)
    if cn_match:
        return cn_match.group(1).strip().strip('"')
    return issuer_name[:60]


def _parse_iso_timestamp(raw_ts: Optional[str]) -> Optional[datetime]:
    """解析 ISO 格式時間字串並統一轉為 UTC。"""
    if not raw_ts:
        return None
    cleaned = raw_ts.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _query_crt_sh(domain: str, timeout: float) -> tuple[Optional[CTLogResult], Optional[str]]:
    """來源 1：查詢 crt.sh（包含完整歷史發證紀錄）。"""
    api_url = f"https://crt.sh/?q={domain}&output=json"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(api_url, headers=DEFAULT_HEADERS)
            if resp.status_code != 200:
                return None, f"HTTP {resp.status_code}"
            entries = resp.json()
    except httpx.TimeoutException:
        return None, f"逾時（>{timeout}s）"
    except Exception as e:
        return None, str(e)

    if not isinstance(entries, list) or not entries:
        return CTLogResult(domain=domain, total_certs_found=0), None

    unique_certs: dict[int, dict] = {}
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            continue
        cert_id = item.get("id") or item.get("min_cert_id") or idx
        unique_certs[cert_id] = item

    dates: list[datetime] = []
    issuers_seen: list[str] = []
    for cert in unique_certs.values():
        dt = _parse_iso_timestamp(cert.get("not_before")) or _parse_iso_timestamp(
            cert.get("entry_timestamp")
        )
        if dt is not None:
            dates.append(dt)

        issuer_label = _parse_issuer_label(str(cert.get("issuer_name", "")))
        if issuer_label and issuer_label not in issuers_seen:
            issuers_seen.append(issuer_label)

    return (
        CTLogResult(
            domain=domain,
            total_certs_found=len(unique_certs),
            earliest_cert_date=min(dates).isoformat() if dates else None,
            latest_cert_date=max(dates).isoformat() if dates else None,
            distinct_issuers=issuers_seen[:15],
            error=None,
        ),
        None,
    )


def _query_certspotter(domain: str, timeout: float) -> tuple[Optional[CTLogResult], Optional[str]]:
    """來源 2（備援）：查詢 SSLMate Cert Spotter 公開 API（高穩定度、僅含有效憑證）。"""
    api_url = "https://api.certspotter.com/v1/issuances"
    params = {
        "domain": domain,
        "match_wildcards": "true",
        "expand": "issuer",
    }
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(api_url, params=params, headers=DEFAULT_HEADERS)
            if resp.status_code != 200:
                return None, f"HTTP {resp.status_code}"
            entries = resp.json()
    except httpx.TimeoutException:
        return None, f"逾時（>{timeout}s）"
    except Exception as e:
        return None, str(e)

    if not isinstance(entries, list) or not entries:
        return CTLogResult(domain=domain, total_certs_found=0), None

    dates: list[datetime] = []
    issuers_seen: list[str] = []
    for item in entries:
        if not isinstance(item, dict):
            continue
        dt = _parse_iso_timestamp(item.get("not_before"))
        if dt is not None:
            dates.append(dt)

        issuer_obj = item.get("issuer")
        if isinstance(issuer_obj, dict):
            label = issuer_obj.get("friendly_name") or _parse_issuer_label(
                str(issuer_obj.get("name", ""))
            )
        else:
            label = _parse_issuer_label(str(issuer_obj or ""))

        if label and label not in issuers_seen:
            issuers_seen.append(label)

    return (
        CTLogResult(
            domain=domain,
            total_certs_found=len(entries),
            earliest_cert_date=min(dates).isoformat() if dates else None,
            latest_cert_date=max(dates).isoformat() if dates else None,
            distinct_issuers=issuers_seen[:15],
            error=None,
        ),
        None,
    )


def query_ct_logs(url_or_domain: str, timeout: float = 8.0) -> CTLogResult:
    """
    手法 1 進階：查詢憑證透明度（Certificate Transparency）發證紀錄。
    優先查詢 crt.sh（完整歷史），若遇限流／逾時則自動切換至 SSLMate Cert Spotter 備援。
    """
    domain = _extract_target_domain(url_or_domain)
    if not domain:
        return CTLogResult(
            domain="",
            error=f"無法解析有效的查詢網域: {url_or_domain}",
        )

    crt_res, crt_err = _query_crt_sh(domain, timeout=timeout)
    if crt_res is not None:
        return crt_res

    cs_res, cs_err = _query_certspotter(domain, timeout=timeout)
    if cs_res is not None:
        return cs_res

    return CTLogResult(
        domain=domain,
        error=f"CT Logs 雙來源皆查詢失敗（crt.sh: {crt_err}；CertSpotter: {cs_err}）",
    )


if __name__ == "__main__":
    import json

    test_targets = [
        ("正常企業官網（觸發大型網域備援測試）", "https://www.digicert.com"),
        ("免洗網域對照組", "https://login.paypal.com.verify-account.xyz/auth"),
    ]

    for label, target in test_targets:
        print(f"\n{'=' * 20} {label}: {target} {'=' * 20}")
        res = query_ct_logs(target)
        print(json.dumps(res.model_dump(), indent=2, ensure_ascii=False))