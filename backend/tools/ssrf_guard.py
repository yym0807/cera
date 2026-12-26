"""
共用反 SSRF 防護模組（單一真相來源）
統一協定白名單、IPv4-mapped IPv6 解包、非公網 IP 檢查、DNS 解析安全檢查與串流大小限制。
"""

import ipaddress
import socket
from typing import Optional
from urllib.parse import urlparse

import httpx

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_MAX_HTML_BYTES = 2 * 1024 * 1024  # 2 MB
_BLOCKED_HOST_SUFFIXES = (".localhost", ".local", ".internal")
_BLOCKED_EXACT_HOSTS = {"localhost", "localhost.localdomain"}


def is_non_public_ip(ip_str: str) -> bool:
    """
    判斷 IP 字串是否屬於私有、本機、Link-Local、CGNAT 或其他非公網保留位址。
    會自動解包 IPv4-mapped IPv6（如 ::ffff:127.0.0.1）。
    """
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
        ip_obj = ip_obj.ipv4_mapped
    return (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _parse_literal_ip(hostname: str) -> Optional[str]:
    """解析標準與非標準 IP 字面值（含十進位整數、十六進位、八進位與簡寫 IPv4，如 2130706433、0x7f000001、127.1）。"""
    cleaned = hostname.strip().strip("[]")
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        pass
    try:
        return str(ipaddress.IPv4Address(socket.inet_aton(cleaned)))
    except OSError:
        return None


def resolve_and_check_host(
    hostname: str,
    allow_private: bool = False,
    fail_closed_on_dns_error: bool = False,
) -> tuple[bool, Optional[str], list[str]]:
    """
    解析主機名稱並檢查所有對應 IP 是否為公網位址。
    回傳：(是否攔截, 攔截原因, 已驗證之安全 IP 清單)。
    """
    if allow_private:
        return False, None, []

    if not hostname:
        return True, "SSRF 防護攔截：缺少有效主機名稱", []

    lower_host = hostname.strip().lower().rstrip(".")
    if lower_host in _BLOCKED_EXACT_HOSTS or lower_host.endswith(_BLOCKED_HOST_SUFFIXES):
        return True, f"SSRF 防護攔截：禁止連線至本機或內網位址 ({hostname})", []

    # 先攔截標準與非標準（整數／八進位／十六進位／簡寫）IP 字面值，避免平台 getaddrinfo 解析差異造成繞過
    literal_ip = _parse_literal_ip(lower_host)
    if literal_ip is not None:
        if is_non_public_ip(literal_ip):
            return (
                True,
                f"SSRF 防護攔截：目標 {hostname} 為受保護的非公網 IP ({literal_ip})",
                [],
            )
        return False, None, [literal_ip]

    try:
        addr_infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as e:
        if fail_closed_on_dns_error:
            return True, f"SSRF 防護攔截：DNS 解析失敗 ({hostname}: {e})", []
        return False, None, []
    except Exception as e:
        if fail_closed_on_dns_error:
            return True, f"SSRF 防護攔截：主機解析異常 ({hostname}: {e})", []
        return False, None, []

    safe_ips: list[str] = []
    for info in addr_infos:
        ip_str = info[4][0]
        try:
            if is_non_public_ip(ip_str):
                return (
                    True,
                    f"SSRF 防護攔截：目標 {hostname} 解析為受保護的非公網 IP ({ip_str})",
                    [],
                )
            if ip_str not in safe_ips:
                safe_ips.append(ip_str)
        except ValueError:
            if fail_closed_on_dns_error:
                return True, f"SSRF 防護攔截：無效的 IP 解析結果 ({ip_str})", []
            continue

    return False, None, safe_ips


def check_ssrf_blocked(
    hostname: str,
    allow_private: bool = False,
    fail_closed_on_dns_error: bool = False,
) -> tuple[bool, Optional[str]]:
    """相容既有介面：回傳 (是否攔截, 攔截原因)。"""
    blocked, reason, _ = resolve_and_check_host(
        hostname,
        allow_private=allow_private,
        fail_closed_on_dns_error=fail_closed_on_dns_error,
    )
    return blocked, reason


def check_url_ssrf(
    url: str,
    allow_private: bool = False,
    fail_closed_on_dns_error: bool = False,
) -> tuple[bool, Optional[str], list[str]]:
    """
    完整驗證 URL 協定白名單、主機名稱與解析 IP。
    回傳：(是否攔截, 攔截原因, 已驗證之安全 IP 清單)。
    """
    parsed = urlparse((url or "").strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return (
            True,
            f"SSRF 防護攔截：僅允許 http/https 協定（收到 {scheme or '無'}）",
            [],
        )

    hostname = parsed.hostname or ""
    if not hostname:
        return True, f"SSRF 防護攔截：無法解析有效網域名稱 ({url})", []

    return resolve_and_check_host(
        hostname,
        allow_private=allow_private,
        fail_closed_on_dns_error=fail_closed_on_dns_error,
    )


def make_playwright_route_guard(fail_closed_on_dns_error: bool = True):
    """建立 Playwright context.route 使用的反 SSRF 攔截器（預設 DNS 異常採 Fail-Closed）。"""

    def _guard_route(route) -> None:
        parsed = urlparse(route.request.url or "")
        scheme = (parsed.scheme or "").lower()
        if scheme in ("data", "blob"):
            route.continue_()
            return
        blocked, _, _ = check_url_ssrf(
            route.request.url,
            allow_private=False,
            fail_closed_on_dns_error=fail_closed_on_dns_error,
        )
        if blocked:
            route.abort()
        else:
            route.continue_()

    return _guard_route


def read_response_text_limited(
    resp: httpx.Response, max_bytes: int = DEFAULT_MAX_HTML_BYTES
) -> str:
    """以串流方式讀取 HTTP 回應內容並強制限制最大位元組數，避免大檔案耗盡記憶體。"""
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_bytes():
        remaining = max_bytes - total
        if remaining <= 0:
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total += remaining
            break
        chunks.append(chunk)
        total += len(chunk)

    encoding = resp.encoding or "utf-8"
    return b"".join(chunks).decode(encoding, errors="replace")
