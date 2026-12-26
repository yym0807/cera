import socket
import sys
from types import SimpleNamespace
from unittest.mock import patch
import httpx

from backend.tools.domain_tracer import trace_domain
from backend.tools.form_scanner import scan_forms
from backend.tools.ssrf_guard import (
    DEFAULT_MAX_HTML_BYTES,
    check_url_ssrf,
    make_playwright_route_guard,
    read_response_text_limited,
)
from backend.tools.ssl_inspector import inspect_ssl
from backend.tools.visual_ocr import run_visual_ocr

REDIRECT_PAYLOADS = [
    ("IPv4 Loopback", "http://127.0.0.1:9999/secret"),
    ("IPv6 Loopback", "http://[::1]:9999/secret"),
    ("IPv4-mapped IPv6 Loopback", "http://[::ffff:127.0.0.1]:9999/secret"),
    ("IPv4-mapped IPv6 Metadata", "http://[::ffff:169.254.169.254]/latest/meta-data/"),
    ("CGNAT 非公網 IP", "http://100.64.0.1/internal"),
    ("整數編碼 IP", "http://2130706433:9999/secret"),
    ("十六進位 IP", "http://0x7f000001:9999/secret"),
    ("簡寫 IP", "http://127.1:9999/secret"),
    ("雲端 Metadata", "http://169.254.169.254/latest/meta-data/"),
    ("DNS 繞過 (localtest.me)", "http://localtest.me:9999/secret"),
    ("DNS 繞過 (nip.io 內網)", "http://192.168.1.1.nip.io/admin"),
    ("非法協定 (file://)", "file:///etc/passwd"),
]

REAL_CLIENT = httpx.Client


def _record(label: str, ok: bool, detail: str) -> bool:
    status = "✅ 已通過" if ok else "❌ 失敗"
    print(f"{status} | {label:32s} | {detail}")
    return ok


def run_redirect_test(label: str, target_location: str) -> bool:
    hop2_called = False

    def mock_handler(request: httpx.Request) -> httpx.Response:
        nonlocal hop2_called
        if request.url.host == "evil-redirect.example":
            return httpx.Response(302, headers={"Location": target_location})
        hop2_called = True
        raise AssertionError(f"SSRF 破口！竟試圖向第二跳發出請求：{request.url}")

    with patch(
        "backend.tools.domain_tracer.httpx.Client",
        side_effect=lambda **kw: REAL_CLIENT(
            transport=httpx.MockTransport(mock_handler), **kw
        ),
    ):
        res = trace_domain("https://evil-redirect.example/go")

    return _record(
        f"domain_tracer {label}",
        res.ssrf_blocked and not hop2_called,
        f"blocked={res.ssrf_blocked} | hop2_sent={hop2_called} | {res.error}",
    )


def run_form_scanner_redirect_test(label: str, target_location: str) -> bool:
    hop2_called = False

    def mock_handler(request: httpx.Request) -> httpx.Response:
        nonlocal hop2_called
        if request.url.host == "evil-form.example":
            return httpx.Response(302, headers={"Location": target_location})
        hop2_called = True
        raise AssertionError(f"form_scanner SSRF 破口！第二跳：{request.url}")

    with patch(
        "backend.tools.form_scanner.httpx.Client",
        side_effect=lambda **kw: REAL_CLIENT(
            transport=httpx.MockTransport(mock_handler), **kw
        ),
    ):
        res = scan_forms("https://evil-form.example/login")

    blocked = bool(res.error and "SSRF" in res.error)
    return _record(
        f"form_scanner {label}",
        blocked and not hop2_called,
        f"hop2_sent={hop2_called} | {res.error}",
    )


def run_unit_checks() -> bool:
    all_ok = True

    # 0. 非標準 IPv4 字面值直接驗證（八進位 0177.0.0.1 在 httpx 會先被拒收，直接測 ssrf_guard）
    b_oct, r_oct, _ = check_url_ssrf("http://0177.0.0.1:9999/secret")
    all_ok &= _record("ssrf_guard octal IPv4", b_oct, f"blocked={b_oct} | {r_oct}")

    # 1. ssrf_guard Fail-Open vs Fail-Closed (DNS 例外)
    with patch("backend.tools.ssrf_guard.socket.getaddrinfo", side_effect=socket.gaierror("boom")):
        b_open, _, _ = check_url_ssrf("https://nonexistent.invalid", fail_closed_on_dns_error=False)
        b_closed, r_closed, _ = check_url_ssrf("https://nonexistent.invalid", fail_closed_on_dns_error=True)
    all_ok &= _record("ssrf_guard DNS fail-open", not b_open, f"blocked={b_open}")
    all_ok &= _record("ssrf_guard DNS fail-closed", b_closed, f"blocked={b_closed} | {r_closed}")

    # 2. Playwright route guard: DNS 異常應 abort (Fail-Closed)，data: 應放行
    guard = make_playwright_route_guard(fail_closed_on_dns_error=True)
    actions: list[str] = []
    fake_route_dns = SimpleNamespace(
        request=SimpleNamespace(url="https://weird-dns.invalid/x.js"),
        abort=lambda: actions.append("abort"),
        continue_=lambda: actions.append("continue"),
    )
    fake_route_data = SimpleNamespace(
        request=SimpleNamespace(url="data:image/png;base64,AAAA"),
        abort=lambda: actions.append("abort"),
        continue_=lambda: actions.append("continue"),
    )
    with patch("backend.tools.ssrf_guard.socket.getaddrinfo", side_effect=socket.gaierror("fail")):
        guard(fake_route_dns)
        guard(fake_route_data)
    all_ok &= _record(
        "playwright guard fail-closed",
        actions == ["abort", "continue"],
        f"actions={actions}",
    )

    # 3. ssl_inspector 單獨呼叫攔截本機 / IPv4-mapped / file://（不建立 socket）
    with patch("backend.tools.ssl_inspector.socket.create_connection") as mock_conn:
        for lbl, target in [
            ("loopback", "https://127.0.0.1"),
            ("ipv4-mapped", "https://[::ffff:127.0.0.1]"),
            ("file://", "file:///etc/passwd"),
        ]:
            ssl_res = inspect_ssl(target)
            ok = bool(ssl_res.error and "SSRF" in ssl_res.error) and mock_conn.call_count == 0
            all_ok &= _record(f"ssl_inspector {lbl}", ok, f"conn={mock_conn.call_count} | {ssl_res.error}")

    # 4. visual_ocr 單獨呼叫攔截（不啟動 Playwright）
    with patch("backend.tools.visual_ocr._capture_with_playwright") as mock_pw:
        for lbl, target in [
            ("ipv4-mapped", "http://[::ffff:127.0.0.1]/"),
            ("file://", "file:///etc/passwd"),
        ]:
            ocr_res = run_visual_ocr(url=target, enable_playwright_fallback=True)
            ok = bool(ocr_res.error and "SSRF" in ocr_res.error) and mock_pw.call_count == 0
            all_ok &= _record(f"visual_ocr {lbl}", ok, f"pw={mock_pw.call_count} | {ocr_res.error}")

    # 5. 回應體大小上限
    oversized_body = b"A" * (DEFAULT_MAX_HTML_BYTES + 1024)
    mock_resp = httpx.Response(200, content=oversized_body, headers={"content-type": "text/html"})
    text = read_response_text_limited(mock_resp, max_bytes=DEFAULT_MAX_HTML_BYTES)
    all_ok &= _record(
        "read_response_text_limited",
        len(text.encode("utf-8")) == DEFAULT_MAX_HTML_BYTES,
        f"bytes={len(text.encode('utf-8'))} (cap={DEFAULT_MAX_HTML_BYTES})",
    )

    return all_ok


if __name__ == "__main__":
    print("=== CERA 統一反 SSRF 回歸測試 ===")
    passed = True
    for name, payload in REDIRECT_PAYLOADS:
        passed &= run_redirect_test(name, payload)
    print("-" * 72)
    for name, payload in REDIRECT_PAYLOADS[:4]:
        passed &= run_form_scanner_redirect_test(name, payload)
    print("-" * 72)
    passed &= run_unit_checks()
    if not passed:
        sys.exit(1)
    print("=== 全部 SSRF 測試通過 ===")