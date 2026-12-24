from unittest.mock import patch
import httpx

from backend.tools.domain_tracer import trace_domain

REDIRECT_PAYLOADS = [
    ("IPv4 Loopback", "http://127.0.0.1:9999/secret"),
    ("IPv6 Loopback", "http://[::1]:9999/secret"),
    ("整數編碼 IP", "http://2130706433:9999/secret"),
    ("雲端 Metadata", "http://169.254.169.254/latest/meta-data/"),
    ("DNS 繞過 (localtest.me)", "http://localtest.me:9999/secret"),
    ("DNS 繞過 (nip.io 內網)", "http://192.168.1.1.nip.io/admin"),
    ("非法協定 (file://)", "file:///etc/passwd"),
]

REAL_CLIENT = httpx.Client


def run_redirect_test(label: str, target_location: str) -> None:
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

    status = "✅ 已攔截" if (res.ssrf_blocked and not hop2_called) else "❌ 未攔截"
    print(f"{status} | {label:26s} | blocked={str(res.ssrf_blocked):5s} | hop2_sent={hop2_called} | {res.error}")


if __name__ == "__main__":
    print("=== CERA 302 Redirect SSRF 逐跳攔截測試 ===")
    for name, payload in REDIRECT_PAYLOADS:
        run_redirect_test(name, payload)