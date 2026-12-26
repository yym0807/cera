import errno
import socket
import ssl
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from cryptography import x509
from cryptography.x509.oid import NameOID

from backend.schemas import SSLInspectionResult
from backend.tools.ssrf_guard import ALLOWED_SCHEMES, resolve_and_check_host


def _extract_hostname_and_port(url_or_host: str) -> tuple[str, int]:
    """從完整網址或純網域中安全拆出 hostname 與 port。"""
    target = url_or_host.strip()
    if "://" not in target:
        target = f"https://{target}"
    parsed = urlparse(target)
    hostname = parsed.hostname or ""
    port = parsed.port or 443
    return hostname, port


def _get_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> Optional[str]:
    """從 X.509 Subject 或 Issuer 取出指定欄位（如 CN、O、C）。"""
    attrs = name.get_attributes_for_oid(oid)
    if not attrs:
        return None
    return str(attrs[0].value)


def _match_wildcard_pattern(hostname: str, pattern: str) -> bool:
    """依 RFC 6125 簡化規則比對單層萬用字元憑證（如 *.example.com）。"""
    host = hostname.lower().rstrip(".")
    pat = pattern.lower().rstrip(".")
    if host == pat:
        return True
    if pat.startswith("*."):
        suffix = pat[1:]
        if host.endswith(suffix):
            left_part = host[: -len(suffix)]
            return bool(left_part) and "." not in left_part
    return False


def _check_hostname_against_cert(
    hostname: str, san_domains: list[str], subject_cn: Optional[str]
) -> bool:
    """即使憑證過期或自簽，也獨立判斷網域名稱本身是否與憑證相符。"""
    candidates = san_domains if san_domains else ([subject_cn] if subject_cn else [])
    return any(_match_wildcard_pattern(hostname, pattern) for pattern in candidates)


def _fetch_der_certificate(
    hostname: str,
    port: int,
    timeout: float,
    verify: bool,
    force_tls12: bool = False,
    connect_hosts: Optional[list[str]] = None,
) -> bytes:
    """建立 TLS 連線並取得二進位 DER 格式憑證，支援 TLS 1.2 降級相容與已驗證 IP 連線（防 DNS Rebinding）。"""
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass

    if force_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2

    targets = connect_hosts if connect_hosts else [hostname]
    last_err: Optional[Exception] = None
    sock = None
    for addr in targets:
        try:
            sock = socket.create_connection((addr, port), timeout=timeout)
            break
        except OSError as e:
            last_err = e
    if sock is None:
        raise last_err or OSError(f"無法連線至 {hostname}:{port}")

    with sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            der_cert = ssock.getpeercert(binary_form=True)
            if not der_cert:
                raise ssl.SSLError("伺服器未回傳任何憑證")
            return der_cert


def inspect_ssl(
    url_or_host: str, timeout: float = 5.0, allow_private: bool = False
) -> SSLInspectionResult:
    """
    手法 1：SSL 憑證深度鑑識工具。
    解析憑證鏈有效性、簽發年齡、DV/OV/EV 組織欄位與 SAN 清單。
    """
    raw_target = (url_or_host or "").strip()
    if "://" in raw_target:
        scheme = (urlparse(raw_target).scheme or "").lower()
        if scheme not in ALLOWED_SCHEMES:
            return SSLInspectionResult(
                hostname="",
                has_https=False,
                error=f"SSRF 防護攔截：僅允許 http/https 協定（收到 {scheme or '無'}）",
            )

    hostname, port = _extract_hostname_and_port(url_or_host)
    if not hostname:
        return SSLInspectionResult(
            hostname="",
            has_https=False,
            error=f"無法解析有效的網域名稱: {url_or_host}",
        )

    blocked, block_reason, safe_ips = resolve_and_check_host(
        hostname, allow_private=allow_private
    )
    if blocked:
        return SSLInspectionResult(
            hostname=hostname,
            has_https=False,
            error=block_reason,
        )
    # 若已成功解析出公網 IP，後續 TCP 連線直接使用該 IP（SNI 仍維持原 hostname）以避免 DNS Rebinding
    connect_hosts = safe_ips or None

    der_cert: Optional[bytes] = None
    is_valid_chain = False
    verify_error: Optional[str] = None

    # 階段 A：嚴格驗證模式（先試預設 TLS，若遇老舊主機 Reset 則自動降級 TLS 1.2 再驗一次）
    for tls12 in (False, True):
        try:
            der_cert = _fetch_der_certificate(
                hostname,
                port,
                timeout,
                verify=True,
                force_tls12=tls12,
                connect_hosts=connect_hosts,
            )
            is_valid_chain = True
            verify_error = None
            break
        except ssl.SSLCertVerificationError as e:
            verify_error = f"憑證驗證失敗: {e.verify_message or str(e)}"
            break
        except ssl.SSLError as e:
            verify_error = f"SSL 協定或憑證異常: {e}"
            break
        except (socket.timeout, TimeoutError):
            return SSLInspectionResult(
                hostname=hostname,
                has_https=False,
                error=f"連線逾時（超過 {timeout} 秒）",
            )
        except socket.gaierror:
            return SSLInspectionResult(
                hostname=hostname,
                has_https=False,
                error="DNS 解析失敗（網域不存在或無法查詢）",
            )
        except ConnectionRefusedError:
            return SSLInspectionResult(
                hostname=hostname,
                has_https=False,
                error=f"目標主機拒絕連線（Port {port} 未開啟 HTTPS）",
            )
        except OSError as e:
            if e.errno == errno.ECONNRESET and not tls12:
                # 可能是目標主機不支援 TLS 1.3 新擴充，進入下一輪嘗試 TLS 1.2
                verify_error = f"TLS 1.3 握手遭重置: {e}"
                continue
            return SSLInspectionResult(
                hostname=hostname,
                has_https=False,
                error=f"TLS 握手異常: {e}",
            )

    # 階段 B：若嚴格驗證失敗，改用非驗證模式（含 TLS 1.2 降級）把惡意憑證抓出來做鑑識
    if der_cert is None:
        for tls12 in (False, True):
            try:
                der_cert = _fetch_der_certificate(
                    hostname,
                    port,
                    timeout,
                    verify=False,
                    force_tls12=tls12,
                    connect_hosts=connect_hosts,
                )
                break
            except Exception as fallback_err:
                if tls12:
                    return SSLInspectionResult(
                        hostname=hostname,
                        has_https=False,
                        error=f"{verify_error}；二次抓取憑證失敗: {fallback_err}",
                    )

    # 解析 X.509 憑證細項
    try:
        cert = x509.load_der_x509_certificate(der_cert)
    except Exception as e:
        return SSLInspectionResult(
            hostname=hostname,
            has_https=True,
            is_valid_chain=is_valid_chain,
            error=f"憑證 DER 解析失敗: {e}",
        )

    subject_cn = _get_name_attr(cert.subject, NameOID.COMMON_NAME)
    subject_org = _get_name_attr(cert.subject, NameOID.ORGANIZATION_NAME)
    subject_country = _get_name_attr(cert.subject, NameOID.COUNTRY_NAME)
    issuer_cn = _get_name_attr(cert.issuer, NameOID.COMMON_NAME)
    issuer_org = _get_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    cert_age_days = (datetime.now(timezone.utc) - not_before).days

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        all_sans = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        all_sans = []

    hostname_matches = (
        True
        if is_valid_chain
        else _check_hostname_against_cert(hostname, all_sans, subject_cn)
    )

    if cert.issuer == cert.subject:
        validation_level = "Self-Signed"
    elif subject_org:
        validation_level = "OV/EV"
    elif issuer_cn or issuer_org:
        validation_level = "DV"
    else:
        validation_level = "Unknown"

    return SSLInspectionResult(
        hostname=hostname,
        has_https=True,
        is_valid_chain=is_valid_chain,
        hostname_matches_cert=hostname_matches,
        subject_cn=subject_cn,
        subject_org=subject_org,
        subject_country=subject_country,
        issuer_cn=issuer_cn,
        issuer_org=issuer_org,
        validation_level=validation_level,
        not_before_utc=not_before.isoformat(),
        not_after_utc=not_after.isoformat(),
        cert_age_days=cert_age_days,
        san_count=len(all_sans),
        san_domains=all_sans[:20],
        error=verify_error,
    )


if __name__ == "__main__":
    import json

    test_targets = [
        ("正常科技大站 (DV)", "https://www.google.com"),
        ("正常企業官網 (OV/EV)", "https://www.digicert.com"),
        ("異常測試：過期憑證", "https://expired.badssl.com"),
        ("異常測試：自簽憑證", "https://self-signed.badssl.com"),
        ("異常測試：網域不符", "https://wrong.host.badssl.com"),
    ]

    for label, target_url in test_targets:
        print(f"\n{'=' * 20} {label}: {target_url} {'=' * 20}")
        result = inspect_ssl(target_url)
        print(json.dumps(result.model_dump(), indent=2, ensure_ascii=False))