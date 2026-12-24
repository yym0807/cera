import re
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx
import tldextract
from bs4 import BeautifulSoup

from backend.schemas import FormScanResult
from backend.tools.domain_tracer import _check_ssrf_blocked

# 密碼欄位關鍵字
PASSWORD_KEYWORDS = re.compile(
    r"(password|passwd|passcode|pwd|密碼|登入密碼|網銀密碼)", re.IGNORECASE
)

# 金融／信用卡／OTP／身分證等高敏感個資關鍵字
FINANCIAL_SENSITIVE_KEYWORDS = re.compile(
    r"("
    r"credit.?card|card.?num|cc.?num|ccnumber|cardnumber|cvv|cvc|cvn|csc|"
    r"expir|exp.?date|card.?holder|otp|one.?time|sms.?code|verify.?code|"
    r"bank.?account|routing.?num|iban|swift|ssn|national.?id|id.?card|"
    r"信用卡|卡號|安全碼|背面末三碼|有效期限|到期日|持卡人|"
    r"驗證碼|動態密碼|簡訊碼|一次密碼|銀行帳號|帳戶號碼|身分證|身份證|網銀代號"
    r")",
    re.IGNORECASE,
)

# 兩段式登入頁常見的電子郵件／帳號欄位關鍵字（僅供客觀提示，不直接標為高危竊密）
EMAIL_ACCOUNT_KEYWORDS = re.compile(
    r"(e-?mail|username|user.?id|account.?id|login.?id|phone|mobile|"
    r"電子郵件|電子信箱|登入帳號|會員帳號|手機號碼)",
    re.IGNORECASE,
)
_ACCOUNT_STEP_CTA_KEYWORDS = (
    "sign in", "log in", "login", "next", "continue", "get started", "verify",
    "登入", "下一步", "繼續", "驗證", "開始使用",
)


def _get_registered_domain(url: str) -> str:
    ext = tldextract.extract(url)
    if ext.top_domain_under_public_suffix:
        return ext.top_domain_under_public_suffix.lower()
    return (urlparse(url).hostname or "").lower()


def _collect_input_descriptor(tag, soup: BeautifulSoup) -> str:
    """組合 input 的 name、id、placeholder、autocomplete 與對應 label 文字供語意比對。"""
    parts: list[str] = []
    for attr in ("name", "id", "placeholder", "autocomplete", "aria-label"):
        val = tag.get(attr)
        if isinstance(val, list):
            parts.extend(str(v) for v in val)
        elif val:
            parts.append(str(val))

    input_id = tag.get("id")
    if input_id:
        label = soup.find("label", attrs={"for": input_id})
        if label:
            parts.append(label.get_text(" ", strip=True))

    parent_label = tag.find_parent("label")
    if parent_label:
        parts.append(parent_label.get_text(" ", strip=True))

    return " ".join(parts)


def scan_forms(
    url: str,
    html_content: Optional[str] = None,
    timeout: float = 8.0,
    allow_private: bool = False,
) -> FormScanResult:
    """
    手法 4：敏感表單與跨域外傳掃描工具。
    解析頁面中的表單數量、密碼／信用卡／OTP／身分證欄位，並比對 action 是否指向外部網域。
    """
    target_url = url.strip()
    if "://" not in target_url:
        target_url = f"https://{target_url}"

    parsed_base = urlparse(target_url)
    base_host = parsed_base.hostname or ""
    if not base_host:
        return FormScanResult(error=f"無法解析有效的目標網址: {url}")

    # 若未直接傳入 HTML 快照，則先做協定白名單與逐跳反 SSRF 檢查再抓取原始碼
    if html_content is None:
        if parsed_base.scheme.lower() not in {"http", "https"}:
            reason = f"SSRF 防護攔截：僅允許 http/https 協定（收到 {parsed_base.scheme or '無'}）"
            return FormScanResult(suspicious_signals=[reason], error=reason)

        blocked, block_reason = _check_ssrf_blocked(base_host, allow_private=allow_private)
        if blocked:
            return FormScanResult(
                suspicious_signals=[block_reason or "SSRF 防護攔截"],
                error=block_reason,
            )

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
        }
        max_redirects = 8
        try:
            with httpx.Client(follow_redirects=False, timeout=timeout, verify=False) as client:
                for _ in range(max_redirects):
                    resp = client.get(target_url, headers=headers)
                    if resp.is_redirect and "location" in resp.headers:
                        next_url = urljoin(target_url, resp.headers["location"])
                        parsed_next = urlparse(next_url)
                        if parsed_next.scheme.lower() not in {"http", "https"}:
                            reason = f"SSRF 防護攔截：跳轉目標使用非法協定 ({parsed_next.scheme or '無'})"
                            return FormScanResult(suspicious_signals=[reason], error=reason)
                        hop_blocked, hop_reason = _check_ssrf_blocked(
                            parsed_next.hostname or "", allow_private=allow_private
                        )
                        if hop_blocked:
                            return FormScanResult(
                                suspicious_signals=[hop_reason or "SSRF 防護攔截"],
                                error=hop_reason,
                            )
                        if next_url == target_url:
                            return FormScanResult(error="偵測到自我轉址迴圈，未能取得落地頁內容")
                        target_url = next_url
                        continue
                    html_content = resp.text
                    target_url = str(resp.url)
                    break
        except httpx.TimeoutException:
            return FormScanResult(error=f"網頁抓取逾時（超過 {timeout} 秒）")
        except Exception as e:
            return FormScanResult(error=f"網頁抓取失敗: {e}")

        if html_content is None:
            return FormScanResult(error=f"跳轉次數超過上限（{max_redirects} 次），未能取得落地頁內容")

    soup = BeautifulSoup(html_content, "html.parser")
    forms = soup.find_all("form")
    all_inputs = soup.find_all(["input", "select", "textarea"])

    page_reg_domain = _get_registered_domain(target_url)
    has_password = False
    has_financial = False
    has_email_or_account = False
    external_domains: list[str] = []
    signals: list[str] = []

    # 1. 檢查所有輸入欄位（包含未使用 <form> 包裹、改用 JS fetch 送出的現代釣魚頁）
    matched_financial_samples: list[str] = []
    for inp in all_inputs:
        input_type = str(inp.get("type", "text")).lower()
        if input_type in {"hidden", "submit", "button", "image", "reset", "checkbox", "radio"}:
            continue

        descriptor = _collect_input_descriptor(inp, soup)

        if input_type == "password" or PASSWORD_KEYWORDS.search(descriptor):
            has_password = True

        if input_type == "email" or EMAIL_ACCOUNT_KEYWORDS.search(descriptor):
            has_email_or_account = True

        fin_match = FINANCIAL_SENSITIVE_KEYWORDS.search(descriptor)
        if fin_match:
            has_financial = True
            kw = fin_match.group(0)
            if kw not in matched_financial_samples:
                matched_financial_samples.append(kw)

    # 2. 檢查每個 <form> 的 action 提交目標
    for form in forms:
        raw_action = str(form.get("action", "")).strip()
        if not raw_action or raw_action.lower().startswith(("#", "javascript:")):
            continue

        if raw_action.lower().startswith("mailto:"):
            signals.append(f"異常表單提交方式：直接透過 mailto 將資料寄出 ({raw_action[:40]})")
            continue

        resolved_action = urljoin(target_url, raw_action)
        action_parsed = urlparse(resolved_action)
        if action_parsed.scheme in {"http", "https"} and action_parsed.hostname:
            action_reg_domain = _get_registered_domain(resolved_action)
            if (
                page_reg_domain
                and action_reg_domain
                and action_reg_domain != page_reg_domain
            ):
                if action_reg_domain not in external_domains:
                    external_domains.append(action_reg_domain)

    # 3. 彙整高風險行為訊號
    if not has_password and not has_financial and has_email_or_account:
        cta_blob = " ".join(
            el.get_text(" ", strip=True).lower()
            if el.name != "input"
            else str(el.get("value") or "").lower()
            for el in soup.find_all(["button", "a", "input"])
            if el.name != "input" or str(el.get("type", "")).lower() == "submit"
        )
        if any(kw in cta_blob for kw in _ACCOUNT_STEP_CTA_KEYWORDS):
            signals.append(
                "頁面包含電子郵件／帳號輸入欄位與登入／下一步互動按鈕（未見密碼欄，若為非官方網域仍須留意兩段式釣魚或帳號蒐集）"
            )
    if has_password:
        signals.append("網頁包含帳號密碼輸入欄位")
    if has_financial:
        sample_str = "、".join(matched_financial_samples[:5])
        signals.append(f"網頁要求高敏感金融或身分資料（偵測關鍵字：{sample_str}）")
    if external_domains:
        signals.append(
            f"高風險跨域外傳：表單資料將提交至外部網域 ({', '.join(external_domains)})"
        )
    if target_url.lower().startswith("http://") and (has_password or has_financial):
        signals.append("嚴重傳輸風險：網頁未加密（明文 HTTP）卻要求輸入密碼或敏感金融資料")
    if len(forms) == 0 and (has_password or has_financial):
        signals.append("無 <form> 標籤但包含敏感輸入框（疑似透過 JavaScript 背景外傳資料）")

    for sig in _scan_external_bridge_links(soup, target_url):
        if sig not in signals:
            signals.append(sig)

    return FormScanResult(
        form_count=len(forms),
        has_password_field=has_password,
        has_sensitive_financial_field=has_financial,
        external_action_domains=external_domains,
        suspicious_signals=signals,
        error=None,
    )


_BRIDGE_CTA_KEYWORDS = (
    "login", "log in", "sign in", "verify", "connect wallet",
    "start", "get started", "claim", "download", "official",
    "登入", "驗證", "補繳", "領取", "立即前往", "開始使用",
)
_INTERSTITIAL_TEXT_KEYWORDS = (
    "verifying secure connection", "establishing encrypted",
    "checking your browser", "just a moment", "redirecting",
    "please wait", "驗證中", "正在跳轉",
)


def _is_in_chrome_section(tag, section_names: tuple[str, ...]) -> bool:
    """檢查元素是否位於頁尾／導覽列／頁首等版面固定區域（避免以寫死網域方式過濾圖示）。"""
    for parent in tag.parents:
        if parent.name in section_names:
            return True
        role = str(parent.get("role") or "").lower()
        if role in ("contentinfo", "navigation", "banner"):
            return True
    return False


def _is_tiny_icon_img(img_tag, threshold_px: int = 48) -> bool:
    """若 <img> 明確標示為小圖示尺寸（<= 48px），視為一般 UI icon 而非主內容區大圖跳板。"""
    for attr in ("width", "height"):
        raw = str(img_tag.get(attr) or "").strip().lower().removesuffix("px")
        if raw.isdigit() and 0 < int(raw) <= threshold_px:
            return True
    return False


def _scan_external_bridge_links(soup, base_url: str) -> list[str]:
    """
    客觀萃取無表單跳板頁特徵（不寫死任何第三方網域白名單，交由 Stage 2 依情境判讀）：
    1. 主內容區圖片指向外部網域
    2. 登入／驗證／官方 CTA 按鈕指向外部網域
    3. Meta Refresh 與 inline JS 自動跳轉
    4. 過渡驗證等待頁（Interstitial）
    """
    signals: list[str] = []
    base_ext = tldextract.extract(base_url)
    base_reg = (
        base_ext.top_domain_under_public_suffix or urlparse(base_url).hostname or ""
    ).lower()

    img_external_domains: list[str] = []
    cta_external_domains: list[str] = []

    def _extract_external_domain(raw_href: str) -> str:
        href = (raw_href or "").strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return ""
        full_url = urljoin(base_url, href)
        parsed = urlparse(full_url)
        if parsed.scheme not in ("http", "https"):
            return ""
        host = (parsed.hostname or "").lower()
        ext = tldextract.extract(full_url)
        reg = (ext.top_domain_under_public_suffix or host).lower()
        # 僅排除同一個註冊主網域，不對第三方網域設靜態白名單
        if not reg or reg == base_reg:
            return ""
        return reg

    # 1 & 2. 掃描外部圖片連結與高風險 CTA 按鈕
    for a_tag in soup.find_all("a", href=True):
        ext_reg = _extract_external_domain(a_tag.get("href", ""))
        if not ext_reg:
            continue

        img_tag = a_tag.find("img")
        if img_tag is not None:
            # 僅依 DOM 結構排除頁首／導覽列／頁尾與明確小圖示，不靠網域白名單
            if not _is_in_chrome_section(a_tag, ("footer", "nav", "header")) and not _is_tiny_icon_img(img_tag):
                if ext_reg not in img_external_domains:
                    img_external_domains.append(ext_reg)
        else:
            # 頁尾外連略過；頁首／主內容區若出現登入／驗證／官方按鈕連向外站則記錄
            if not _is_in_chrome_section(a_tag, ("footer",)):
                label_text = a_tag.get_text(" ", strip=True).lower()
                if any(kw in label_text for kw in _BRIDGE_CTA_KEYWORDS):
                    if ext_reg not in cta_external_domains:
                        cta_external_domains.append(ext_reg)

    if img_external_domains:
        signals.append(
            f"主內容區圖片超連結指向外部網域（{', '.join(img_external_domains[:5])}），請結合頁面情境核對是否為跳板導流"
        )
    if cta_external_domains:
        signals.append(
            f"登入／驗證／官方按鈕指向外部網域（{', '.join(cta_external_domains[:5])}），請核對該目標網域是否屬品牌官方"
        )

    # 3. 偵測 Meta Refresh 自動轉址
    for meta in soup.find_all("meta", attrs={"http-equiv": True}):
        if str(meta.get("http-equiv", "")).strip().lower() == "refresh":
            content = str(meta.get("content", ""))
            m = re.search(r"url\s*=\s*['\"]?([^'\"\s;>]+)", content, flags=re.IGNORECASE)
            if m:
                ext_reg = _extract_external_domain(m.group(1))
                if ext_reg:
                    signals.append(f"偵測到 Meta Refresh 自動轉址至外部網域（{ext_reg}）")
                else:
                    signals.append("偵測到 Meta Refresh 自動轉址標籤（實際目的地可能於瀏覽器端載入）")
            break

    # 4. 偵測 inline <script> 自動跳轉至外部網域
    # 2b. 掃描按鈕／輸入欄的 formaction 外部提交目標
    formaction_domains: list[str] = []
    for fa_el in soup.find_all(attrs={"formaction": True}):
        raw_fa = str(fa_el.get("formaction") or "").strip()
        if raw_fa.lower().startswith("mailto:"):
            signals.append(f"異常 formaction 提交方式：直接透過 mailto 寄出 ({raw_fa[:40]})")
            continue
        ext_reg = _extract_external_domain(raw_fa)
        if ext_reg and ext_reg not in formaction_domains:
            formaction_domains.append(ext_reg)
    if formaction_domains:
        signals.append(
            f"按鈕 formaction 指向外部網域（{', '.join(formaction_domains[:5])}），請核對目標是否屬官方"
        )

    # 4. 偵測 inline <script> 自動跳轉至外部網域
    script_text = "\n".join(
        s.get_text(" ", strip=False) for s in soup.find_all("script") if not s.get("src")
    )
    js_redirect_targets: list[str] = []
    for m in re.finditer(
        r"(?:window\.location|document\.location|location\.href|location\.replace|location\.assign)\s*(?:=|\()\s*['\"](https?://[^'\"]+)['\"]",
        script_text,
        flags=re.IGNORECASE,
    ):
        ext_reg = _extract_external_domain(m.group(1))
        if ext_reg and ext_reg not in js_redirect_targets:
            js_redirect_targets.append(ext_reg)

    # 4b. 補掃 inline onclick 屬性內的外部跳轉（避免移除 <script> 後漏抓按鈕跳板）
    for oc_el in soup.find_all(attrs={"onclick": True}):
        oc_val = str(oc_el.get("onclick") or "")
        for m in re.finditer(
            r"(?:window\.location|document\.location|location\.href|location\.replace|location\.assign|window\.open)\s*(?:=|\()\s*['\"](https?://[^'\"]+)['\"]",
            oc_val,
            flags=re.IGNORECASE,
        ):
            ext_reg = _extract_external_domain(m.group(1))
            if ext_reg and ext_reg not in js_redirect_targets:
                js_redirect_targets.append(ext_reg)

    if js_redirect_targets:
        signals.append(
            f"偵測到 JavaScript 自動跳轉至外部網域（{', '.join(js_redirect_targets[:3])}）"
        )
    # 5. 偵測停留於過渡驗證／轉址畫面
    visible_text = soup.get_text(" ", strip=True).lower()
    if len(visible_text) <= 260 and any(k in visible_text for k in _INTERSTITIAL_TEXT_KEYWORDS):
        signals.append("頁面停留在連線驗證／自動轉址過渡畫面（Interstitial），未能取得真實落地頁內容")
    
    # 5b. 讀取 Playwright 動態穿透驗證／轉址過渡頁所留下的標記
    if soup.find("meta", attrs={"name": "cera-interstitial-bypassed"}):
        signals.append("動態載入過程曾遭遇連線驗證／自動轉址過渡畫面（已穿透取得真實落地頁，具反爬遮蔽特徵）")

    return signals


if __name__ == "__main__":
    import json

    # 測試 1：高仿真台灣物流／金融釣魚 HTML 快照（離線精準驗證）
    mock_phishing_html = """
    <html>
      <body>
        <h2>中華郵政包裹異常補繳運費通知</h2>
        <form action="https://data-harvester-gate.xyz/collect.php" method="POST">
          <label for="uid">身分證字號</label>
          <input id="uid" name="id_number" type="text" placeholder="請輸入身分證字號" />
          <label for="cc">信用卡號</label>
          <input id="cc" name="cardnumber" type="text" placeholder="請輸入16碼信用卡號" />
          <input name="cvv" type="password" placeholder="背面安全碼 CVV" />
          <input name="sms_otp" type="text" placeholder="請輸入簡訊驗證碼 OTP" />
          <button type="submit">確認付款</button>
        </form>
      </body>
    </html>
    """

    print("=" * 20, "測試 1：模擬一頁式信用卡＋OTP＋跨域外傳釣魚頁", "=" * 20)
    res1 = scan_forms("https://post-tw-delivery.top/pay", html_content=mock_phishing_html)
    print(json.dumps(res1.model_dump(), indent=2, ensure_ascii=False))

    print("\n", "=" * 20, "測試 2：正常公開網站 (https://www.google.com)", "=" * 20)
    res2 = scan_forms("https://www.google.com")
    print(json.dumps(res2.model_dump(), indent=2, ensure_ascii=False))