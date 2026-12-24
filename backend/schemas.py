from datetime import datetime, timezone
from typing import Literal, Optional
from pydantic import BaseModel, Field


# ==========================================
# 1. 前端 -> 後端 API 請求格式 (組員 C -> 組員 A)
# ==========================================
class AnalyzeRequest(BaseModel):
    url: str = Field(..., description="要審查的目標網址")
    screenshot_base64: Optional[str] = Field(
        default=None,
        description="由 Chrome 插件 captureVisibleTab() 或 Streamlit 傳入的網頁截圖 (Base64 PNG/JPEG)",
    )
    page_title: Optional[str] = Field(default=None, description="分頁標題（選填）")
    html_content: Optional[str] = Field(
        default=None,
        description="選填：本地靶機或離線網頁 HTML 原始碼，供 form_scanner 直接解析而不重抓網路",
    )
    source: Literal["extension", "dashboard", "api"] = Field(
        default="extension", description="請求來源端"
    )


# ==========================================
# 2. 各大鑑識工具標準輸出格式 (組員 B -> 組員 A)
# ==========================================
class SSLInspectionResult(BaseModel):
    """手法 1：SSL 憑證深度鑑識工具輸出"""
    hostname: str
    has_https: bool = False
    is_valid_chain: bool = False
    hostname_matches_cert: bool = False
    subject_cn: Optional[str] = None
    subject_org: Optional[str] = Field(default=None, description="組織欄位 O（判斷 DV vs OV/EV 的關鍵）")
    subject_country: Optional[str] = None
    issuer_cn: Optional[str] = None
    issuer_org: Optional[str] = None
    validation_level: Literal["DV", "OV/EV", "Self-Signed", "Unknown"] = "Unknown"
    not_before_utc: Optional[str] = None
    not_after_utc: Optional[str] = None
    cert_age_days: Optional[int] = Field(default=None, description="憑證已簽發天數")
    san_count: int = Field(default=0, description="SAN 主體別名總數")
    san_domains: list[str] = Field(default_factory=list, description="前 20 筆 SAN 網域樣本")
    error: Optional[str] = None


class DomainTraceResult(BaseModel):
    """手法 2：網域特徵、跳轉鏈與反 SSRF 追蹤工具輸出"""
    original_url: str
    final_url: str
    redirect_chain: list[str] = Field(default_factory=list)
    subdomain: str = ""
    registered_domain: str = ""
    tld: str = ""
    domain_created_utc: Optional[str] = None
    domain_age_days: Optional[int] = Field(default=None, description="網域註冊天數")
    suspicious_url_signals: list[str] = Field(
        default_factory=list,
        description="例如：視覺混淆字元、高風險 TLD、異常多層子網域、直接連線 IP",
    )
    ssrf_blocked: bool = Field(default=False, description="是否因指向私有或本機 IP 而被攔截")
    error: Optional[str] = None


class CTLogResult(BaseModel):
    """手法 1 進階：crt.sh 憑證透明度歷史紀錄查詢輸出"""
    domain: str
    total_certs_found: int = 0
    earliest_cert_date: Optional[str] = None
    latest_cert_date: Optional[str] = None
    distinct_issuers: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class OCRBox(BaseModel):
    """單一 OCR 辨識區塊（供 Streamlit 繪製紅框對照牆使用）"""
    text: str
    confidence: float
    bbox: list[list[float]] = Field(
        default_factory=list, description="四頂點座標 [[x1,y1], [x2,y2], [x3,y3], [x4,y4]]"
    )


class VisualOCRResult(BaseModel):
    """手法 3：多媒體截圖與 RapidOCR 辨識輸出"""
    source: Literal["extension_screenshot", "playwright_fallback", "none"] = "none"
    extracted_text: str = Field(default="", description="截斷後的辨識純文字（控管 Token）")
    detected_boxes: list[OCRBox] = Field(default_factory=list)
    error: Optional[str] = None


class FormScanResult(BaseModel):
    """手法 4：敏感表單與跨域外傳掃描輸出"""
    form_count: int = 0
    has_password_field: bool = False
    has_sensitive_financial_field: bool = Field(
        default=False, description="是否要求信用卡號、CVV、OTP、銀行帳號等敏感資料"
    )
    external_action_domains: list[str] = Field(
        default_factory=list, description="表單 action 指向與主站不同的外部網域"
    )
    suspicious_signals: list[str] = Field(default_factory=list)
    error: Optional[str] = None


# ==========================================
# 3. 後端 -> 前端最終鑑識報告 (組員 A -> 組員 C)
# ==========================================
class ToolTraceItem(BaseModel):
    """記錄雙階段工具執行軌跡（供儀表板顯示 Agent 推理過程）"""
    stage: Literal["stage1_priority", "stage1_dynamic"]
    tool_name: str
    status: Literal["success", "error", "skipped"]
    duration_ms: int
    summary: str


class EvidenceItem(BaseModel):
    """單條可解釋的鑑識破綻或驗證依據"""
    category: Literal["SSL", "Domain", "Visual_OCR", "Form", "Cross_Modal"]
    severity: Literal["high", "medium", "low", "info"]
    title: str
    detail: str


class BrandSearchHit(BaseModel):
    """單筆品牌官方網域查證搜尋結果（經截斷之不可信外部資料）"""
    title: str
    url: str
    domain: str
    snippet: str = ""


class BrandVerificationResult(BaseModel):
    """Stage 1 進階：宣稱品牌之官方網域外部查證輸出"""
    queried: bool = False
    candidate_brand: Optional[str] = None
    search_query: Optional[str] = None
    provider: Optional[str] = None
    official_domain_candidates: list[str] = Field(
        default_factory=list, description="過濾共享平台與百科／社群站後的候選官方主網域"
    )
    target_registered_domain: Optional[str] = None
    matches_official_domain: Optional[bool] = Field(
        default=None, description="True=吻合候選官方網域、False=未命中、None=未查證或結果不足"
    )
    hits: list[BrandSearchHit] = Field(default_factory=list)
    skip_reason: Optional[str] = None
    error: Optional[str] = None


class ForensicReport(BaseModel):
    """FastAPI /analyze 回傳的完整結構化報告"""
    url: str
    analyzed_at_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    risk_score: Optional[int] = Field(
        default=None,
        ge=0,
        le=100,
        description="0（安全）至 100（高度確認釣魚／詐騙）；Stage 2 未順利執行時為 None",
    )
    risk_level: Literal["safe", "suspicious", "high_risk", "error"] = "error"
    stage2_error: Optional[str] = Field(
        default=None,
        description="Stage 2 推理 Agent 未順利執行時的錯誤訊息；正常完成時為 None",
    )
    claimed_brand: Optional[str] = Field(
        default=None, description="視覺 OCR 或網頁內容自稱的品牌（如：中華郵政、蝦皮購物）"
    )
    verified_identity: Optional[str] = Field(
        default=None, description="SSL 憑證與網域驗證出的真實身分（如：無組織欄位之 2 天期 DV 憑證）"
    )
    brand_identity_mismatch: bool = Field(
        default=False, description="跨模態核心指標：視覺宣稱品牌與 SSL 真實身分是否矛盾"
    )
    executive_summary: str = Field(..., description="給一般使用者看的一段話風險總結")
    evidences: list[EvidenceItem] = Field(default_factory=list)
    tool_traces: list[ToolTraceItem] = Field(default_factory=list)

    # 附帶原始結構化證據，供 Streamlit 卡片與 Chrome 插件進階展開使用
    ssl_info: Optional[SSLInspectionResult] = None
    domain_info: Optional[DomainTraceResult] = None
    ct_logs: Optional[CTLogResult] = None
    ocr_info: Optional[VisualOCRResult] = None
    form_info: Optional[FormScanResult] = None
    brand_verification: Optional[BrandVerificationResult] = None
