# TrustLens 高仿真釣魚／詐騙測試靶機

本資料夾收錄供 TrustLens 系統整合測試與 Demo 使用的靜態釣魚靶機頁面。
每個靶機針對不同的詐騙手法設計，對應後端鑑識工具的偵測能力。

## 靶機清單

| # | 檔案 | 模擬手法 | 預期觸發的偵測工具 |
|---|---|---|---|
| 1 | `01_post_delivery_scam.html` | 中華郵政包裹補繳詐騙（信用卡＋OTP＋跨域外傳） | ssl_inspector, domain_tracer, form_scanner, visual_ocr |
| 2 | `02_bank_login_phish.html` | 國泰世華網銀登入釣魚（帳密竊取＋品牌冒充） | ssl_inspector, domain_tracer, form_scanner |
| 3 | `03_oneclick_shopping_scam.html` | 一頁式購物詐騙（限時搶購＋信用卡竊取＋無 form JS 外傳） | form_scanner, visual_ocr, domain_tracer |
| 4 | `04_image_text_evasion.html` | 圖片藏字規避傳統審查（SVG 內嵌文字＋品牌冒充） | visual_ocr, ssl_inspector, domain_tracer |
| 5 | `05_redirect_chain_phish.html` | 多層跳轉＋短網址偽裝（meta refresh 連環跳轉） | domain_tracer, ssl_inspector |

## 本機啟動方式

```bash
cd mock_phishing_sites
python -m http.server 8080
```

然後以瀏覽器開啟 `http://localhost:8080/01_post_delivery_scam.html` 等頁面。

## 搭配 TrustLens 後端測試

```bash
# 啟動後端
cd .. && uvicorn backend.main:app --reload

# 透過 API 送出測試（以靶機 1 為例）
curl -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"url": "https://post-tw-redelivery.top/pay", "page_title": "中華郵政包裹異常補繳通知", "source": "dashboard"}'
```

## 安全聲明

這些頁面僅供學術資安研究與系統測試用途，所有表單提交皆指向不存在的假網域，不會造成任何實際資料外洩。
