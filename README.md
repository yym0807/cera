# CERA：結合憑證鑑識與跨模態證據推理的防釣魚 Agent

**CERA（Certificate & Evidence Reasoning Agent）** 是一個結合 **SSL 憑證深度鑑識**、**外部品牌官方網域查證** 與 **網頁視覺 OCR（RapidOCR）** 的智慧防釣魚偵測系統。系統以 `qwen3.6:35b-a3b` 作為雙階段自主決策核心，專門偵測掛載合法免費憑證、使用免洗網域、濫用共享託管平台（LOTS）及圖片藏字的零時差（Zero-day）釣魚與詐騙網站，並提供 Streamlit 鑑識儀表板與 Chrome 瀏覽器擴充功能兩種操作介面。

## 系統運作流程

1. **第一階段（快速蒐證與動態調度，關閉深度推理）**
   * **優先身分鑑識**：固定先執行網域與跳轉追蹤（WHOIS 網齡、URL 混淆特徵、免費託管平台偵測、反 SSRF 攔截）與 SSL 憑證解析（簽發年齡、DV/OV/EV 驗證等級、組織欄 `O`、SAN 網域）。
   * **動態追查**：依初步異常訊號自主決定是否補查憑證透明度日誌（`crt.sh`／Cert Spotter CT Logs）、敏感表單與跨域外傳／跳板連結掃描，或以 RapidOCR 辨識網頁截圖文字。
   * **品牌官方網域查證**：針對共享託管平台或缺乏 OV/EV 組織背書之頁面，自動透過外部搜尋比對網頁宣稱品牌的官方主網域。
2. **第二階段（跨模態交叉判決，開啟 `enable_thinking`）**
   * 將外部網頁文字、OCR 結果與搜尋摘要隔離於獨立標籤中以防範間接提示詞注入，交叉比對「視覺宣稱品牌」與「憑證／網域真實身分」是否矛盾，最終輸出風險評分（0–100）、風險等級與可解釋的證據鏈報告。

---

## 執行步驟

### 環境需求
* **Python 版本**：**Python 3.14**
* 建議建立獨立的虛擬環境（例如使用 `venv` 或 `conda`）再安裝套件，以避免與系統既有套件產生衝突。

### 步驟 1：安裝相依套件與瀏覽器
請先切換至專案根目錄，安裝 Python 套件與 Playwright 無頭瀏覽器（供即時網址無痕截圖與靶機渲染使用）：

```bash
pip install -r requirements.txt
playwright install chromium
```

### 步驟 2：設定環境變數（`.env`）與憑證
1. 將專案根目錄的 `.env.example` 複製並重新命名為 `.env`。
2. 開啟 `.env`，填入必要的 API 金鑰與設定：

```dotenv
# 必填：LLM API 金鑰
NMLAB_API_KEY=填入API_KEY

# 選填：外部品牌查證 API（皆提供免信用卡免費額度；若留空則自動改用 ddgs 進行免費搜尋）
SERPER_API_KEY=
TAVILY_API_KEY=
```

* **`NMLAB_API_KEY`（必填）**：供雙階段推理 Agent 與品牌抽取使用。
* **`SERPER_API_KEY`、`TAVILY_API_KEY`（選填）**：供外部品牌官方網域查證使用。兩者皆有免信用卡免費額度；系統將依序優先使用 Serper → Tavily，若皆未填寫則自動降級使用本機 `ddgs` 套件查詢，不影響系統執行。
* **課程自簽憑證（視伺服器環境設定）**：若連線的 LLM API 伺服器使用自簽憑證，請將憑證檔（`.crt` / `.pem`）放置於專案根目錄的 `certs/` 資料夾，並確認 `.env` 中的 `LLM_CA_CERT_PATH` 指向該檔案。

### 步驟 3：啟動後端與儀表板服務（開啟兩個終端機）
請於專案根目錄開啟**兩個終端機視窗**（若使用虛擬環境，請於兩個視窗中皆先啟用環境），分別執行以下指令：

**終端機 1：啟動 FastAPI 後端服務**（Streamlit 儀表板與 Chrome 擴充功能皆須連線至此服務）
```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000
```
* 啟動後可於瀏覽器開啟 `http://127.0.0.1:8000/health` 確認服務狀態，或至 `http://127.0.0.1:8000/docs` 檢視 API 文件。

**終端機 2：啟動 Streamlit 鑑識儀表板**
```bash
streamlit run dashboard/app.py
```
* 啟動後請於瀏覽器開啟 `http://localhost:8501` 即可操作（若於無桌面環境啟動，可加上 `--server.headless true`）。

### 步驟 4：開始使用系統

#### 方式 A：使用 Streamlit 鑑識儀表板
開啟 `http://localhost:8501` 後，左側欄提供三種操作模式：
* **🌐 即時網址鑑識**：貼上欲檢測的網址，後端將以無痕沙盒瀏覽器自動截圖並執行雙階段跨模態鑑識（亦內建安全對照組與反 SSRF 快捷測試）。
* **🎯 內建靶機一鍵實測**：一鍵載入 `mock_phishing_sites/` 內建的 5 支高仿真釣魚／詐騙靶機網頁，快速體驗完整鑑識流程與 OCR 紅框視覺化結果。
* **💾 離線快照重播**：免呼叫 LLM，直接載入先前儲存於 `mock_phishing_sites/` 的 `.json` 鑑識快照與截圖進行檢視。

#### 方式 B：安裝與使用 Chrome 瀏覽器擴充功能（選用）
使用前請確認**終端機 1 的 FastAPI 後端已啟動**（若需一鍵開啟儀表板檢視完整報告，請同時保持終端機 2 運行）。

1. 開啟 Chrome 瀏覽器並前往 `chrome://extensions/`。
2. 開啟右上角的 **開發人員模式**。
3. 點擊左上角的 **載入未封裝項目**，選取本專案內的 `extension/` 資料夾（該資料夾內應直接包含 `manifest.json`）。
4. 點擊瀏覽器工具列的 CERA 圖示，確認右上角顯示 **`● 後端已連線`**。
5. 點擊 **「🚀 開始鑑識此網頁」**，擴充功能將擷取當前分頁畫面與脫敏 DOM 送往後端分析；完成後可於彈窗檢視風險分數，或點擊 **「存入並開儀表板」** 檢視完整證據鏈與 OCR 紅框疊圖。

---

## 專案目錄結構

```text
cera/
├── backend/
│   ├── main.py             # FastAPI 本地服務入口
│   ├── config.py           # 環境變數與系統參數設定
│   ├── schemas.py          # API 請求、鑑識工具輸出與最終報告資料格式
│   ├── agent/              # LLM 連線封裝、雙階段調度核心與防注入 Prompt
│   └── tools/              # SSL、網域追蹤、CT Logs、表單掃描、RapidOCR 與品牌查證工具
├── dashboard/              # Streamlit 鑑識儀表板前端
├── extension/              # Chrome 瀏覽器擴充功能 (Manifest V3)
├── mock_phishing_sites/    # Demo 與測試用高仿真釣魚／詐騙靶機與快照庫
├── scripts/                # 自動化回歸測試與評估腳本
├── certs/                  # 放置伺服器自簽憑證 (.crt / .pem)
├── .env.example            # 環境變數範本
└── requirements.txt        # Python 套件清單
```

---

## 選用：執行反 SSRF 安全測試

若需驗證系統的 SSRF 防護機制（涵蓋私有 IP 攔截、逐跳轉址檢查、Playwright Route Guard 與回應大小上限，共 26 項測試），可於專案根目錄執行：

```bash
python -m scripts.test_ssrf
```

> 註：測試項目中的 `localtest.me` 與 `nip.io` 需進行外部 DNS 解析，請在具備網路連線的環境下執行。

---

## 常見問題與備註

* **Chrome 受保護頁面限制**：針對 `chrome://` 或 Chrome 線上應用程式商店（`chromewebstore.google.com`）等瀏覽器限制頁面，Chrome 禁止擴充功能截圖與注入腳本，系統會自動降級略過視覺 OCR，改由網域、SSL 與品牌查證完成分析。
* **Linux 環境缺少函式庫**：
  * 若執行 RapidOCR 發生缺少 `libGL.so.1` 錯誤，請補裝：`sudo apt update && sudo apt install -y libgl1 libglib2.0-0`。
  * 若 Playwright 啟動 Chromium 缺少系統相依函式庫，請改執行：`playwright install --with-deps chromium`。