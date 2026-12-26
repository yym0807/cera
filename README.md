# CERA：結合憑證鑑識與跨模態證據推理的防釣魚 Agent

**CERA（Certificate & Evidence Reasoning Agent）** 結合 **網路層 SSL 憑證深度鑑識**、**外部品牌官方網域查證** 與 **多媒體視覺 OCR（RapidOCR）**，並以 `qwen3.6:35b-a3b` 作為雙階段自主決策核心，專門偵測掛載合法免費憑證、使用免洗網域、濫用共享託管平台（LOTS）與圖片藏字的零時差（Zero-day）釣魚與詐騙網站。

## 系統運作流程

1. **第一階段（快速蒐證與動態調度，關閉深度推理）**
   * **優先身分鑑識**：固定先執行網域／跳轉追蹤（WHOIS 年齡、URL 混淆、免費託管平台偵測、反 SSRF 攔截）與 SSL 憑證解析（簽發年齡、DV/OV/EV、組織欄 `O`、SAN）。
   * **動態追查**：依初步異常自主決定是否補查 `crt.sh`／Cert Spotter CT Logs、表單跨域外傳與跳板連結掃描，或執行截圖 OCR 辨識網頁宣稱的品牌與話術。
   * **品牌官方網域查證**：針對共享託管平台或缺乏 OV/EV 組織背書之頁面，條件觸發外部搜尋比對宣稱品牌的官方主網域。
2. **第二階段（跨模態交叉判決，開啟 `enable_thinking`）**
   * 將外部網頁、OCR 文字與外部搜尋結果包覆於獨立隔離標籤以防範間接提示詞注入，交叉對撞「視覺宣稱品牌」與「憑證／網域真實身分」是否矛盾，輸出含風險評分（0–100）與具體證據鏈的結構化報告。

## 專案結構與分工

```text
trustlens/
├── backend/
│   ├── schemas.py          # [三人共用合約] API 請求、工具輸出與最終報告資料格式
│   ├── main.py / config.py # [yym] FastAPI 本地服務入口與環境設定
│   ├── agent/              # [weichen] LLM 連線封裝、雙階段調度核心與防注入 Prompt
│   └── tools/              # [weichen] SSL、網域追蹤、CT Logs、表單掃描、RapidOCR 與品牌查證工具
├── dashboard/              # [ray] 第一階段 Streamlit 鑑識儀表板
├── extension/              # [ray] 第二階段 Chrome 瀏覽器擴充功能 (Manifest V3)
├── mock_phishing_sites/    # [ray] Demo 與評估用高仿真釣魚／詐騙靶機與快照庫
├── certs/                  # [不進 Git] 放置課程伺服器自簽憑證 (.crt / .pem)
├── start_cera.sh           # 一鍵同時啟動 FastAPI 後端與 Streamlit 儀表板腳本
├── .env.example            # 環境變數範本
└── requirements.txt        # 專案套件清單
```

## 組員環境建置步驟

### 1. 下載專案並建立 Python 環境
建議使用 Conda 建立獨立環境（亦可使用 `python -m venv .venv`）：

```bash
git clone <你的倉庫網址>
cd trustlens

conda create -n trustlens python=3.14 -y
conda activate trustlens
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

# 下載 Playwright 無頭瀏覽器（供即時網址無痕截圖與靶機渲染 OCR 使用）
playwright install chromium
```

> **WSL／Linux 使用者備註**：
> * 若執行 RapidOCR 發生缺少 `libGL.so.1` 錯誤，請補裝：`sudo apt update && sudo apt install -y libgl1 libglib2.0-0`。
> * 若 Playwright 啟動 Chromium 缺少系統函式庫，請改執行：`playwright install --with-deps chromium`。

### 2. 設定金鑰與課程憑證
1. 複製環境變數範本並填入個人金鑰與課程 API 位址：
   ```bash
   cp .env.example .env
   ```
2. 將課程提供的自簽憑證檔放入 `certs/` 資料夾，並確認 `.env` 中的 `LLM_CA_CERT_PATH` 指向該檔名。

### 3. 驗證環境、介面合約與反 SSRF 回歸測試
確認共用資料合約可正常匯入，並執行反 SSRF 安全邊界回歸測試（請於專案根目錄執行）：

```bash
# 驗證共用 Schema 合約
python -c "from backend.schemas import AnalyzeRequest; print('Schema OK:', AnalyzeRequest(url='[https://example.com](https://example.com)'))"

# 執行反 SSRF 縱深防禦回歸測試（共 26 項）
python -m scripts.test_ssrf
```

> **測試說明**：`scripts/test_ssrf.py` 涵蓋 `ssrf_guard`、`domain_tracer`／`form_scanner` 逐跳轉址攔截、`ssl_inspector` 與 `visual_ocr` 連線前阻斷、Playwright Route Guard，以及 2 MB 回應上限驗證。其中 `localtest.me` 與 `nip.io` 測項會查詢外部 DNS，請在具備對外網路連線的環境下執行。

## 啟動服務（後端 API 與鑑識儀表板）

請先確認已切換至專案根目錄並啟用對應 Python 環境（`conda activate trustlens`）。

### 方式一（推薦）：使用 `start_cera.sh` 一鍵啟動
適合日常測試與 Demo，不需開啟兩個終端機，按下一次 `Ctrl+C` 即可同時關閉兩個服務。

1. 首次使用請先賦予執行權限（僅需執行一次）：
   ```bash
   chmod +x start_cera.sh
   ```
2. 啟動 FastAPI（`127.0.0.1:8000`）與 Streamlit（`localhost:8501`）：
   ```bash
   # 穩定／Demo 模式（不啟用自動重載，避免中斷分析連線）
   ./start_cera.sh

   # 後端開發模式（僅監控 backend/ 目錄自動重載）
   ./start_cera.sh --reload
   ```

> 若使用 `.venv`，`start_cera.sh` 會自動啟用；若使用 Conda，請先執行 `conda activate trustlens` 再執行腳本。若腳本曾於 Windows 編輯器存檔，請確認換行符號為 LF。

### 方式二：分別手動啟動（兩組終端機）

**1. 啟動 FastAPI 後端服務（Chrome 擴充功能必要相依）**
```bash
# 穩定／Demo 模式（推薦）
uvicorn backend.main:app --host 127.0.0.1 --port 8000

# 開發模式（僅在修改 backend/ 程式碼時使用）
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir backend
```
* 啟動後可開啟 `http://127.0.0.1:8000/health` 確認狀態，或至 `http://127.0.0.1:8000/docs` 檢視 API 文件。
* **注意事項**：測試擴充功能或 Demo 時建議**不要加 `--reload`**，避免儲存檔案時重啟伺服器、中斷耗時 15–30 秒的分析請求，或導致 RapidOCR 模型重新冷啟動。

**2. 啟動 Streamlit 鑑識儀表板**
```bash
# 一般桌面環境啟動（會自動開啟瀏覽器）
streamlit run dashboard/app.py

# WSL／遠端伺服器／無頭模式啟動（不會嘗試自動彈出瀏覽器）
streamlit run dashboard/app.py --server.headless true
```

啟動後於瀏覽器開啟 `http://localhost:8501`，側邊欄提供三種操作模式：
* **🌐 即時網址鑑識**：貼上可疑網址，後端以無痕沙盒瀏覽器自動截圖並執行雙階段跨模態鑑識（亦內建安全對照組與反 SSRF 快捷測試）。
* **🎯 內建靶機一鍵實測**：一鍵載入 `mock_phishing_sites/` 下的 5 支高仿真釣魚／詐騙網頁進行完整測試與 OCR 紅框驗證。
* **💾 離線快照重播**：免呼叫 LLM，秒開先前從儀表板或擴充功能儲存於 `mock_phishing_sites/` 的 `.json` 鑑識快照與截圖。

## 安裝與使用 Chrome 瀏覽器擴充功能

Chrome 擴充功能位於 `extension/` 資料夾，使用前請先啟動本機 FastAPI 後端（若需一鍵開啟儀表板檢視完整報告，請同時啟動 Streamlit）。

### 1. 載入未封裝擴充功能
1. 開啟 Chrome 瀏覽器並前往 `chrome://extensions/`。
2. 開啟右上角的 **開發人員模式**。
3. 點擊左上角的 **載入未封裝項目**，選取專案內的 `extension/` 資料夾（裡面應直接包含 `manifest.json`）。
4. 之後若有修改 `extension/` 程式碼，回到 `chrome://extensions/` 點擊該卡片的 **重新載入（↻）** 即可套用。

> **WSL 開發環境載入方式**：
> 1. 在 WSL 終端機執行以下指令取得對應的 Windows 路徑：
>    ```bash
>    cd extension && wslpath -w .
>    ```
>    （輸出會類似 `\\wsl.localhost\Ubuntu\home\<使用者名稱>\...\trustlens\extension`；亦可執行 `explorer.exe .` 開啟檔案總管複製路徑。）
> 2. 在 Chrome「載入未封裝項目」的資料夾選擇視窗貼上該路徑並選取即可。
> 3. **備案**：若 UNC 路徑讀取緩慢或出現權限異常，可先複製到 Windows 桌面再載入：
>    ```bash
>    cp -r extension /mnt/c/Users/<Windows使用者名稱>/Desktop/cera_extension
>    ```
> 4. WSL2 預設會自動轉發 `127.0.0.1:8000` 至 Windows Chrome；若後端已啟動但彈窗仍顯示未連線，請確認 Windows 防火牆未封鎖 `8000`／`8501` 埠，或改以 `--host 0.0.0.0` 啟動 `uvicorn`。

### 2. 使用方式與注意事項
* 點擊瀏覽器工具列的 CERA 圖示，確認右上角狀態為 **`● 後端已連線`**。
* 點擊 **「🚀 開始鑑識此網頁」** 後，擴充功能會同步擷取目前分頁畫面與脫敏 DOM 送往後端分析；分析期間可隨時關閉彈窗，背景完成後會自動在圖示角標顯示風險分數。
* 分析完成後可點擊 **「存入並開儀表板」**，透過 `POST /snapshots` 儲存本次報告與截圖，並自動開啟 Streamlit 儀表板檢視完整證據鏈與 OCR 紅框疊圖。
* **受保護頁面說明**：針對 `chrome://` 或 Chrome 線上應用程式商店（`chromewebstore.google.com`）等瀏覽器限制頁面，Chrome 禁止擴充功能截圖與注入腳本，CERA 會自動降級略過視覺 OCR，改由後端透過網域、SSL 與品牌查證完成分析。

## 安全與協作規範

* **嚴禁上傳機密檔案**：`.env` 與 `certs/` 內的憑證檔已列入 `.gitignore`，執行 `git push` 前請務必以 `git status` 確認未誤追蹤。
* **修改共用合約前先同步**：若需增減 `backend/schemas.py` 欄位，請先於群組通知全組再修改，避免前後端與工具欄位對不上。