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
├── mock_phishing_sites/    # [ray] Demo 與評估用高仿真釣魚／詐騙靶機
├── certs/                  # [不進 Git] 放置課程伺服器自簽憑證 (.crt / .pem)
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

### 3. 驗證環境與介面合約
```bash
python -c "from backend.schemas import AnalyzeRequest; print('Schema OK:', AnalyzeRequest(url='[https://example.com](https://example.com)'))"
```

## 啟動鑑識儀表板（Streamlit Dashboard）

確認已啟動對應 Python 環境（`conda activate trustlens`）並位於專案根目錄後，執行以下指令即可啟動儀表板：

```bash
# 一般桌面環境啟動（會自動開啟瀏覽器）
streamlit run dashboard/app.py

# WSL／遠端伺服器／無頭模式啟動（不會嘗試自動彈出瀏覽器）
streamlit run dashboard/app.py --server.headless true
```

啟動後於瀏覽器開啟終端機顯示的網址（預設為 `http://localhost:8501`），側邊欄提供三種操作模式：
* **🌐 即時網址鑑識**：貼上可疑網址，後端以無痕沙盒瀏覽器自動截圖並執行雙階段跨模態鑑識（亦內建安全對照組與反 SSRF 快捷測試）。
* **🎯 內建靶機一鍵實測**：一鍵載入 `mock_phishing_sites/` 下的 5 支高仿真釣魚／詐騙網頁進行完整測試與 OCR 紅框驗證。
* **💾 離線快照重播**：免呼叫 LLM，秒開先前從儀表板儲存於 `mock_phishing_sites/` 的 `.json` 鑑識快照與截圖。

## 安全與協作規範

* **嚴禁上傳機密檔案**：`.env` 與 `certs/` 內的憑證檔已列入 `.gitignore`，執行 `git push` 前請務必以 `git status` 確認未誤追蹤。
* **修改共用合約前先同步**：若需增減 `backend/schemas.py` 欄位，請先於群組通知全組再修改，避免前後端與工具欄位對不上。