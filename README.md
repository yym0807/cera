# TrustLens：基於 SSL 深度鑑識與跨圖文推理之防釣魚／防詐瀏覽器 Agent

TrustLens 結合 **網路層 SSL 憑證深度鑑識** 與 **多媒體視覺 OCR（RapidOCR）**，並以 `qwen3.6:35b-a3b` 作為雙階段自主決策核心，專門偵測掛載合法免費憑證、使用免洗網域與圖片藏字的零時差（Zero-day）釣魚與詐騙網站。

## 系統運作流程

1. **第一階段（快速蒐證與動態調度，關閉深度推理）**
   * **優先身分鑑識**：固定先執行 SSL 憑證解析（簽發年齡、DV/OV/EV、組織欄 `O`、SAN）與網域／跳轉追蹤（WHOIS 年齡、URL 混淆、反 SSRF 攔截）。
   * **動態追查**：依初步異常自主決定是否補查 `crt.sh` CT Logs、表單跨域外傳掃描，或執行截圖 OCR 辨識網頁宣稱的品牌與話術。
2. **第二階段（跨模態交叉判決，開啟 `enable_thinking`）**
   * 將外部網頁與 OCR 文字包覆於獨立資料標籤以防範間接提示詞注入，交叉對撞「視覺宣稱品牌」與「SSL 真實身分」是否矛盾，輸出含風險評分（0–100）與具體證據鏈的結構化報告。

## 專案結構與分工

```text
trustlens/
├── backend/
│   ├── schemas.py          # [三人共用合約] API 請求、工具輸出與最終報告資料格式
│   ├── main.py / config.py # [yym] FastAPI 本地服務入口與環境設定
│   ├── agent/              # [weichen] LLM 連線封裝、雙階段調度核心與防注入 Prompt
│   └── tools/              # [weichen] SSL、網域跳轉、CT Logs、表單掃描與 RapidOCR 工具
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
```

> **WSL 使用者備註**：若執行 RapidOCR 發生缺少 `libGL.so.1` 錯誤，請補裝系統依賴：`sudo apt update && sudo apt install -y libgl1 libglib2.0-0`。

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

## 安全與協作規範

* **嚴禁上傳機密檔案**：`.env` 與 `certs/` 內的憑證檔已列入 `.gitignore`，執行 `git push` 前請務必以 `git status` 確認未誤追蹤。
* **修改共用合約前先同步**：若需增減 `backend/schemas.py` 欄位，請先於群組通知全組再修改，避免前後端與工具欄位對不上。