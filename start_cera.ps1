param(
    [switch]$Reload,
    [string]$EnvName = "trustlens"
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectDir

# 1. 自動啟用 Conda 環境（若找不到 Conda 則退回檢查 .venv）
if ($env:CONDA_DEFAULT_ENV -ne $EnvName) {
    $condaCmd = Get-Command conda -ErrorAction SilentlyContinue
    if ($condaCmd -and $condaCmd.CommandType -eq "Function") {
        Write-Host "[CERA] 正在啟用 Conda 環境：$EnvName" -ForegroundColor Cyan
        conda activate $EnvName
    } else {
        $condaExe = if ($condaCmd) { $condaCmd.Source } else { $null }
        if (-not $condaExe) {
            $candidates = @(
                "$env:USERPROFILE\miniconda3\Scripts\conda.exe",
                "$env:USERPROFILE\anaconda3\Scripts\conda.exe",
                "$env:LOCALAPPDATA\miniconda3\Scripts\conda.exe",
                "$env:LOCALAPPDATA\anaconda3\Scripts\conda.exe",
                "C:\ProgramData\miniconda3\Scripts\conda.exe",
                "C:\ProgramData\anaconda3\Scripts\conda.exe"
            )
            $condaExe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
        }

        if ($condaExe) {
            Write-Host "[CERA] 載入 Conda Hook 並啟用環境：$EnvName" -ForegroundColor Cyan
            (& $condaExe "shell.powershell" "hook") | Out-String | Invoke-Expression
            conda activate $EnvName
        } elseif (Test-Path (Join-Path $ProjectDir ".venv\Scripts\Activate.ps1")) {
            Write-Host "[CERA] 偵測到 .venv，自動啟用虛擬環境" -ForegroundColor Cyan
            & (Join-Path $ProjectDir ".venv\Scripts\Activate.ps1")
        } else {
            Write-Warning "找不到 Conda 或 .venv，將直接使用目前環境的 python"
        }
    }
}

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    Write-Error "找不到 python，請先確認已安裝 Conda 並建立環境 '$EnvName'。"
    exit 1
}
$pythonExe = $pythonCmd.Source
Write-Host "[CERA] 使用 Python：$pythonExe" -ForegroundColor DarkGray

# 2. 組合 FastAPI 與 Streamlit 啟動參數
$uvicornArgs = @("-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8000")
if ($Reload) {
    $uvicornArgs += @("--reload", "--reload-dir", "backend")
    Write-Host "[CERA] 開發模式：已啟用 FastAPI 自動重載（僅監控 backend/）" -ForegroundColor Yellow
}

$streamlitArgs = @("-m", "streamlit", "run", "dashboard/app.py", "--server.headless", "true")

$uvicornProc = $null
$streamlitProc = $null

try {
    Write-Host "[CERA] 啟動 FastAPI 後端：http://127.0.0.1:8000" -ForegroundColor Green
    $uvicornProc = Start-Process -FilePath $pythonExe -ArgumentList $uvicornArgs -NoNewWindow -PassThru

    Write-Host "[CERA] 啟動 Streamlit 儀表板：http://localhost:8501" -ForegroundColor Green
    $streamlitProc = Start-Process -FilePath $pythonExe -ArgumentList $streamlitArgs -NoNewWindow -PassThru

    Write-Host "[CERA] 按下 Ctrl+C 即可同時關閉兩個服務" -ForegroundColor Cyan

    # 對應 bash 的 wait -n：任一服務異常結束時自動進入 finally 關閉另一個
    while (-not $uvicornProc.HasExited -and -not $streamlitProc.HasExited) {
        Start-Sleep -Milliseconds 400
    }
}
finally {
    Write-Host ""
    Write-Host "[CERA] 正在關閉後端與儀表板..." -ForegroundColor Yellow
    foreach ($proc in @($uvicornProc, $streamlitProc)) {
        if ($null -ne $proc) {
            # /T 會連同 --reload 產生的子程序樹一併清除，避免 8000/8501 埠被占用
            cmd /c "taskkill /PID $($proc.Id) /T /F >nul 2>&1"
        }
    }
    Write-Host "[CERA] 已全部關閉" -ForegroundColor Green
}