const RISK_TIERS = [
  { max: 29, label: "安全", icon: "🟢", accent: "#16a34a", bg: "#198754", fg: "#ffffff" },
  { max: 54, label: "輕微異常", icon: "🟡", accent: "#ca8a04", bg: "#eab308", fg: "#1f2937" },
  { max: 74, label: "高度可疑", icon: "🟠", accent: "#ea580c", bg: "#ea580c", fg: "#ffffff" },
  { max: 100, label: "極高風險", icon: "🔴", accent: "#dc3545", bg: "#dc3545", fg: "#ffffff" },
];

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const SEV_ICON = { high: "🔴", medium: "🟠", low: "🟡", info: "🔵" };

let activeTab = null;
let currentReport = null;
let elapsedTimer = null;

const $ = (id) => document.getElementById(id);

function getRiskTier(score) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  return RISK_TIERS.find((t) => s <= t.max) || RISK_TIERS[RISK_TIERS.length - 1];
}

function showView(viewId) {
  ["view-unsupported", "view-idle", "view-analyzing", "view-error", "view-report"].forEach(
    (id) => $(id).classList.toggle("hidden", id !== viewId)
  );
  if (viewId !== "view-analyzing" && elapsedTimer) {
    clearInterval(elapsedTimer);
    elapsedTimer = null;
  }
}

function startElapsedCounter(startedAt) {
  if (elapsedTimer) clearInterval(elapsedTimer);
  const update = () => {
    const sec = Math.max(0, Math.floor((Date.now() - startedAt) / 1000));
    $("elapsed-text").textContent = `已耗時 ${sec} 秒`;
  };
  update();
  elapsedTimer = setInterval(update, 1000);
}

function setFeedback(text, isError = false) {
  const el = $("action-feedback");
  if (!text) {
    el.classList.add("hidden");
    return;
  }
  el.textContent = text;
  el.classList.toggle("err", isError);
  el.classList.remove("hidden");
}

function renderReport(report) {
  currentReport = report;
  setFeedback("");
  showView("view-report");

  const isStage2Failed =
    report.risk_level === "error" || report.risk_score === null || report.risk_score === undefined;

  const scoreCard = $("score-card");
  const scoreNumber = $("score-number");
  const tierBadge = $("tier-badge");
  const spectrumWrap = $("spectrum-wrap");
  const stage2ErrBox = $("stage2-error-box");

  if (isStage2Failed) {
    scoreCard.style.borderTopColor = "#6c757d";
    scoreNumber.textContent = "N/A";
    scoreNumber.style.color = "#6c757d";
    tierBadge.textContent = "⚠️ 未順利呼叫 Agent";
    tierBadge.style.background = "#e9ecef";
    tierBadge.style.color = "#495057";
    spectrumWrap.classList.add("hidden");
    stage2ErrBox.textContent = `Stage 2 異常：${report.stage2_error || "LLM 回應異常，僅保留 Stage 1 客觀證據"}`;
    stage2ErrBox.classList.remove("hidden");
  } else {
    const s = Math.max(0, Math.min(100, Number(report.risk_score)));
    const tier = getRiskTier(s);
    scoreCard.style.borderTopColor = tier.accent;
    scoreNumber.textContent = String(s);
    scoreNumber.style.color = tier.accent;
    tierBadge.textContent = `${tier.icon} ${tier.label}`;
    tierBadge.style.background = tier.bg;
    tierBadge.style.color = tier.fg;
    spectrumWrap.classList.remove("hidden");
    $("spectrum-marker").style.left = `${s}%`;
    stage2ErrBox.classList.add("hidden");
  }

  $("mismatch-banner").classList.toggle("hidden", !report.brand_identity_mismatch);
  $("executive-summary").textContent = report.executive_summary || "無摘要";
  $("claimed-brand").textContent = report.claimed_brand || "未識別";
  $("verified-identity").textContent = report.verified_identity || "無法驗證";

  // 關鍵技術指標快覽
  const ssl = report.ssl_info;
  const dom = report.domain_info;
  const form = report.form_info;
  const ocr = report.ocr_info;

  $("m-ssl").textContent = ssl ? ssl.validation_level : "—";
  $("m-age").textContent =
    dom && dom.domain_age_days !== null && dom.domain_age_days !== undefined
      ? `${dom.domain_age_days} 天`
      : "未知";
  if (form) {
    const sensitive = form.has_password_field || form.has_sensitive_financial_field;
    $("m-form").textContent = `${form.form_count} / ${sensitive ? "⚠️有" : "無"}`;
  } else {
    $("m-form").textContent = "未掃描";
  }
  $("m-ocr").textContent =
    ocr && ocr.source !== "none" ? `${(ocr.detected_boxes || []).length} 區` : "未執行";

  // 證據鏈（依嚴重度排序，high 預設展開）
  const evidences = Array.isArray(report.evidences) ? [...report.evidences] : [];
  evidences.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  $("evidence-count").textContent = String(evidences.length);

  const listEl = $("evidences-list");
  listEl.replaceChildren();

  if (evidences.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "無可顯示的證據項目。";
    listEl.appendChild(empty);
  } else {
    evidences.forEach((ev) => {
      const details = document.createElement("details");
      details.className = "ev-item";
      if (ev.severity === "high" || isStage2Failed) {
        details.open = true;
      }

      const summary = document.createElement("summary");
      const icon = SEV_ICON[ev.severity] || "⚪";
      summary.textContent = `${icon} [${ev.category}] ${ev.title}`;

      const detail = document.createElement("div");
      detail.className = "ev-detail";
      detail.textContent = ev.detail;

      details.appendChild(summary);
      details.appendChild(detail);
      listEl.appendChild(details);
    });
  }
}

function applyState(state) {
  if (!state) {
    showView("view-idle");
    return;
  }
  if (state.status === "analyzing") {
    showView("view-analyzing");
    startElapsedCounter(state.startedAt || Date.now());
  } else if (state.status === "done" && state.report) {
    renderReport(state.report);
  } else if (state.status === "error") {
    $("error-message").textContent = state.error || "分析過程發生未知錯誤";
    showView("view-error");
  } else {
    showView("view-idle");
  }
}

async function triggerAnalyze() {
  if (!activeTab) return;
  showView("view-analyzing");
  startElapsedCounter(Date.now());

  try {
    const resp = await chrome.runtime.sendMessage({
      type: "START_ANALYZE",
      tabId: activeTab.id,
      windowId: activeTab.windowId,
      url: activeTab.url,
      title: activeTab.title || "",
    });

    if (!resp || !resp.ok) {
      $("error-message").textContent = (resp && resp.error) || "無法啟動分析流程";
      showView("view-error");
    } else if (resp.startedAt) {
      startElapsedCounter(resp.startedAt);
    }
  } catch (err) {
    $("error-message").textContent = `與背景服務通訊失敗：${err.message || err}`;
    showView("view-error");
  }
}

function exportJsonReport() {
  if (!currentReport) return;
  const blob = new Blob([JSON.stringify(currentReport, null, 2)], {
    type: "application/json",
  });
  const blobUrl = URL.createObjectURL(blob);
  const host = (() => {
    try {
      return new URL(currentReport.url).hostname.replace(/[^a-zA-Z0-9._-]+/g, "_");
    } catch (_) {
      return "report";
    }
  })();

  const a = document.createElement("a");
  a.href = blobUrl;
  a.download = `cera_report_${host}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
}

async function saveAndOpenDashboard() {
  if (!activeTab) return;
  const btn = $("btn-open-dashboard");
  btn.disabled = true;
  setFeedback("正在存入離線快照庫…");

  const resp = await chrome.runtime.sendMessage({
    type: "SAVE_SNAPSHOT",
    tabId: activeTab.id,
  });

  btn.disabled = false;
  if (resp && resp.ok && resp.dashboard_url) {
    setFeedback(`已存檔（${resp.filename}），正在開啟儀表板…`);
    await chrome.tabs.create({ url: resp.dashboard_url });
  } else {
    setFeedback((resp && resp.error) || "快照存檔失敗", true);
  }
}

async function checkBackendHealth() {
  const pill = $("api-status");
  const resp = await chrome.runtime.sendMessage({ type: "CHECK_HEALTH" });
  pill.classList.remove("api-checking", "api-ok", "api-down");
  if (resp && resp.ok) {
    pill.textContent = "● 後端已連線";
    pill.classList.add("api-ok");
  } else {
    pill.textContent = "● 後端未啟動";
    pill.classList.add("api-down");
  }
}

async function init() {
  checkBackendHealth();

  const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
  activeTab = tabs[0] || null;

  if (!activeTab || !activeTab.url) {
    $("current-url").textContent = "無法取得分頁資訊";
    showView("view-unsupported");
    return;
  }

  $("current-url").textContent = activeTab.url;
  $("current-url").title = activeTab.url;

  if (!/^https?:\/\//i.test(activeTab.url)) {
    showView("view-unsupported");
    return;
  }

  const resp = await chrome.runtime.sendMessage({
    type: "GET_STATE",
    tabId: activeTab.id,
    url: activeTab.url,
  });
  applyState(resp ? resp.state : null);

  // 監聽背景分析完成事件，即時切換畫面
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "session" || !activeTab) return;
    const key = `tab_${activeTab.id}`;
    if (changes[key]) {
      const next = changes[key].newValue;
      if (next && next.url === activeTab.url) {
        applyState(next);
      }
    }
  });
}

$("btn-start").addEventListener("click", triggerAnalyze);
$("btn-retry-err").addEventListener("click", triggerAnalyze);
$("btn-reanalyze").addEventListener("click", triggerAnalyze);
$("btn-export-json").addEventListener("click", exportJsonReport);
$("btn-open-dashboard").addEventListener("click", saveAndOpenDashboard);
$("btn-cancel").addEventListener("click", async () => {
  if (!activeTab) return;
  await chrome.runtime.sendMessage({ type: "CANCEL_ANALYZE", tabId: activeTab.id });
  showView("view-idle");
});

init();