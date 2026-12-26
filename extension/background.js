const API_BASE = "http://127.0.0.1:8000";
const ANALYZE_TIMEOUT_MS = 120000;

function tabKey(tabId) {
  return `tab_${tabId}`;
}

function getTierBadgeColor(score) {
  if (score <= 29) return "#198754";
  if (score <= 54) return "#eab308";
  if (score <= 74) return "#ea580c";
  return "#dc3545";
}

function withTimeout(promise, ms, fallbackValue = null) {
  return Promise.race([
    promise,
    new Promise((resolve) => setTimeout(() => resolve(fallbackValue), ms)),
  ]);
}

async function setBadge(tabId, text, color) {
  try {
    await chrome.action.setBadgeText({ tabId, text });
    if (color) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color });
    }
  } catch (_) {}
}

async function captureTabBase64(windowId) {
  try {
    const dataUrl = await withTimeout(
      chrome.tabs.captureVisibleTab(windowId, { format: "jpeg", quality: 82 }),
      3000,
      null
    );
    if (!dataUrl) return null;
    const idx = dataUrl.indexOf(",");
    return idx >= 0 ? dataUrl.slice(idx + 1) : dataUrl;
  } catch (err) {
    console.warn("[CERA] 截圖失敗，將略過視覺 OCR：", err);
    return null;
  }
}

async function extractDomPayload(tabId) {
  try {
    const results = await withTimeout(
      chrome.scripting.executeScript({
        target: { tabId },
        files: ["content_extractor.js"],
      }),
      3000,
      null
    );
    if (Array.isArray(results) && results[0] && results[0].result) {
      return results[0].result;
    }
  } catch (err) {
    console.warn("[CERA] DOM 萃取失敗，將改由後端抓取：", err);
  }
  return null;
}

async function runAnalyzeInBackground(tabId, startedAt, requestPayload) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ANALYZE_TIMEOUT_MS);

  // MV3 保活心跳：每 20 秒呼叫一次輕量 API，防止 Service Worker 在等待後端時被 Chrome 休眠回收
  const keepAlive = setInterval(() => {
    chrome.runtime.getPlatformInfo(() => {});
  }, 20000);

  try {
    const resp = await fetch(`${API_BASE}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(requestPayload),
      signal: controller.signal,
    });

    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const errJson = await resp.json();
        if (errJson && errJson.detail) detail = String(errJson.detail);
      } catch (_) {}
      throw new Error(`後端回應異常（${detail}）`);
    }

    const report = await resp.json();

    const cur = (await chrome.storage.session.get(tabKey(tabId)))[tabKey(tabId)];
    if (!cur || cur.startedAt !== startedAt) {
      return;
    }

    await chrome.storage.session.set({
      [tabKey(tabId)]: {
        status: "done",
        url: requestPayload.url,
        startedAt,
        finishedAt: Date.now(),
        report,
        screenshot_base64: requestPayload.screenshot_base64 || null,
      },
    });

    const isStage2Failed =
      report.risk_level === "error" || report.risk_score === null || report.risk_score === undefined;
    if (isStage2Failed) {
      await setBadge(tabId, "!", "#6c757d");
    } else {
      await setBadge(tabId, String(report.risk_score), getTierBadgeColor(report.risk_score));
    }
  } catch (err) {
    const cur = (await chrome.storage.session.get(tabKey(tabId)))[tabKey(tabId)];
    if (!cur || cur.startedAt !== startedAt) {
      return;
    }

    const errMsg =
      err.name === "AbortError"
        ? `分析逾時（超過 ${Math.round(ANALYZE_TIMEOUT_MS / 1000)} 秒），請稍後重試`
        : err.message && err.message.includes("Failed to fetch")
          ? `無法連線至 CERA 後端（${API_BASE}），請確認 FastAPI 服務已啟動`
          : err.message || "未知錯誤";

    await chrome.storage.session.set({
      [tabKey(tabId)]: {
        status: "error",
        url: requestPayload.url,
        startedAt,
        finishedAt: Date.now(),
        error: errMsg,
      },
    });
    await setBadge(tabId, "!", "#6c757d");
  } finally {
    clearTimeout(timer);
    clearInterval(keepAlive);
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "CHECK_HEALTH") {
        try {
          const resp = await fetch(`${API_BASE}/health`, { method: "GET" });
          sendResponse({ ok: resp.ok });
        } catch (_) {
          sendResponse({ ok: false });
        }
        return;
      }

      if (msg.type === "GET_STATE") {
        const stored = (await chrome.storage.session.get(tabKey(msg.tabId)))[tabKey(msg.tabId)];
        if (stored && stored.url === msg.url) {
          // 殭屍狀態防呆：若超過逾時上限仍停在 analyzing，代表背景工作已中斷，自動恢復為錯誤狀態
          if (
            stored.status === "analyzing" &&
            Date.now() - (stored.startedAt || 0) > ANALYZE_TIMEOUT_MS + 5000
          ) {
            const recovered = {
              status: "error",
              url: stored.url,
              startedAt: stored.startedAt,
              finishedAt: Date.now(),
              error: "背景分析已逾時或工作執行緒已重置，請點擊重新嘗試",
            };
            await chrome.storage.session.set({ [tabKey(msg.tabId)]: recovered });
            await setBadge(msg.tabId, "!", "#6c757d");
            sendResponse({ state: recovered });
            return;
          }
          sendResponse({ state: stored });
        } else {
          sendResponse({ state: null });
        }
        return;
      }

      if (msg.type === "CANCEL_ANALYZE") {
        await chrome.storage.session.remove(tabKey(msg.tabId));
        await setBadge(msg.tabId, "", null);
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === "START_ANALYZE") {
        const { tabId, windowId, url, title } = msg;
        if (!url || !/^https?:\/\//i.test(url)) {
          sendResponse({ ok: false, error: "僅支援 http:// 或 https:// 網頁進行鑑識分析" });
          return;
        }

        const isRestrictedHost = /^https?:\/\/(chromewebstore\.google\.com|chrome\.google\.com\/webstore)/i.test(url);
        const [screenshotB64, domPayload] = isRestrictedHost
          ? [null, null]
          : await Promise.all([captureTabBase64(windowId), extractDomPayload(tabId)]);

        const startedAt = Date.now();
        const targetUrl = (domPayload && domPayload.url) || url;
        const requestPayload = {
          url: targetUrl,
          page_title: (domPayload && domPayload.page_title) || title || null,
          screenshot_base64: screenshotB64,
          html_content: (domPayload && domPayload.html_content) || null,
          source: "extension",
        };

        await chrome.storage.session.set({
          [tabKey(tabId)]: {
            status: "analyzing",
            url: targetUrl,
            startedAt,
          },
        });
        await setBadge(tabId, "...", "#4b5563");

        runAnalyzeInBackground(tabId, startedAt, requestPayload);
        sendResponse({ ok: true, status: "analyzing", startedAt });
        return;
      }

      if (msg.type === "SAVE_SNAPSHOT") {
        const stored = (await chrome.storage.session.get(tabKey(msg.tabId)))[tabKey(msg.tabId)];
        if (!stored || stored.status !== "done" || !stored.report) {
          sendResponse({ ok: false, error: "目前沒有可存檔的鑑識報告" });
          return;
        }
        try {
          const resp = await fetch(`${API_BASE}/snapshots`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              report: stored.report,
              screenshot_base64: stored.screenshot_base64 || null,
              source_type: "extension",
            }),
          });
          if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
          const data = await resp.json();
          sendResponse({ ok: true, ...data });
        } catch (err) {
          sendResponse({
            ok: false,
            error: `快照存檔失敗（${err.message || "無法連線後端"}）`,
          });
        }
        return;
      }

      sendResponse({ ok: false, error: "未知的訊息類型" });
    } catch (err) {
      sendResponse({ ok: false, error: `背景處理異常：${err.message || err}` });
    }
  })();

  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.remove(tabKey(tabId));
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo) => {
  if (!changeInfo.url) return;
  const stored = (await chrome.storage.session.get(tabKey(tabId)))[tabKey(tabId)];
  if (stored && stored.url !== changeInfo.url) {
    await setBadge(tabId, "", null);
  }
});