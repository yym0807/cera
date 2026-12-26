(() => {
  const clone = document.documentElement.cloneNode(true);

  // 移除非結構性資源標籤，避免體積膨脹與干擾解析
  clone.querySelectorAll("script, style, svg, noscript").forEach((el) => el.remove());

  // 隱私脫敏：清除使用者輸入值，僅保留 submit/button/reset 的按鈕標籤供表單掃描辨識
  clone.querySelectorAll("input").forEach((el) => {
    const t = (el.getAttribute("type") || "text").toLowerCase();
    if (!["submit", "button", "reset"].includes(t)) {
      el.removeAttribute("value");
      try {
        el.value = "";
      } catch (_) {}
    }
  });

  clone.querySelectorAll("textarea").forEach((el) => {
    el.textContent = "";
    try {
      el.value = "";
    } catch (_) {}
  });

  const htmlContent = (clone.outerHTML || "").slice(0, 300000);
  const pageTitle = (document.title || "").trim().slice(0, 120);

  return {
    url: window.location.href,
    page_title: pageTitle || null,
    html_content: htmlContent || null,
  };
})();