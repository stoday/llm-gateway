"use strict";
// 複製按鈕
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const old = b.textContent;
  try { await navigator.clipboard.writeText(b.dataset.copy); b.textContent = "已複製"; }
  catch { b.textContent = "請手動複製"; }
  setTimeout(() => { b.textContent = old; }, 1500);
});
// 高風險操作確認與避免重複送出
document.addEventListener("submit", (e) => {
  const f = e.target;
  if (f.dataset.confirm && !window.confirm(f.dataset.confirm)) { e.preventDefault(); return; }
  if (f.method === "post") {
    if (f.dataset.sent) { e.preventDefault(); return; }
    f.dataset.sent = "1";
  }
});
// 登出後不可由上一頁快取回看
window.addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
document.querySelector("[data-autofollow]")?.click();
// 圖表提示
document.addEventListener("pointermove", (e) => {
  const chart = e.target.closest?.("[data-chart]");
  document.querySelectorAll(".tip").forEach((t) => { if (!chart || !chart.contains(t)) t.hidden = true; });
  if (!chart) return;
  const g = e.target.closest("[data-tip]"), tip = chart.querySelector(".tip");
  if (!g) { tip.hidden = true; return; }
  tip.textContent = g.dataset.tip; tip.hidden = false;
  const box = chart.getBoundingClientRect(), max = box.width - tip.offsetWidth;
  tip.style.left = Math.max(0, Math.min(max, e.clientX - box.left + 12)) + "px";
});
// 總覽每 30 秒更新；背景分頁暫停。更新失敗時標示過期，不清成零。
const area = document.querySelector("[data-refresh]");
if (area) {
  const stale = () => { const n = area.querySelector("[data-stale]"); if (n) n.hidden = false; };
  const refresh = async () => {
    if (document.hidden) return;
    if (area.contains(document.activeElement) || area.querySelector("details[open]")) return;
    try {
      const r = await fetch(area.dataset.refresh + location.search, { headers: { "X-Background-Refresh": "1" }, cache: "no-store" });
      if (r.status === 401) { location.href = "/login"; return; }
      if (!r.ok) throw new Error();
      area.innerHTML = await r.text();
    } catch { stale(); }
  };
  setInterval(refresh, 30000);
  setInterval(() => {
    const t = area.querySelector("[data-asof]");
    if (t && Date.now() - Date.parse(t.dateTime ?? t.getAttribute("datetime")) > 90000) stale();
  }, 5000);
  document.addEventListener("visibilitychange", refresh);
}
