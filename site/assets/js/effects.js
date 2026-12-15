(() => {
  "use strict";
  const root = document.documentElement;
  const byId = id => document.getElementById(id);
  const dark = window.matchMedia("(prefers-color-scheme: dark)");
  const mobile = window.matchMedia("(max-width: 860px)");
  const translated = (en, zh) => root.lang === "zh" ? zh : en;
  const original = document.title;
  const description = document.querySelector('meta[name="description"]');
  const english = description.content;
  const pref = (key, value) => {
    try { localStorage.setItem("secvec:" + key, value); } catch {}
  };

  function applyTheme() {
    const value = root.dataset.themePref;
    const resolved = value === "system" ? (dark.matches ? "dark" : "light") : value;
    root.dataset.theme = resolved;
    const names = {light: "浅色", dark: "深色", system: "跟随系统"};
    const title = translated("Theme (" + value + "). Change theme", "切换外观，当前" + names[value]);
    byId("theme").title = title;
    byId("theme").setAttribute("aria-label", title);
    document.querySelector('meta[name="theme-color"]').content = resolved === "dark" ? "#171d1d" : "#f8f7f2";
  }
  byId("theme").addEventListener("click", () => {
    // The first click from System always produces a visible change.
    const current = root.dataset.themePref;
    const next = current === "system" ? (dark.matches ? "light" : "dark") :
      (current === (dark.matches ? "dark" : "light") ? "system" : (dark.matches ? "dark" : "light"));
    root.dataset.themePref = next;
    pref("theme", next);
    applyTheme();
    notice(byId("theme").title);
  });
  dark.addEventListener("change", applyTheme);
  function localize() {
    document.title = translated(original, "SecVec v0.3.0 — 具备业务上下文理解能力的安全检测与 HTTP 流量分析引擎");
    description.content = translated(english, "在 Go 中检查字符串与完整 HTTP 请求，定位字段证据，查看旁路接入示例和 SecVec v0.3.0 的检测质量、单核及多核性能。");
    byId("lang").setAttribute("aria-label", translated("切换到中文", "Switch to English"));
    byId("menu").setAttribute("aria-label", translated("Navigation", "导航"));
    document.querySelectorAll("[data-copy]").forEach(el => {
      const code = el.dataset.copy.startsWith("src-");
      const label = code ? translated("Copy Go program", "复制 Go 程序") : translated("Copy install command", "复制安装命令");
      el.setAttribute("aria-label", label);
      el.title = label;
    });
    applyTheme();
  }
  byId("lang").addEventListener("click", () => {
    root.lang = translated("zh", "en");
    pref("lang", root.lang);
    localize();
    byId("notice").textContent = "";
  });
  localize();

  const menu = byId("menu");
  function showMenu(on) {
    menu.setAttribute("aria-expanded", String(on));
    byId("links").classList.toggle("open", on);
  }
  menu.addEventListener("click", () => showMenu(menu.getAttribute("aria-expanded") !== "true"));
  mobile.addEventListener("change", () => showMenu(false));
  document.addEventListener("click", e => {
    if (!menu.contains(e.target)) showMenu(false);
  });
  document.addEventListener("keydown", e => {
    if (e.key === "Escape" && menu.getAttribute("aria-expanded") === "true") {
      showMenu(false);
      menu.focus();
    }
  });

  document.querySelectorAll("[data-switch]").forEach(group => {
    const buttons = [...group.querySelectorAll("button[aria-controls]")];
    buttons.forEach((button, i) => {
      button.addEventListener("click", () => {
        buttons.forEach(el => {
          el.setAttribute("aria-pressed", String(el === button));
          byId(el.getAttribute("aria-controls")).hidden = el !== button;
        });
      });
      button.addEventListener("keydown", e => {
        if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
        e.preventDefault();
        const next = buttons[(i + (e.key === "ArrowRight" ? 1 : -1) + buttons.length) % buttons.length];
        next.focus();
        next.click();
      });
    });
  });

  let reset;
  function notice(message) {
    clearTimeout(reset);
    byId("notice").textContent = message;
    reset = setTimeout(() => { byId("notice").textContent = ""; }, 2600);
  }
  document.querySelectorAll("[data-copy]").forEach(el => {
    el.addEventListener("click", async () => {
      const target = byId(el.dataset.copy);
      try {
        await navigator.clipboard.writeText(target.textContent);
        notice(translated("Copied", "已复制"));
      } catch {
        const selection = window.getSelection();
        selection.removeAllRanges();
        const range = document.createRange();
        range.selectNodeContents(target);
        selection.addRange(range);
        notice(translated("Selected. Use your device’s Copy command.", "已选中，请使用设备的复制功能。"));
      }
    });
  });
})();
