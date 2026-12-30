"use strict";
(() => {
  const key = "cube-theme",
    root = document.documentElement;
  const system = matchMedia("(prefers-color-scheme: dark)");
  let mode;
  function apply(value) {
    mode = ["dark", "light"].includes(value) ? value : "system";
    root.dataset.theme =
      mode === "system" ? (system.matches ? "dark" : "light") : mode;
    document
      .querySelectorAll("[data-theme-mode]")
      .forEach((b) =>
        b.setAttribute("aria-pressed", String(b.dataset.themeMode === mode)),
      );
    window.dispatchEvent(new Event("cube-theme"));
  }
  try {
    apply(localStorage.getItem("theme") || localStorage.getItem(key));
  } catch {
    apply("system");
  }
  system.addEventListener("change", () => {
    if (mode === "system") apply(mode);
  });
  window.addEventListener("storage", (e) => {
    if (e.key === key || e.key === "theme") apply(e.newValue);
  });
  const paths = {
    cube: "M12 2 22 7.5v9L12 22 2 16.5v-9ZM2 7.5 12 13l10-5.5M12 13v9M7 5l10 5.5",
    system: "M3 4h18v13H3zM8 21h8m-4-4v4",
    light:
      "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
    dark: "M21 14A9.5 9.5 0 0 1 10 3 9.5 9.5 0 1 0 21 14Z",
    grid: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    server: "M3 3h18v7H3zM3 14h18v7H3zM6 6.5h1m-1 11h1m5-11h5m-5 11h5",
    terminal: "M3 4h18v16H3zM7 9l3 3-3 3m6 0h4",
    shield: "M12 2 4 5v6c0 6 5 9 8 11 3-2 8-5 8-11V5ZM8.5 11.5 11 14l5-5",
    user: "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-2a6 6 0 0 1 6-5h4a6 6 0 0 1 6 5v2",
    usage: "M3 3v18h18M8 16v-5m5 5V6m5 10V9",
    ai: "M12 2q1 9 10 10-9 1-10 10-1-9-10-10 9-1 10-10ZM19 2v5m-2.5-2.5h5",
    overleaf: "M20 3C6 3 2 9 5 16c7 5 16 1 15-13ZM3 21 15 9",
    key: "M21 8a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 12 3 21m2-2 3 3m0-6 2 2",
    report: "M5 2h10l4 4v16H5zM9 10h6m-6 4h6m-6 4h4",
    monitor: "M2 12h5l3-8 4 16 3-8h5",
    settings:
      "M3 6h5m4 0h9M3 12h10m4 0h4M3 18h3m4 0h11M8 4h4v4H8zm5 6h4v4h-4zm-7 6h4v4H6z",
    arrow: "M5 12h14m-6-6 6 6-6 6",
    history: "M3 11a9 9 0 1 1 2 7M3 5v6h6m3-4v6l3 2",
  };
  window.cubeIcon = (name) =>
    '<svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="' +
    (paths[name] || paths.cube) +
    '"/></svg>';
  document.addEventListener("DOMContentLoaded", () => {
    document
      .querySelectorAll("[data-icon]")
      .forEach((el) =>
        el.insertAdjacentHTML("afterbegin", cubeIcon(el.dataset.icon)),
      );
    for (const bar of document.querySelectorAll(".themes")) {
      for (const [value, label] of Object.entries({
        system: "跟随系统",
        light: "浅色",
        dark: "深色",
      })) {
        const b = document.createElement("button");
        b.type = "button";
        b.dataset.themeMode = value;
        b.title = label;
        b.setAttribute("aria-label", label);
        b.innerHTML = cubeIcon(value);
        b.onclick = () => {
          apply(value);
          try {
            localStorage.setItem(key, value);
            localStorage.setItem("theme",value==="system"?"auto":value);
          } catch {}
        };
        bar.append(b);
      }
    }
    apply(mode);
  });
})();

// Anchor the server clock to the response, independent of device clock skew.
(() => {
  let anchor, timer;
  const server = new Intl.DateTimeFormat("sv-SE", {
    timeZone: "Asia/Shanghai", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
  });
  const pad = n => String(n).padStart(2, "0");
  function localStamp(d) {
    const offset = -d.getTimezoneOffset();
    const mins = Math.abs(offset) % 60;
    const zone = "UTC" + (offset < 0 ? "−" : "+") + Math.floor(Math.abs(offset) / 60) +
      (mins ? ":" + pad(mins) : "");
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) +
      " " + [d.getHours(), d.getMinutes(), d.getSeconds()].map(pad).join(":") + " " + zone;
  }
  function tick() {
    clearTimeout(timer);
    const clock = document.querySelector(".site-foot .server-clock");
    if (!clock || document.hidden) return;
    const now = new Date();
    const local = document.querySelector(".site-foot .local-clock");
    const remote = anchor === undefined ? null : anchor + performance.now();
    const value = remote === null ? "—" : server.format(remote);
    clock.textContent = "服务器 " + value + " CST (UTC+8)";
    local.textContent = "本地 " + localStamp(now);
    // Wake when either clock rolls over, even if network latency placed
    // the two second boundaries a few milliseconds apart.
    const next = 1000 - Math.max(now.getMilliseconds(), remote % 1000);
    timer = setTimeout(tick, Math.ceil(next) + 2);
  }
  function sync(ms) {
    if (Number(ms) > 0) anchor = Number(ms) - performance.now();
    tick();
  }
  window.cubeClockResponse = response => sync(response.headers.get("X-Cube-Time"));
  document.addEventListener("DOMContentLoaded", () => {
    const ms = Number(document.querySelector(".server-clock")?.dataset.epoch);
    const navigation = performance.getEntriesByType("navigation")[0];
    if (ms > 0 && !anchor) anchor = ms - (navigation?.responseStart || performance.now());
    tick();
  });
  document.addEventListener("visibilitychange", tick);
  window.addEventListener("pageshow", tick);
  window.addEventListener("pagehide", () => clearTimeout(timer));
})();
