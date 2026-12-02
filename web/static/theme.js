// SPDX-License-Identifier: MIT
// Theme: "light", "dark" or "system" (default), saved in localStorage.
// Loaded in <head> without defer so the right theme is set before the first
// paint; app.js wires up the buttons through window.hwwTheme.
"use strict";

(() => {
  const KEY = "hwwatch-theme";
  const media = window.matchMedia("(prefers-color-scheme: dark)");

  const get = () => {
    try {
      const v = localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "system";
    } catch {
      return "system";
    }
  };

  const apply = () => {
    const t = get();
    const dark = t === "dark" || (t === "system" && media.matches);
    document.documentElement.classList.toggle("dark", dark);
    for (const b of document.querySelectorAll("[data-theme]")) {
      b.setAttribute("aria-pressed", String(b.dataset.theme === t));
    }
  };

  const set = (t) => {
    try {
      if (t === "system") localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, t);
    } catch {
      /* storage disabled: the choice lasts until reload */
    }
    apply();
  };

  media.addEventListener("change", apply); // follows the OS while on "system"
  window.addEventListener("storage", (e) => e.key === KEY && apply()); // other tabs
  apply();
  window.hwwTheme = { apply, set };
})();
