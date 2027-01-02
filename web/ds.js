// Theme toggle and header border. Shared by every project site.
(() => {
  const root = document.documentElement, btn = document.getElementById("ds-theme");
  const meta = document.querySelector('meta[name="theme-color"]');
  const sys = matchMedia("(prefers-color-scheme: dark)");
  const apply = () => {
    const t = root.getAttribute("data-theme");
    const dark = t ? t === "dark" : sys.matches;
    root.setAttribute("data-scheme", dark ? "dark" : "light");
    if (btn) { btn.setAttribute("aria-label", dark ? "Switch to light mode" : "Switch to dark mode"); btn.setAttribute("aria-pressed", String(dark)); }
    if (meta) meta.setAttribute("content", dark ? "#0a0b0e" : "#ffffff");
    root.dispatchEvent(new CustomEvent("ds-theme", { detail: { dark } }));
  };
  if (btn) btn.addEventListener("click", () => {
    const next = root.getAttribute("data-scheme") === "dark" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("theme", next); } catch (e) {}
    apply();
  });
  sys.addEventListener("change", apply);
  apply();
  const hdr = document.querySelector(".ds-header");
  if (hdr) { const on = () => hdr.classList.toggle("scrolled", scrollY > 8); addEventListener("scroll", on, { passive: true }); on(); }
})();
