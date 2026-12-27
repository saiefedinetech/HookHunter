"use strict";
const tabs = [...document.querySelectorAll('[role="tab"]')];
function openTab(tab, focus) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", on);
    t.tabIndex = on ? 0 : -1;
    document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
  }
  if (focus) tab.focus();
}
tabs.forEach((tab, i) => {
  tab.addEventListener("click", () => openTab(tab));
  tab.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
    if (step) { e.preventDefault(); openTab(tabs[(i + step + tabs.length) % tabs.length], true); }
  });
});

document.querySelectorAll("[data-copy]").forEach((b) => b.addEventListener("click", async () => {
  try { await navigator.clipboard.writeText(b.dataset.copy); b.classList.add("done"); setTimeout(() => b.classList.remove("done"), 1200); } catch { /* clipboard blocked */ }
}));

const drop = document.getElementById("drop");
if (drop) {
  const input = drop.querySelector("input");
  const show = () => { if (input.files[0]) document.getElementById("picked").textContent = input.files[0].name; };
  input.addEventListener("change", show);
  for (const n of ["dragover", "dragleave", "drop"]) drop.addEventListener(n, (e) => { e.preventDefault(); drop.classList.toggle("over", n === "dragover"); });
  drop.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) { input.files = e.dataTransfer.files; show(); } });
}

document.querySelectorAll("form[data-busy]").forEach((f) => f.addEventListener("submit", () => {
  const b = f.querySelector("button.btn");
  b.disabled = true;
  b.querySelector("span").textContent = "Analyzing…";
}));
// Restore the buttons when the browser's back button shows a cached page.
addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
