/* TP6 — interactivité de la page de présentation */
(function () {
  "use strict";

  // ---- Navigation : surlignage + scroll ----
  const navBtns = Array.from(document.querySelectorAll("#navbar button"));
  navBtns.forEach(b => b.addEventListener("click", () => {
    const el = document.getElementById(b.dataset.go);
    if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
  }));

  const sections = navBtns
    .map(b => document.getElementById(b.dataset.go))
    .filter(Boolean);

  const spy = new IntersectionObserver(entries => {
    entries.forEach(e => {
      if (e.isIntersecting) {
        navBtns.forEach(b => b.classList.toggle("active", b.dataset.go === e.target.id));
      }
    });
  }, { rootMargin: "-45% 0px -50% 0px", threshold: 0 });
  sections.forEach(s => spy.observe(s));

  // ---- Accordéon des étapes ----
  document.querySelectorAll(".step .st-head").forEach(h => {
    h.addEventListener("click", () => h.parentElement.classList.toggle("open"));
  });
  const first = document.querySelector(".step");
  if (first) first.classList.add("open");

  // ---- Bouton « copier » sur chaque bloc de code ----
  document.querySelectorAll(".codewrap").forEach(wrap => {
    const pre = wrap.querySelector("pre");
    if (!pre) return;
    const btn = document.createElement("button");
    btn.className = "copy";
    btn.textContent = "نسخ";
    btn.addEventListener("click", () => {
      const text = pre.innerText.replace(/‎/g, "");
      navigator.clipboard.writeText(text).then(() => {
        btn.textContent = "✓ تم النسخ";
        btn.classList.add("done");
        setTimeout(() => { btn.textContent = "نسخ"; btn.classList.remove("done"); }, 1500);
      }).catch(() => { btn.textContent = "تعذّر"; });
    });
    wrap.appendChild(btn);
  });

  // ---- Tableau precision/recall rempli depuis les données réelles ----
  const PR = [
    { name: "توقيع غير مضبوط",            tp: 1176, fp: 2, fn: 10, p: 0.998, r: 0.992, f1: 0.995 },
    { name: "توقيع مضبوط (Snort/Suricata)", tp: 1185, fp: 0, fn: 1,  p: 1.000, r: 0.999, f1: 1.000 },
    { name: "سلوكي (Zeek + Python)",       tp: 1180, fp: 0, fn: 6,  p: 1.000, r: 0.995, f1: 0.997 },
    { name: "Isolation Forest (ML)",       tp: 682,  fp: 504, fn: 504, p: 0.575, r: 0.575, f1: 0.575 },
    { name: "Random Forest (ML)",          tp: 355,  fp: 2, fn: 1,  p: 0.994, r: 0.997, f1: 0.996 }
  ];
  const tbody = document.querySelector("#prTable tbody");
  if (tbody) {
    PR.forEach(d => {
      const fpCls = d.fp === 0 ? "val-ok" : "val-bad";
      const bar = Math.round(d.f1 * 100);
      tbody.insertAdjacentHTML("beforeend", `
        <tr>
          <td class="name">${d.name}</td>
          <td>${d.tp}</td>
          <td class="${fpCls}">${d.fp}</td>
          <td>${d.fn}</td>
          <td class="val-ok">${d.p.toFixed(3)}</td>
          <td class="val-ok">${d.r.toFixed(3)}</td>
          <td><div class="bar"><i style="width:${bar}%"></i></div></td>
        </tr>`);
    });
  }
})();
