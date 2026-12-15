// The accessible tables contain the measurements. Bars share a zero baseline
// within each backend and workload. Switching units leaves the counts intact.
(() => {
  "use strict";
  for (const chart of document.querySelectorAll("[data-throughput]")) {
    const rows = [...chart.querySelectorAll("tr[data-workers]")];
    const controls = [...chart.querySelectorAll("button[data-metric]")];
    function draw(key) {
      const max = Math.max(...rows.map(row => Number(row.dataset[key])));
      for (const row of rows) {
        const value = Number(row.dataset[key]);
        row.querySelector(".bar").style.setProperty("--width", (max > 0 ? value / max * 100 : 0) + "%");
        row.querySelector("output").textContent = value.toFixed(1);
      }
      for (const button of controls) {
        button.setAttribute("aria-pressed", String(button.dataset.metric === key));
      }
    }
    for (const button of controls) button.addEventListener("click", () => draw(button.dataset.metric));
    draw("input");
  }
})();
