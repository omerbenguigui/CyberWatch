(() => {
  const names = ["CPU", "RAM", "Disk"];
  const local = globalThis.location?.hostname === "127.0.0.1";
  const valid = (n) => Number.isSafeInteger(n) && n >= 0;
  function validate(s) {
    if (
      !s ||
      !valid(s.at) ||
      s.at > 8640000000000000 ||
      !Array.isArray(s.values) ||
      s.values.length !== 3 ||
      !s.values.every((v) => valid(v) && v <= 100) ||
      !Array.isArray(s.logs) ||
      s.logs.length > 16 ||
      !s.logs.every(
        (row) => Array.isArray(row) && row.length === 4 && row.every(valid),
      )
    )
      throw Error("Invalid sample");
    return {at:s.at,values:s.values,logs:s.logs,issue:s.issue===true};
  }
  function demo(i) {
    return {
      at: Date.now() - (19 - i) * 3000,
      values: [
        32 + Math.round(14 * Math.sin(i)) + (i >= 16 ? 52 : 0),
        54 + i,
        62,
      ],
      logs: [
        [120, 8, 2, 4],
        [86, 3, 0, 0],
      ],
    };
  }
  function show() {
    drawer(
      "System monitoring",
      `<div id="pulse">
 <div class="actions"><strong id="origin"></strong><button id="savePulse" class="secondary-button">Export JSON</button><label class="secondary-button">Open JSON<input type="file" accept=".json" id="loadPulse" hidden></label></div>
 <div id="metrics"></div>
 <div id="pressure" role="status"></div>
 <h3>Log totals · C++20</h3><div id="counts"></div>
 <small id="sampleTime"></small>
 <p>Alert thresholds · CPU 85% · RAM 90% · Disk 90%. Check the workload and recent activity before escalating.</p>
 <a href="https://github.com/omerbenguigui/CyberWatch/tree/main/PulseLog" target="_blank" rel="noopener">Run locally on Linux or Windows ↗</a></div>`,
    );
    const host = $("#pulse");
    let samples = [],
      mode = local ? "Local" : "Simulation",
      timer;
    function render() {
      const s = samples.at(-1);
      $("#origin").textContent = mode;
      $("#metrics").innerHTML = names
        .map(
          (name, k) =>
            `<section>${name}<b>${s.values[k]}%</b><svg viewBox="0 0 180 60" role="img" aria-label="${name} usage history"><path d="M0 30 H180" stroke="#304456"/><polyline points="${samples.map((p, i) => [2 + (176 * i) / Math.max(samples.length - 1, 1), 58 - p.values[k] * 0.55].join(",")).join(" ")}" fill="none" stroke="#50e6ce" stroke-width="3" stroke-linecap="round"/></svg></section>`,
        )
        .join("");
      const high = names.filter((_, k) => s.values[k] >= [85, 90, 90][k]);
      $("#pressure").textContent = high.length
        ? "High usage · " + high.join(" + ")
        : "Within thresholds";
      $("#pressure").style.color = high.length ? "#ffbf73" : "#50e6ce";
      $("#counts").innerHTML = s.issue
        ? "Log reader unavailable. Check the build, file sizes and permissions."
        : s.logs.length
          ? `<table><thead><tr><th>Log</th><th>Info</th><th>Warn</th><th>Error</th><th>Other</th></tr></thead><tbody>${s.logs.map((r, i) => "<tr><td>" + [i + 1, ...r].join("</td><td>") + "</td></tr>").join("")}</tbody></table>`
          : "No local logs selected.";
      $("#sampleTime").textContent =
        samples.length +
        " samples · " +
        new Date(s.at).toISOString() +
        (mode === "Local"
          ? " · Resources every 3s, logs every 15s"
          : " · Offline data");
    }
    async function tick() {
      if (!host.isConnected || !$("#drawer").open || mode !== "Local") return;
      try {
        const res = await fetch("/api/local-pulse", {
          headers: { "X-CW-Local": "1" },
        });
        if (!res.ok) throw Error();
        const s = validate(await res.json());
        if (!host.isConnected || mode !== "Local") return;
        samples = [...samples.slice(-59), s];
        render();
      } catch {
        if (host.isConnected && mode === "Local")
          $("#origin").textContent = "Local · unavailable, retrying";
      }
      timer = setTimeout(tick, 3000);
    }
    $("#savePulse").onclick = () => {
      if (!samples.length) return;
      const a = document.createElement("a");
      a.href = URL.createObjectURL(
        new Blob([JSON.stringify({ source: mode, samples })], {
          type: "application/json",
        }),
      );
      a.download = "cyberwatch-pulse.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 30000);
    };
    $("#loadPulse").onchange = async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      try {
        if (f.size > 262144) throw Error();
        const data = JSON.parse(await f.text());
        if (!host.isConnected) return;
        if (
          !Array.isArray(data.samples) ||
          !data.samples.length ||
          data.samples.length > 60
        )
          throw Error();
        samples = data.samples.map(validate);
        clearTimeout(timer);
        mode =
          data.source === "Simulation"
            ? "Imported simulation"
            : "Imported · unverified";
        render();
      } catch {
        if (host.isConnected)
          $("#pressure").textContent =
            "Choose a CyberWatch JSON report under 256 KiB.";
      }
    };
    if (local) {
      $("#origin").textContent = "Sampling local host…";
      tick();
    } else {
      samples = Array.from({ length: 20 }, (_, i) => demo(i));
      render();
    }
  }
  $("#system-monitor").onclick = show;
  if (globalThis.location?.hash === "#monitoring") show();
})();
