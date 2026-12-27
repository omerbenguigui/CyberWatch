(() => {
  const cases = /* EVIDENCE */ [];
  const advice = [
    "Verify the account owner and check MFA and later sessions. Failures alone do not establish access.",
    "Confirm the password change and shared device with support before closing.",
    "Check for further failures or signs of account misuse before closing this routine retry.",
    "Review the separate policy record. The incident stayed below the rule threshold.",
    "Confirm asset ownership and scope. Check service responses before assessing exposure.",
    "Verify the inventory job against its approved schedule and scope.",
    "Compare with the normal application baseline and monitor deviations.",
    "Confirm script authorization and review parent process and endpoint history.",
    "Preserve the request and inspect server responses and application logs for impact.",
    "Validate firewall disposition and asset context before closing.",
  ];
  const drafts = new Map();
  function openCase(index = 0) {
    const c = cases[index];
    const d = drafts.get(index) ?? { pins: new Set(), note: "", decision: "" };
    drafts.set(index, d);
    const timeline = c.events
      .map(
        ({ event: e, alerts }, i) =>
          `<label><input type="checkbox" data-pin="${i}" ${d.pins.has(i) ? "checked" : ""}> ${e.timestamp.slice(11, 19)} · ${safe(e.event_type)} ${safe([e.destination_ip, e.destination_port, e.username, e.message].filter(Boolean).join(" · "))} <strong>${safe(alerts.join(", "))}</strong></label>`,
      )
      .join("");
    drawer(
      "Investigations",
      `<div id="casebook"><label>Training case <select id="case-picker">${cases.map((r, i) => `<option value="${i}" ${i === index ? "selected" : ""}>${r.case} / 10 · ${safe(r.events[0].event.source_ip)}</option>`).join("")}</select></label>
 <small>Synthetic replay · UTC · Select evidence below. Some decisions require context beyond the logs.</small>
 ${timeline}
 <label>Assessment <select id="assessment"><option value="">Choose…</option><option>Incident</option><option>Benign</option><option>Inconclusive</option></select></label>
 <label>Analyst report<textarea id="case-note" rows="3" maxlength="4000" placeholder="What happened? What would you verify next?"></textarea></label>
 <small>Drafts stay in this tab until reload.</small>
 <div class="actions"><button class="primary-button" id="compare">Review decision</button><button class="secondary-button" id="export-case">Download report</button></div>
 <div id="case-feedback" role="status"></div></div>`,
    );
    const out = $("#case-feedback");
    $("#case-picker").onchange = (e) => openCase(Number(e.target.value));
    $("#assessment").value = d.decision;
    $("#assessment").onchange = (e) => {
      d.decision = e.target.value;
      out.textContent = "";
    };
    $("#case-note").value = d.note;
    $("#case-note").oninput = (e) => (d.note = e.target.value);
    $("#casebook")
      .querySelectorAll("[data-pin]")
      .forEach(
        (box) =>
          (box.onchange = () => {
            const i = Number(box.dataset.pin);
            if (box.checked) d.pins.add(i);
            else d.pins.delete(i);
          }),
      );
    const expected = c.incident ? "Incident" : "Benign";
    const result = {
      TP: "True positive",
      TN: "True negative",
      FP: "False positive",
      FN: "False negative",
    }[c.verdict];
    $("#compare").onclick = () => {
      out.textContent = d.decision
        ? `Your assessment: ${d.decision}. Scenario: ${expected} · ${c.title}. Detector: ${result}. ${advice[index]}`
        : "Choose an assessment first.";
    };
    $("#export-case").onclick = () => {
      const report = [
        "CyberWatch · Synthetic case " + c.case,
        d.decision || "Draft",
        d.note,
        "Selected evidence (UTC)",
        ...c.events
          .filter((_, i) => d.pins.has(i))
          .map((r) => JSON.stringify(r)),
      ].join("\n");
      const link = document.createElement("a");
      link.href = URL.createObjectURL(
        new Blob([report], { type: "text/plain;charset=utf-8" }),
      );
      link.download = "CyberWatch-case-" + c.case + ".txt";
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 30000);
    };
  }
  $("#investigations").onclick = () => openCase();
  if (globalThis.location?.hash === "#investigations") openCase();
})();
