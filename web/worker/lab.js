const $ = (s) => document.querySelector(s);
const key = "cyberwatch-lab-v2";
const checks = {
  brute_force: [
    [
      "Which observation triggered this alert?",
      "Five failed sign-ins from the same source",
      "Five distinct target ports",
      "One successful sign-in",
      "Repeated authentication failures within five minutes meet the threshold.",
    ],
    [
      "What should you check next?",
      "Look for a successful sign-in after the failures",
      "Assume account takeover without checking",
      "Close the case based only on the IP address",
      "A later success may indicate compromise. Verify the account and device context.",
    ],
  ],
  port_scan: [
    [
      "What makes this traffic unusual?",
      "One source contacted ten distinct ports",
      "One port received ten login failures",
      "A script launched on the endpoint",
      "The rule counts different destination ports in a two-minute window.",
    ],
    [
      "What could explain this activity legitimately?",
      "An authorized inventory scanner",
      "An expired user password",
      "A failed software signature check",
      "Compare the source and time with approved scanning schedules before escalating.",
    ],
  ],
  suspicious_process: [
    [
      "What evidence triggered the process alert?",
      "An encoded command argument",
      "Repeated password failures",
      "Multiple destination ports",
      "The command line includes an encoding flag. This indicator warrants review but is not proof of compromise.",
    ],
    [
      "How should you confirm the context?",
      "Check the parent process and approved automation",
      "Mark every scripting tool as malicious",
      "Ignore it because the process name is familiar",
      "Parent process, user and change records help distinguish automation from abuse.",
    ],
  ],
};
const labels = {
  brute_force: "Brute force",
  port_scan: "Port scan",
  suspicious_process: "Process activity",
};
Object.assign(checks, {
  phishing: [
    [
      "Which clue warrants investigation?",
      "A reply domain that differs from the claimed sender",
      "A short subject line",
      "A morning delivery",
      "The mismatch and credential request together justify review.",
    ],
    [
      "What should you verify before escalation?",
      "Mail authentication results and delivery scope",
      "The recipient\u2019s keyboard layout",
      "Only the font in the message",
      "Check sender authentication and identify other recipients.",
    ],
  ],
  privilege_change: [
    [
      "Which action increased access?",
      "An administrator role was granted",
      "A browser was updated",
      "An account was locked",
      "A new role expands permissions and may provide persistence.",
    ],
    [
      "Which records matter most?",
      "Approval ticket and identity audit log",
      "Printer queue and page count",
      "Screen resolution history",
      "Confirm the request, approver, actor and exact scope.",
    ],
  ],
  bulk_read: [
    [
      "Which activity differs from the baseline?",
      "A sudden increase in document reads",
      "A scheduled password reset",
      "A single new login",
      "The volume is 35 times the normal count for this period.",
    ],
    [
      "What would support a legitimate explanation?",
      "An approved archive job matching this identity and time",
      "A familiar filename alone",
      "A low CPU reading",
      "Check the service identity, scope and job schedule before concluding data loss.",
    ],
  ],
});
Object.assign(labels, {
  phishing: "Phishing",
  privilege_change: "Privilege change",
  bulk_read: "Bulk file access",
});
const advanced = {
  brute_force: [
    "What distinguishes password spraying from repeated guesses against one user?",
    "Failures spread across many accounts with few attempts each",
    "The number of CPU cores",
    "The authentication page title",
    "Compare distinct targeted identities per source over time.",
  ],
  port_scan: [
    "What could cause several devices to appear as one scanner?",
    "Shared network address translation",
    "A new display driver",
    "Clock synchronization alone",
    "Correlate translation records with client identities before assigning blame.",
  ],
  suspicious_process: [
    "Which telemetry best supports a process lineage reconstruction?",
    "Process creation identifiers with parent IDs and timestamps",
    "Host memory size",
    "File extension alone",
    "Process relationships establish which program launched the child.",
  ],
  phishing: [
    "Why might a message pass sender authentication and still be suspicious?",
    "An authorized sending account could be compromised",
    "Authentication verifies all links",
    "Authentication blocks all impersonation",
    "Authentication supports provenance, not intent.",
  ],
  privilege_change: [
    "Which action checks for persistent access after a role is revoked?",
    "Review existing sessions and token grants",
    "Rename the ticket",
    "Check the account display name",
    "Role removal may leave active sessions or separate grants.",
  ],
  bulk_read: [
    "What evidence distinguishes file access from transfer?",
    "Correlated outbound transfer logs matching time and volume",
    "A read count alone",
    "The number of folders",
    "Reads show collection. Transfer requires separate evidence.",
  ],
};
const size = (a) => (a.level === "advanced" ? 3 : 2);
const quiz = (a) =>
  size(a) === 3
    ? [...checks[a.scenario], advanced[a.scenario]]
    : checks[a.scenario];
const difficulty = (a) =>
  ({ guided: "Beginner", standard: "Intermediate", advanced: "Advanced" })[
    a.level
  ] || "Intermediate";
const runs = () => incidents.filter((a) => !a.sample);
const scored = (a) => a.answers?.length === size(a);
const score = (a) => (a.answers || []).filter((n) => n === 1).length;
function progress() {
  const all = runs(),
    done = all.filter(scored),
    perfect = done.filter((a) => score(a) === size(a));
  const accuracy = done.length
    ? Math.round(
        (100 * done.reduce((sum, a) => sum + score(a), 0)) /
          done.reduce((n, a) => n + size(a), 0),
      ) + "%"
    : "—";
  $("#headline").textContent = all.length
    ? "Your training results"
    : "Run your first simulation";
  $("#stats").innerHTML = [
    [all.length, "Runs started"],
    [done.length, "Completed"],
    [accuracy, "Answer accuracy"],
    [perfect.length, "Perfect scores"],
  ]
    .map(([n, l]) => `<div><b>${n}</b><small>${l}</small></div>`)
    .join("");
  $("#completion").style.width = (100 * done.length) / (all.length || 1) + "%";
  $("#hint").textContent = all.length
    ? all.length -
      done.length +
      " unfinished · " +
      all.filter((a) => a.status === "resolved").length +
      " resolved · Sample alerts excluded"
    : "Pick a scenario above. The three sample alerts don’t count toward your score.";
}
function save() {
  progress();
  if (username) {
    sync();
    return;
  }
  try {
    localStorage.setItem(key, JSON.stringify(incidents));
    $("#save").textContent = "Saved on this browser";
  } catch {
    $("#save").textContent = "Storage unavailable · Export before leaving";
  }
}
function restore(rows, loading = false) {
  if (!Array.isArray(rows) || !rows.length || rows.length > 103) throw Error();
  for (const a of rows) {
    if (
      typeof a.scenario !== "string" ||
      (a.level !== undefined &&
        !["standard", "guided", "advanced"].includes(a.level)) ||
      typeof a.title !== "string" ||
      typeof a.severity !== "string" ||
      a.timeline.some((t) => !Number.isFinite(t.at)) ||
      !Number.isSafeInteger(a.id) ||
      !Object.hasOwn(checks, a.scenario) ||
      !Array.isArray(a.events) ||
      !a.evidence ||
      !Array.isArray(a.timeline) ||
      !Number.isFinite(Date.parse(a.created_at)) ||
      !["resolved", "open", "investigating"].includes(a.status)
    )
      throw Error();
    if (
      a.answers &&
      (!Array.isArray(a.answers) ||
        a.answers.length > size(a) ||
        a.answers.some((n) => ![1, 2, 3].includes(n)))
    )
      throw Error();
    for (const e of a.events)
      if (
        !e.metadata ||
        !Number.isFinite(Date.parse(e.timestamp)) ||
        typeof e.event_type !== "string"
      )
        throw Error();
  }
  incidents = rows;
  sequence = Math.max(...rows.map((a) => a.id));
  logs = rows.flatMap((a) => a.events);
  clearFilters();
  if (!loading) save();
}
async function start(force = false) {
  const buttons = document.querySelectorAll(
    "#reset,#simulation-toggle,#history,#profile",
  );
  buttons.forEach((b) => (b.disabled = true));
  try {
    let previous;
    try {
      previous = localStorage.getItem(key);
    } catch {}
    if (previous && !force) restore(JSON.parse(previous));
    else {
      await resetDemo();
      save();
    }
    await refresh();
  } catch {
    showToast(
      "Could not load the lab. Reload or clear progress to restart.",
      "error",
    );
  } finally {
    buttons.forEach((b) => (b.disabled = false));
  }
}
$("#reset").onclick = () => {
  if (
    confirm(
      "Erase all runs and notes for this profile? Export first to keep a copy.",
    )
  ) {
    try {
      if (!username) localStorage.removeItem(key);
    } catch {}
    start(true);
  }
};
function renderChallenge() {
  const a = selectedAlert,
    box = $("#practice");
  if (a.sample) {
    box.innerHTML =
      "<b>Sample case</b> · Explore the evidence below. Start a simulation to earn a score.";
    return;
  }
  const questions = quiz(a),
    answers = a.answers || [],
    index = answers.length;
  const review = answers
    .map((n, i) => {
      const q = questions[i];
      return `<p><b class="${n === 1 ? "good" : "bad"}">${n === 1 ? "Correct" : "Review"}</b> · ${q[0]}<br>Your answer: ${q[n]}<br>${n === 1 ? "" : "Correct answer: " + q[1] + "<br>"}${q[4]}</p>`;
    })
    .join("");
  if (scored(a)) {
    box.innerHTML = `<p class="eyebrow">PRACTICE COMPLETE</p><strong>${score(a)} / ${size(a)} correct</strong>${review}<small>Record your conclusion and update the status below.</small>`;
  } else {
    const q = questions[index],
      order = [1, 2, 3];
    for (let i = 2; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [order[i], order[j]] = [order[j], order[i]];
    }
    box.innerHTML =
      review +
      `<p class="eyebrow">KNOWLEDGE CHECK · ${index + 1} / ${size(a)} · ${difficulty(a)}</p><strong>${q[0]}</strong>${a.level === "guided" ? "<details><summary>Show hint</summary>" + q[4] + "</details>" : ""}` +
      order
        .map(
          (n) =>
            `<button type="button" class="choice secondary-button" data-answer="${n}">${q[n]}</button>`,
        )
        .join("");
    box.querySelectorAll("[data-answer]").forEach(
      (b) =>
        (b.onclick = () => {
          if (a !== selectedAlert || (a.answers || []).length !== index) return;
          a.answers = [...answers, Number(b.dataset.answer)];
          if (scored(a)) a.finished = Date.now();
          save();
          renderChallenge();
          box.scrollIntoView({ block: "start" });
        }),
    );
  }
}
function drawer(title, html) {
  $("#drawer-title").textContent = title;
  $("#more").innerHTML = html;
  if (!$("#drawer").open) $("#drawer").showModal();
  $("#drawer").scrollTop = 0;
}
$("#close-more").onclick = () => $("#drawer").close();
$("#history").onclick = () => {
  const all = runs();
  drawer(
    "Practice history",
    '<p class="fine">Advanced runs have three questions. Other runs have two. Only completed runs affect accuracy. Investigation status is tracked separately.</p><div class="actions"><select id="kind" aria-label="Scenario"><option value="">All scenarios</option>' +
      Object.entries(labels)
        .map(([k, v]) => `<option value="${k}">${v}</option>`)
        .join("") +
      '</select><select id="state" aria-label="Progress"><option value="">All runs</option><option>Completed</option><option>Unfinished</option></select></div><p id="matches"></p><div id="list"></div>',
  );
  const draw = () => {
    const rows = all.filter(
      (a) =>
        (!$("#kind").value || a.scenario === $("#kind").value) &&
        (!$("#state").value ||
          $("#state").value === (scored(a) ? "Completed" : "Unfinished")),
    );
    $("#matches").textContent = rows.length + " matching runs";
    $("#list").innerHTML =
      rows
        .map(
          (a) =>
            `<article class="run"><div class="resultline"><strong>${labels[a.scenario]} · ${difficulty(a)}</strong><span class="good">${scored(a) ? score(a) + "/" + size(a) + " correct" : "In progress"}</span></div><p class="fine">${safe(formatTime(a.created_at))} · ${a.events.length} events · ${safe(formatLabel(a.status))}</p><p>${safe(a.analyst_note)}</p>${a.timeline.length ? "<details><summary>Investigation updates</summary>" + a.timeline.map((t) => "<p>" + safe(formatTime(t.at)) + " · " + safe(t.status) + "</p>").join("") + "</details>" : ""}<button class="secondary-button" data-run="${a.id}">${scored(a) ? "Review answers" : "Continue practice"}</button></article>`,
        )
        .join("") ||
      '<p class="fine">No runs here yet. Choose Run simulation to begin.</p>';
    $("#list")
      .querySelectorAll("button")
      .forEach(
        (b) =>
          (b.onclick = () => {
            $("#drawer").close();
            openAlert(b.dataset.run);
          }),
      );
  };
  $("#kind").onchange = $("#state").onchange = draw;
  draw();
};
function download(filename, content) {
  const a = document.createElement("a");
  a.download = filename;
  a.href = URL.createObjectURL(
    new Blob([content], { type: "application/json" }),
  );
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
$("#profile").onclick = () => {
  drawer(
    "My data",
    `<p>${username ? "Your progress saves to your account." : "Progress saves on this browser. Anyone sharing this profile can see it."} Use only synthetic data.</p>
 <p class="fine">Keep up to 100 practice runs. Export before clearing browser data. Your report includes notes, questions, answers and scores.</p>
 <div class="actions"><button id="report" class="secondary-button">Download report</button><button id="backup" class="secondary-button">Export backup</button></div>
 <label class="fine">Restore from a CyberWatch backup<input type="file" accept=".json" id="import"></label>
 <p id="file-status" role="status"></p>
 <div id="cloud"></div>`,
  );
  $("#report").onclick = () =>
    download(
      "CyberWatch-results.json",
      JSON.stringify(
        runs().map((a) => ({
          scenario: labels[a.scenario],
          level: difficulty(a),
          started: a.created_at,
          completed: a.finished ? new Date(a.finished).toISOString() : null,
          score: scored(a) ? score(a) + "/" + size(a) : null,
          questions: (a.answers || []).map((n, i) => {
            const q = quiz(a)[i];
            return {
              question: q[0],
              answer: q[n],
              correct: q[1],
              explanation: q[4],
            };
          }),
          status: a.status,
          note: a.analyst_note,
          updates: a.timeline,
          evidence: a.evidence,
        })),
        null,
        2,
      ),
    );
  $("#backup").onclick = () =>
    download(
      "CyberWatch-backup.json",
      JSON.stringify({ version: 2, rows: incidents }),
    );
  $("#import").onchange = async (e) => {
    const f = e.target.files[0];
    if (!f) return;
    try {
      if (f.size > 1500000) throw Error();
      const data = JSON.parse(await f.text());
      if (data.version !== 2) throw Error();
      if (confirm("Replace current progress with this backup?")) {
        restore(data.rows);
        $("#drawer").close();
        await refresh();
      }
    } catch {
      $("#file-status").textContent =
        "Invalid backup. Choose a CyberWatch backup file.";
    }
  };
  cloudPanel();
};
function cloudPanel() {
  const box = $("#cloud");
  box.innerHTML = `<h3>Private cloud backup</h3><p class="fine">Save a snapshot to use on another device. Keep the private code safe. Anyone with it can restore or delete that snapshot. Backups expire after 30 days. New changes require a new backup.</p>
 <button id="upload" class="primary-button">Save snapshot</button>
 <label><input autocomplete="off" id="secret" type="password" placeholder="Private backup code" maxlength="64"></label>
 <div class="actions"><button id="fetch" class="secondary-button">Restore snapshot</button><button id="erase" class="secondary-button">Delete snapshot</button></div><p role="status" id="sync"></p>`;
  for (const [id, method] of [
    ["upload", "POST"],
    ["fetch", "GET"],
    ["erase", "DELETE"],
  ])
    $("#" + id).onclick = async () => {
      const out = box.querySelector("#sync"),
        input = box.querySelector("#secret");
      let code = input.value.trim();
      if (method === "POST")
        code =
          crypto.randomUUID().replaceAll("-", "") +
          crypto.randomUUID().replaceAll("-", "");
      if (!/^[a-f0-9]{64}$/.test(code)) {
        out.textContent = "Enter the full private code.";
        return;
      }
      if (
        method === "DELETE" &&
        !confirm("Permanently delete this cloud backup?")
      )
        return;
      out.textContent = "Working…";
      box.querySelectorAll("button").forEach((b) => (b.disabled = true));
      try {
        const response = await fetch("/api/snapshot", {
          method,
          headers: { "X-Backup": code },
          body: method === "POST" ? JSON.stringify(incidents) : undefined,
        });
        if (!response.ok) {
          out.textContent =
            response.status === 404
              ? "Backup not found or expired."
              : "Cloud unavailable. Use a file backup instead.";
          return;
        }
        if (method === "POST") {
          input.type = "text";
          input.value = code;
          input.select();
          out.textContent =
            "Saved. Copy the selected code now. It cannot be recovered.";
        }
        if (method === "DELETE") {
          input.value = "";
          out.textContent = "Snapshot deleted.";
        }
        if (
          method === "GET" &&
          confirm("Replace this browser’s progress with the saved snapshot?")
        ) {
          restore(await response.json());
          $("#drawer").close();
          await refresh();
        }
      } catch {
        out.textContent = "Unable to sync. Try a file backup.";
      } finally {
        box.querySelectorAll("button").forEach((b) => (b.disabled = false));
      }
    };
}
$("#drawer").addEventListener("close", () => {
  $("#more").replaceChildren();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") $("#simulation-options").hidden = true;
});
document.addEventListener("click", (e) => {
  if (!e.target.closest("#simulation-menu"))
    $("#simulation-options").hidden = true;
});
