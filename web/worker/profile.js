let session = "",
  revision = 0,
  username = "",
  pending = Promise.resolve(),
  busy = false;
try {
  session = sessionStorage.getItem("cw-session") || "";
} catch {}
async function call(action, data = {}) {
  const r = await fetch("/api/account/" + action, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CW-Token": session },
    body: JSON.stringify(data),
  });
  const value = await r.json().catch(() => ({}));
  if (!r.ok) throw Error(value.error || "Service unavailable. Please retry.");
  return value;
}
function sync() {
  const rows = JSON.parse(JSON.stringify(incidents));
  $("#save").textContent = "Saving…";
  pending = pending
    .then(async () => {
      const r = await call("save", { revision, rows });
      revision = r.revision;
      $("#save").textContent = "Saved to " + username;
    })
    .catch((e) => {
      $("#save").textContent =
        "Unsaved · " + e.message + " Export a copy in My data.";
    });
}
async function launch() {
  if (!session) return start();
  const controls = document.querySelectorAll(
    "#reset,#simulation-toggle,#history,#profile,#monitor",
  );
  controls.forEach((b) => (b.disabled = true));
  try {
    const state = await call("load");
    username = state.name;
    revision = state.revision;
    $("#account").textContent = username;
    if (state.rows) {
      restore(state.rows, true);
      progress();
      $("#save").textContent = "Saved to " + username;
      await refresh();
    } else await start(true);
    controls.forEach((b) => (b.disabled = false));
  } catch (e) {
    $("#save").textContent = e.message;
    $("#account").textContent = "Sign in";
    username = "";
    session = "";
    sessionStorage.removeItem("cw-session");
    controls.forEach((b) => (b.disabled = false));
    await start();
    showToast(e.message, "error");
  }
}
function account() {
  if (username) {
    drawer(
      "Signed in as " + username,
      '<p>Your training progress syncs with this account. Sessions last up to 24 hours in this tab. Guest practice stays separate.</p><button class="secondary-button" id="logout">Sign out</button>',
    );
    $("#logout").onclick = async () => {
      await pending;
      try {
        await call("logout");
      } catch {
        if (!confirm("Server unavailable. Sign out on this tab only?")) return;
      }
      sessionStorage.removeItem("cw-session");
      location.reload();
    };
    return;
  }
  drawer(
    "Your training account",
    `<p class="fine">Sign in to continue across devices or create a new profile. Guest history stays separate. To transfer it, export a backup first.</p>
 <form id="auth"><label>Username<input required name="username" autocomplete="username" placeholder="3–32 letters, digits, _ or -" maxlength="32"></label>
 <label>Password<input required name="password" type="password" autocomplete="current-password" minlength="12" maxlength="128" placeholder="12–128 characters"></label>
 <p class="fine">Use a unique password and save it securely. Password recovery is unavailable. Only use synthetic practice notes.</p>
 <div class="actions"><button class="primary-button" value="login">Sign in</button><button class="secondary-button" value="register">Create account</button></div><p id="error" role="alert"></p></form>`,
  );
  $("#auth").onsubmit = async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    const form = e.target;
    const error = $("#error");
    error.textContent = "Please wait…";
    try {
      const r = await call(e.submitter?.value || "login", {
        name: form.elements.username.value,
        password: form.elements.password.value,
      });
      sessionStorage.setItem("cw-session", r.session);
      location.reload();
    } catch (err) {
      error.textContent = err.message;
    } finally {
      busy = false;
    }
  };
}
$("#account").onclick = account;
function healthLine(health) {
  if (!health) return "HTTPS availability, response time and TLS checks disabled.";
  if (health.status === "blocked") return "Check blocked · public HTTPS addresses only.";
  if (health.status === "certificate_error") return "TLS certificate validation failed.";
  if (health.status !== "response") return "HTTPS unreachable from connector. Verify network and DNS.";
  const result = health.http < 400 ? "Responding" : health.http < 500 ? "HEAD request rejected" : "Server error";
  return result + " · HTTP " + health.http + " · " + health.ms + " ms · TLS expires " +
    safe(formatTime(health.expires));
}
const metricTitle = key => ({
  open_alerts: "New alerts", total_events: "Events", login_failed: "Failed sign-ins",
  login_success: "Successful sign-ins", latency: "Mean response time", sqli: "SQLi blocks",
  ddos: "DDoS blocks", xss: "XSS blocks", network_connection: "Connections", process_start: "Process starts",
  firewall_block: "Firewall blocks",
})[key] || formatLabel(key);

function metricAdvice(key) {
  return {
    login_failed: "Review authentication failures by source and check for subsequent successful sign-ins.",
    login_success: "Verify unexpected accounts and sign-in times.",
    firewall_block: "Review the blocking rule and check for false positives.",
    network_connection: "Compare contacted ports with expected services.",
    process_start: "Check software updates and the parent process against approved tasks.",
    sqli: "Check the WAF rule and affected database-backed route. Verify that requests were blocked.",
    ddos: "Confirm the upstream DDoS verdict with your provider and review legitimate traffic and service availability.",
    xss: "Review the affected page and WAF rule. Check output encoding for the flagged field.",
    latency: "Compare server response times with network delays and recent deployments.",
    open_alerts: "Review matching detection rules in the source system and prioritize repeated alerts.",
    total_events: "Check for traffic changes, duplicate feeds or a new logging configuration.",
  }[key];
}

function trendPanel(metrics = []) {
  const active = metrics.filter(m => m.elevated);
  const ready = metrics.filter(m => m.value !== undefined);
  const line = m => {
    const unit = m.key === "latency" ? "ms" : "/h";
    return `<p><strong>${safe(metricTitle(m.key))}</strong> · ${m.value.toFixed(1)} ${unit}
      · usual ${m.typical.toFixed(1)} ${unit} · threshold ${m.threshold.toFixed(1)} ${unit}
      · ${m.samples} days</p>`;
  };
  return `<section class="baseline">
    ${active.length ? '<strong class="bad">Above usual activity · today UTC</strong>' +
      active.map(m => line(m) + '<p>' + safe(metricAdvice(m.key)) + '</p>').join("")
      : ready.length ? "<strong>No spikes in comparable metrics today</strong>"
        : "<strong>Baseline unavailable · insufficient data</strong>"}
    <details><summary>Compare with usual activity</summary>
      <p class="fine">Median of at least 7 eligible days in the previous 30. Activity requires an hour per prior day and 15 minutes today with events. Latency needs 20 responses per prior day and 10 today.</p>
      ${ready.map(line).join("")}
      ${[metrics.find(m => m.key === "total_events"), metrics.find(m => m.key === "latency")]
        .filter(m => m && m.value === undefined)
        .map(m => `<p>${m.key === "latency" ? "Latency" : "Event rates"} · ${m.samples} eligible days
          ${m.ready ? "" : " · waiting for today's samples"}</p>`).join("")}
    </details></section>`;
}

function historyPanel(days = [], range = 90, now) {
  const rows = days.filter(d => d.day > Math.floor(now / 86400000) - range);
  if (!rows.length) return '<p class="fine">No monitoring history in this period.</p>';
  const max = Math.max(1, ...rows.map(d => d.counts.total_events));
  return `<details class="asset-history"><summary>Daily history · ${range} days</summary>
    <p class="fine">UTC · only reporting dates shown. Bars count observed events between consecutive reports. Gaps are excluded. Select a date for details.</p>
    ${rows.map(d => {
      const date = new Date(d.day * 86400000).toISOString().slice(0,10);
      const entries = Object.entries(d.counts).filter(([,v]) => v > 0);
      const flags = d.flags.map(metricTitle).join(", ");
      return `<details class="asset-day"><summary>${date} · ${d.source === "ssh" ? "SSH" : "JSONL"}
        · ${d.coverage ? d.counts.total_events + " events" : "No continuous sample"}
        ${flags ? " · Spike" : ""}</summary>
        <p>${d.reports} reports · ${Math.round(d.coverage / 1000)} seconds observed · ${d.breaks} intervals excluded</p>
        ${flags ? '<p class="bad">Above baseline during this day · ' + safe(flags) + '</p>' : ""}
        ${entries.map(([key,n]) => `<p><b>${safe(metricTitle(key))} · ${n}</b> ${safe(metricAdvice(key))}</p>`).join("")}
        ${d.responses ? `<p>${d.responses} HTTP responses · mean ${Math.round(d.elapsed/d.responses)} ms · ${d.rejected} client errors</p>` : ""}
        ${d.failures || d.responses || d.blocked
          ? `<p>${d.failures} failed checks including 5xx · ${d.blocked} checks blocked locally</p>`
          : '<p class="fine">No HTTPS checks recorded.</p>'}
        </details>
        ${d.coverage ? `<div class="activity-track"><div style="width:${100 * d.counts.total_events / max}%"></div></div>` : ""}`;
    }).join("")}</details>`;
}
function assetCard(site, now, range = 90) {
  const {asset, seen, report} = site;
  const fresh = seen && now - seen < 90000;
  const status = !report ? "Waiting for first report · no data source reporting"
    : fresh ? "Connector reporting" : "Stale · last known report only";
  let content = "";
  if (report) {
    const { started, last_event, skipped, email, source, health, ...counts } = report;
    delete counts.asset;
    content = `<p class="fine">Last report ${safe(formatTime(seen))} · Session since ${safe(formatTime(started))}
      · Skipped records ${skipped}</p>`;
    content += `<p class="fine">Source · ${source === "ssh" ? "OpenSSH failed passwords only" : "Tagged security JSONL"}
      · Email ${email ? "enabled on connector · delivery unverified" : "off"}</p>`;
    content += asset.startsWith("https://")
      ? `<p>${healthLine(health)}</p><p class="fine">SQLi, XSS and DDoS require WAF classifications.</p>`
      : '<p class="fine">Website checks unavailable for this asset.</p>';
    if (asset.startsWith("https://") && !("ddos" in counts))
      content += '<p class="fine">DDoS classifications unavailable on this connector version.</p>';
    if (!last_event) content += "<p>No matching security events received. Check the log format and asset label.</p>";
    else {
      content += `<p>Last event ${safe(formatTime(last_event))}</p>
        <div class="counters">${Object.entries(counts).map(([key, n]) =>
          `<div>${safe(formatLabel(key))}<b>${Number(n)}</b></div>`).join("")}</div>
        <details><summary>What to check</summary>
        ${counts.login_failed ? "<p>Review failed sign-ins in the server log. Five failures from one IP within five minutes trigger an alert.</p>" : ""}
        ${counts.login_success ? "<p>Compare successful sign-ins with expected users, times and previous failures.</p>" : ""}
        ${counts.firewall_block ? "<p>Review the blocking rule in your firewall log and check for legitimate requests.</p>" : ""}
        ${counts.process_start ? "<p>Confirm process launches against authorized software and tasks.</p>" : ""}
        ${counts.network_connection ? "<p>Compare contacted ports with expected services.</p>" : ""}
        ${counts.ddos ? "<p>" + safe(metricAdvice("ddos")) + "</p>" : ""}
        ${counts.sqli || counts.xss ? "<p>Check the upstream WAF classification and blocked route. A block does not establish a compromise.</p>" : ""}
        </details>`;
    }
  }
  return `<article class="run asset"><strong>${safe(asset)}</strong>
    <p class="${fresh ? "good" : "bad"}">${status}</p>${content}
    ${fresh && report ? trendPanel(site.metrics) : '<p class="fine">No current comparison. Check the connector and its log permissions.</p>'}
    ${historyPanel(site.days, range, now)}
    <div class="actions"><button class="secondary-button" data-op="rotate" data-site="${safe(asset)}">Replace key</button>
    <button class="secondary-button" data-op="unpair" data-site="${safe(asset)}">Remove asset</button></div></article>`;
}
let timer;
$("#drawer").addEventListener("close", () => {
  clearInterval(timer);
  if ($("#sites")) $("#more").replaceChildren();
});
$("#monitor").onclick = async () => {
  if (!username) return account();
  drawer(
    "Live monitoring",
    `<h3>My assets</h3>
    <p class="fine">Up to 10 assets. History covers up to 90 days. Session totals reset on connector restart. A heartbeat shows connector activity. Zero means no matching records received, not proof of safety.</p>
    <label>Show <select id="asset-filter"><option value="">All assets</option></select></label>
    <label>History <select id="asset-range"><option value="7">7 days</option><option value="30">30 days</option><option value="90" selected>90 days</option></select></label>
    <div id="sites" role="status">Checking sources…</div>
    <details open><summary>Connect a source</summary>
      <div class="actions asset-options">
        <button class="secondary-button" data-kind="website" aria-pressed="true">Connect your website</button>
        <button class="secondary-button" data-kind="computer" aria-pressed="false">Connect Computer</button>
        <button class="secondary-button" data-kind="server" aria-pressed="false">Connect Server</button>
      </div>
      <form id="add-site">
        <label><span id="asset-label">Website origin</span><input required type="url" name="asset" maxlength="261" placeholder="https://example.com"></label>
        <p id="capabilities" class="fine">JSONL sign-ins and firewall blocks. SQLi, XSS and DDoS require a WAF feed. Optional HTTPS and TLS checks via --check-https.</p>
        <label><input required type="checkbox" name="authorized"> I am authorized to monitor this asset and its logs.</label>
        <p class="fine">Registration labels a feed. It does not verify ownership or start collecting events.</p>
        <button class="primary-button">Register and create pairing key</button>
      </form>
      <p id="site-message" role="status"></p>
      <ol><li><a href="/connector.zip">Download the connector</a> on the authorized system. Follow Asset monitoring in README.md.</li>
      <li>Provide a dedicated log and enter the asset key only at the connector prompt. Reports arrive every 30 seconds.</li>
      <li>Email is off by default. Requires local SMTP settings and --email. Automatic discovery is unavailable.</li></ol>
    </details>
    <hr><h3>General Python source</h3>
    <p class="fine">Separate from simulations. The Python connector runs on a system you control. It reads only your chosen log file or local CyberWatch service and sends aggregate counts every 30 seconds. No raw logs, addresses or account names are uploaded.</p>
 <div id="live" role="status">Checking connection…</div>
 <details open><summary>Connect a Python source</summary><ol><li><a href="/connector.zip">Download the connector</a> and unzip it. Follow README.md on your authorized system.</li><li>Create a pairing key here. Paste it only into the connector prompt.</li><li>Start monitoring and leave the connector running.</li></ol></details>
 <div class="actions"><button class="primary-button" id="pair">Create key</button><button class="secondary-button" id="revoke">Disconnect</button></div><div id="agent"></div>`,
  );
  const box = $("#live"),
    notice = $("#agent");
  const sites = $("#sites"), message = $("#site-message"), form = $("#add-site");
  let version = 0, changing = false, kind = "website";
  const options = document.querySelectorAll(".asset-options button");
  for (const option of options) option.onclick = () => {
    kind = option.dataset.kind;
    options.forEach(b => b.setAttribute("aria-pressed", String(b === option)));
    form.reset();
    const web = kind === "website", field = form.elements.asset;
    field.type = web ? "url" : "text";
    field.maxLength = web ? 261 : 48;
    field.placeholder = web ? "https://example.com" : kind === "computer" ? "laptop" : "app01";
    $("#asset-label").textContent = web ? "Website origin" : formatLabel(kind) + " alias";
    $("#capabilities").textContent = web
      ? "JSONL sign-ins and firewall blocks. SQLi, XSS and DDoS require a WAF feed. Optional HTTPS and TLS checks via --check-https."
      : "Tagged JSONL sign-ins, blocks, process and network records. Requires a log exporter." +
        (kind === "server" ? " Or use --ssh for a dedicated OpenSSH failed-password log." : "");
  };
  async function changeAsset(path, asset) {
    if (changing) return;
    if (path !== "asset" && !confirm(
      "Confirm you are authorized to change " + asset + ". " +
      (path === "unpair" ? "Removal deletes all monitoring history." : "Replacement keeps daily history and clears the current report.") +
      " This invalidates the key. Continue?"
    )) return;
    changing = true;
    message.textContent = "Updating…";
    try {
      const result = await call(path, { asset, authorized: true });
      if (!sites.isConnected) return;
      form.closest("details").open = true;
      message.textContent = result.code
        ? "Copy the private key for " + result.asset + " now. It appears once."
        : "Asset removed.";
      if (result.code) {
        const input = document.createElement("input");
        input.readOnly = true;
        input.value = result.code;
        input.setAttribute("aria-label", "Private asset key");
        message.append(input);
        const command = document.createElement("code");
        const flag = result.asset.startsWith("https://") ? "website " + result.asset : result.asset.replace(":", " ");
        command.textContent = "python connect.py --" + flag +
          ' --file "path/to/security.jsonl"' +
          (location.origin === "https://cyberwatch-omer.impressiveoak17.chatgpt.site"
            ? " --hosted" : " --local-lab");
        message.append(command);
        input.select();
      }
      form.reset();
      filter.value = "";
      await poll();
    } catch (e) {
      form.closest("details").open = true;
      message.textContent = e.message;
    } finally {
      changing = false;
    }
  }
  form.onsubmit = (event) => {
    event.preventDefault();
    const value = form.elements.asset.value.trim();
    if (kind === "website" && !/^https:\/\//i.test(value)) {
      message.textContent = "Enter an HTTPS domain.";
      return;
    }
    if (form.elements.authorized.checked)
      changeAsset("asset", kind === "website" ? value : kind + ":" + value);
  };
  sites.onclick = (event) => {
    const button = event.target.closest("button[data-site]");
    if (button) changeAsset(button.dataset.op, button.dataset.site);
  };
  const filter = $("#asset-filter");
  const range = $("#asset-range");
  filter.onchange = range.onchange = () => poll();
  let previousView = "";
  async function poll() {
    const request = ++version;
    try {
      const { paired, report, seen, assets, now } = await call("monitor");
      if (!box.isConnected || version !== request) return;
      const selected = filter.value;
      const labels = assets.map(a => a.asset).sort();
      if (JSON.stringify(labels) !== filter.dataset.labels) {
        filter.replaceChildren(new Option("All assets", ""), ...labels.map(name => new Option(name, name)));
        filter.dataset.labels = JSON.stringify(labels);
        filter.value = labels.includes(selected) ? selected : "";
      }
      const visible = assets.filter(a => !filter.value || a.asset === filter.value);
      const view = assets.length
        ? visible.map(site => assetCard(site, now, Number(range.value))).join("")
        : "<p>No asset source connected. Register an asset and start its connector.</p>";
      if (previousView !== view) {
        const key = d => d.closest("article").firstElementChild.textContent + "|" +
          d.querySelector("summary").textContent.split("·")[0] +
          (d.classList.contains("asset-day") ? d.querySelector("summary").textContent.split("·")[1] : "");
        const open = new Set(Array.from(sites.querySelectorAll("details[open]"), key));
        sites.innerHTML = view;
        sites.querySelectorAll("details").forEach(d => { d.open = open.has(key(d)); });
        previousView = view;
      }
      $("#pair").textContent = paired ? "Replace key" : "Create key";
      $("#revoke").disabled = !paired;
      if (!report) {
        box.textContent = paired
          ? "Waiting for the first report…"
          : "No source connected.";
        return;
      }
      box.innerHTML =
        '<p class="' +
        (Date.now() - seen < 90000 ? "good" : "bad") +
        '">' +
        (Date.now() - seen < 90000
          ? "Connector reporting · data origin unverified"
          : "Last known report · source offline") +
        " · " +
        safe(formatTime(seen)) +
        '</p><div class="counters">' +
        Object.entries(report)
          .map(
            ([k, v]) =>
              "<div>" + safe(formatLabel(k)) + "<b>" + Number(v) + "</b></div>",
          )
          .join("") +
        "</div>";
    } catch (e) {
      if (version !== request) return;
      previousView = "";
      sites.textContent = "Asset data unavailable. " + e.message;
      box.textContent = e.message;
    }
  }
  for (const [button, path] of [
    ["pair", "connect"],
    ["revoke", "revoke"],
  ])
    $("#" + button).onclick = async () => {
      if (
        !confirm(
          "This invalidates any previous connector key and clears the last report. Continue?",
        )
      )
        return;
      try {
        const { code } = await call(path);
        notice.textContent = code
          ? "Copy this private key now. It will only appear once."
          : "Disconnected.";
        if (code) {
          const input = document.createElement("input");
          input.readOnly = true;
          input.value = code;
          notice.append(input);
          input.select();
        }
        await poll();
      } catch (e) {
        notice.textContent = e.message;
      }
    };
  clearInterval(timer);
  timer = setInterval(poll, 15000);
  await poll();
};
