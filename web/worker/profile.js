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
let timer;
$("#drawer").addEventListener("close", () => clearInterval(timer));
$("#monitor").onclick = async () => {
  if (!username) return account();
  drawer(
    "Live monitoring",
    `<p class="fine">Separate from simulations. The Python connector runs on a system you control. It reads only your chosen log file or local CyberWatch service and sends aggregate counts every 30 seconds. No raw logs, addresses or account names are uploaded.</p>
 <div id="live" role="status">Checking connection…</div>
 <details open><summary>Connect a Python source</summary><ol><li><a href="/connector.zip">Download the connector</a> and unzip it. Follow README.md on your authorized system.</li><li>Create a pairing key here. Paste it only into the connector prompt.</li><li>Start monitoring and leave the connector running.</li></ol></details>
 <div class="actions"><button class="primary-button" id="pair">Create key</button><button class="secondary-button" id="revoke">Disconnect</button></div><div id="agent"></div>`,
  );
  const box = $("#live"),
    notice = $("#agent");
  async function poll() {
    try {
      const { paired, report, seen } = await call("monitor");
      if (!box.isConnected) return;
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
          ? "Connected"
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
