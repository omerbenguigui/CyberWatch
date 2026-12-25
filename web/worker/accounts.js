const json = (data, status = 200) =>
  Response.json(data, { status, headers: { "Cache-Control": "no-store" } });
const hex = (data) =>
  Array.from(new Uint8Array(data), (x) => x.toString(16).padStart(2, "0")).join(
    "",
  );
const random = () => hex(crypto.getRandomValues(new Uint8Array(32)));
const encode = (s) => new TextEncoder().encode(s);
const digest = async (s) =>
  hex(await crypto.subtle.digest("SHA-256", encode(s)));
async function passwordHash(password, salt) {
  // Workers limit PBKDF2 to 100,000 iterations per call.
  let bytes = encode(password);
  for (let i = 0; i < 6; i++) {
    const key = await crypto.subtle.importKey("raw", bytes, "PBKDF2", false, [
      "deriveBits",
    ]);
    bytes = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        iterations: 100000,
        salt: encode(salt + ":" + i),
      },
      key,
      256,
    );
  }
  return hex(bytes);
}
async function readBody(req, limit) {
  if (!req.body) return {};
  const reader = req.body.getReader(),
    decoder = new TextDecoder();
  let text = "",
    size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw Error();
    }
    text += decoder.decode(value, { stream: true });
  }
  return JSON.parse(text + decoder.decode());
}
// An asset is a source label. Never fetch or resolve a user-supplied URL.
function assetLabel(value) {
  if (typeof value === "string" && /^(computer|server):[a-z0-9][a-z0-9_-]{0,47}$/i.test(value))
    return value.toLowerCase();
  if (typeof value !== "string" || value.length > 261 ||
      !/^https:\/\/[a-z0-9.-]+\/?$/i.test(value)) return null;
  const host = value.toLowerCase().slice(8).replace(/\/$/, "");
  if (host.length > 253 || !/\.[a-z]{2,63}$/.test(host) ||
      !host.split(".").every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)))
    return null;
  return "https://" + host;
}
function validAssetReport(body, now) {
  const site = body.asset.startsWith("https://");
  const ssh = body.source === "ssh";
  const win = body.source === "windows", log = body.source === "access";
  if (!["jsonl","ssh","windows","access","https"].includes(body.source) ||
      (ssh && !body.asset.startsWith("server:")) || (win && site) ||
      ((log || body.source === "https") && (!site || body.total_events !== 0)) ||
      (body.source === "https" && !body.health)) return false;
  if (win) {
    const w = body.windows;
    if (!w || Object.keys(w).length !== 4 + Number(w.requests === true) ||
        !["reading","partial","unavailable"].includes(w.audit) ||
        !["active","inactive","unknown"].includes(w.protection) ||
        !(w.threats === null || (Number.isSafeInteger(w.threats) && w.threats >= 0)) ||
        !(w.scan === null || (Number.isSafeInteger(w.scan) && w.scan > 0 && w.scan <= now+30000)))
      return false;
  }
  if (log) {
    const t = body.traffic;
    if (!t || Object.keys(t).length !== 4 ||
        !["requests","sql_signals","script_signals","bursts"].every(k =>
          Number.isSafeInteger(t[k]) && t[k] >= 0 && t[k] <= t.requests)) return false;
  }
  const kinds = ssh ? ["login_failed"] : ["login_failed", "login_success", "firewall_block"];
  if (!site && !ssh) kinds.push("network_connection", "process_start");
  const fields = ["total_events", "unique_sources", "open_alerts", "skipped", ...kinds];
  if (site) fields.push("sqli", "xss");
  if (site && "ddos" in body) fields.push("ddos");
  const {total_events: total, last_event, started, health} = body;
  if (Object.keys(body).length !== fields.length + 6 + Number(win || log) || typeof body.email !== "boolean" ||
      !fields.every(k => Number.isSafeInteger(body[k]) && body[k] >= 0)) return false;
  if (health !== null) {
    if (!site || !health || typeof health !== "object") return false;
    if (health.status === "response") {
      if (Object.keys(health).length !== 4 || !Number.isInteger(health.http) ||
          health.http < 100 || health.http > 599 || !Number.isSafeInteger(health.ms) ||
          health.ms < 0 || !Number.isSafeInteger(health.expires) ||
          health.expires <= 0 || health.expires > 8640000000000000) return false;
    } else if (Object.keys(health).length !== 1 ||
         !["blocked","certificate_error","unreachable"].includes(health.status)) return false;
  }
  return Number.isSafeInteger(started) && started > 0 && started <= now + 30000 &&
    total === kinds.reduce((sum,k) => sum + body[k], 0) &&
    (!site || body.sqli + body.xss + (body.ddos ?? 0) <= body.firewall_block) &&
    body.unique_sources <= total && body.open_alerts <= total &&
    (total === 0 ? last_event === null :
      body.unique_sources > 0 && Number.isSafeInteger(last_event) &&
      last_event >= started - 300000 && last_event <= now + 30000);
}
// One bounded request per paired computer. All state changes compete with ingest
// using the same compare-and-swap so cancellation and approval cannot both win.
function scanState(job, now) {
  if (!job) return null;
  if (job.state === "pending" && now >= job.expires) return {...job,state:"expired"};
  if (job.state === "approved" && now >= job.updated + 86400000)
    return {...job,state:"unconfirmed"};
  return job;
}
async function scanAction(stmt, now, body, owner, agent) {
  const asset = assetLabel(body.asset);
  const fail = (error, status=409) => json({error},status);
  if (!asset?.startsWith("computer:") || !["quick","full"].includes(body.kind))
    return fail("Choose a Windows PC and quick or full scan.",400);
  const row = owner
    ? await stmt("SELECT owner,agent,report,seen FROM assets WHERE owner=? AND origin=?",owner,asset).first()
    : await stmt("SELECT owner,agent,report,seen FROM assets WHERE agent=? AND origin=?",agent,asset).first();
  if (!row) return fail("Computer unavailable.",404);
  const saved = JSON.parse(row.report || "null");
  const latest = saved?.latest;
  const available = latest?.source === "windows" && latest.windows.requests === true &&
    latest.windows.protection !== "unknown" && now - row.seen < 90000;
  let job = scanState(saved?.scanRequest,now);
  if (owner && body.action === "request") {
    if (!available) return fail("Enable scan requests on the connected Windows PC.");
    if (job && (["pending","approved"].includes(job.state) || now - job.created < 60000))
      return fail("A scan is active or another request was made within one minute.");
    job = {id:random(), kind:body.kind, state:"pending", created:now, updated:now,
      expires:now+300000, requester:owner, started:latest.started};
  } else {
    if (!job || job.id !== body.id || job.kind !== body.kind) return fail("Request changed.");
    const allowed = owner ? ["cancelled"] : ["approved","declined"];
    const finish = !owner && job.state === "approved" &&
      ["completed","unconfirmed","failed"].includes(body.action);
    if (!finish && !(job.state === "pending" && allowed.includes(body.action)))
      return fail("Request is no longer available.");
    if (body.action === "approved" && (!available || latest.started !== job.started))
      return fail("Connection changed. Request a new scan.");
    job = {...job,state:body.action,updated:now};
  }
  saved.scanRequest = job;
  const result = await stmt("UPDATE assets SET report=? WHERE agent=? AND origin=? AND report=?",
    JSON.stringify(saved),row.agent,asset,row.report).run();
  return result.meta.changes ? json(job) : fail("Report changed. Please retry.");
}

async function accounts(req, db, path) {
  const now = Date.now(),
    fail = (error, status = 400) => json({ error }, status);
  if (!db) return fail("Service unavailable", 503);
  if (
    req.method !== "POST" ||
    req.headers.get("content-type") !== "application/json"
  )
    return empty(405);
  const origin = req.headers.get("origin");
  if (origin && origin !== new URL(req.url).origin) return empty(403);
  const stmt = (sql, ...args) => db.prepare(sql).bind(...args);
  await db
    .prepare(
      "CREATE TABLE IF NOT EXISTS profiles(name TEXT PRIMARY KEY,salt TEXT NOT NULL,verifier TEXT NOT NULL,revision INTEGER DEFAULT 0,progress TEXT,agent TEXT UNIQUE,report TEXT,seen INTEGER)",
    )
    .run();
  await db
    .prepare(
      "CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,name TEXT,expires INTEGER)",
    )
    .run();
  let body;
  try {
    body = await readBody(req, ["save","archive"].includes(path) ? 900000 : 2048);
    if (!body || typeof body !== "object") throw Error();
  } catch {
    return fail("Invalid or oversized request");
  }
  if (["register", "login"].includes(path)) {
    const name = String(body.name || "")
        .trim()
        .toLowerCase(),
      pw = body.password;
    if (
      !/^[a-z0-9_-]{3,32}$/.test(name) ||
      typeof pw !== "string" ||
      pw.length < 12 ||
      pw.length > 128
    )
      return fail("Use a valid username and a password of 12–128 characters.");
    await db
      .prepare(
        "CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,n INTEGER,until_time INTEGER)",
      )
      .run();
    const bucket = Math.floor(now / 300000);
    for (const [k, max] of [
      [name, 12],
      [req.headers.get("CF-Connecting-IP") || "unknown", 60],
    ]) {
      const r = await stmt(
        "INSERT INTO limits VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET n=n+1 RETURNING n",
        await digest(bucket + ":" + k),
        now + 600000,
      ).first();
      if (r.n > max)
        return fail("Too many attempts. Try again in five minutes.", 429);
    }
    await stmt("DELETE FROM limits WHERE until_time<?", now).run();
    const row = await stmt(
      "SELECT salt,verifier FROM profiles WHERE name=?",
      name,
    ).first();
    const salt = row?.salt || random(),
      hash = await passwordHash(pw, salt);
    if (path === "register") {
      const result = await stmt(
        "INSERT OR IGNORE INTO profiles(name,salt,verifier) VALUES(?,?,?)",
        name,
        salt,
        hash,
      ).run();
      if (!result.meta.changes) return fail("Username unavailable.", 409);
    } else {
      let diff = 0;
      for (let i = 0; i < 64; i++)
        diff |= hash.charCodeAt(i) ^ (row?.verifier || salt).charCodeAt(i);
      if (!row || diff) return fail("Incorrect username or password.", 401);
    }
    const session = random();
    await stmt("DELETE FROM sessions WHERE expires<=?", now).run();
    await stmt(
      "INSERT INTO sessions VALUES(?,?,?)",
      await digest(session),
      name,
      now + 86400000,
    ).run();
    return json({ session, name });
  }
  const token = req.headers.get("X-CW-Token") || "";
  if (!/^[a-f0-9]{64}$/.test(token)) return empty(401);
  const id = await digest(token);
  if (["scan-request","scan-response","monitor", "asset", "unpair", "rotate"].includes(path) ||
      (path === "ingest" && "asset" in body)) {
    await db.prepare(`CREATE TABLE IF NOT EXISTS assets(
      owner TEXT NOT NULL, origin TEXT NOT NULL, agent TEXT UNIQUE NOT NULL,
      report TEXT, seen INTEGER, PRIMARY KEY(owner, origin))`).run();
  }
  if (path === "scan-response") return scanAction(stmt,now,body,null,id);
  if (path === "ingest" && "asset" in body) {
    const origin = assetLabel(body.asset);
    if (!origin || origin !== body.asset || !validAssetReport(body, now))
      return fail("Invalid asset report");
    // Compare-and-swap protects concurrent uploads and key revocation.
    for (let attempt = 0; attempt < 3; attempt++) {
      const old = await stmt("SELECT report,seen FROM assets WHERE agent=? AND origin=?",
        id, origin).first();
      if (!old) return empty(401);
      const saved = JSON.parse(old.report || "null");
      const previous = saved?.latest ?? saved;
      if (old.seen && (now < old.seen || previous.started > body.started))
        return fail("Outdated report", 409);
      const next = recordAsset(saved, old.seen, body, now);
      const job = scanState(saved?.scanRequest, now);
      if (job) {
        if (job.state === "pending" && (!body.windows?.requests || job.started !== body.started))
          Object.assign(job,{state:"cancelled",updated:now});
        next.scanRequest = job;
      }
      const result = await stmt(
        "UPDATE assets SET report=?,seen=? WHERE agent=? AND origin=? AND report IS ?",
        JSON.stringify(next), now, id, origin, old.report ?? null,
      ).run();
      if (result.meta.changes) {
        if (job?.state === "pending" && body.windows?.requests) return json({scan:job});
        return empty(204);
      }
    }
    return fail("Concurrent update. Retry later.", 503);
  }
  if (path === "ingest") {
    const report = {};
    for (const k of [
      "total_events",
      "open_alerts",
      "critical_alerts",
      "unique_sources",
      "login_failed",
      "network_connection",
      "process_start",
      "firewall_block",
    ]) {
      if (!Number.isSafeInteger(body[k]) || body[k] < 0)
        return fail("Invalid counter");
      report[k] = body[k];
    }
    const r = await stmt(
      "UPDATE profiles SET report=?,seen=? WHERE agent=?",
      JSON.stringify(report),
      now,
      id,
    ).run();
    return empty(r.meta.changes ? 204 : 401);
  }
  const user = await stmt(
    "SELECT name FROM sessions WHERE id=? AND expires>?",
    id,
    now,
  ).first();
  if (!user) return fail("Sign in again to continue.", 401);
  const name = user.name;
  if (path === "scan-request") return scanAction(stmt,now,body,name,null);
  if (["archive", "download-archive", "erase-archive"].includes(path)) {
    await db.prepare("CREATE TABLE IF NOT EXISTS log_archive(owner TEXT PRIMARY KEY,blob TEXT,created INTEGER)").run();
    if (path === "archive") {
      if (typeof body.blob !== "string" || body.blob.length > 710000 ||
          body.blob.length < 60 || !/^[A-Za-z0-9+/]+={0,2}$/.test(body.blob))
        return fail("Invalid encrypted file");
      await stmt("INSERT OR REPLACE INTO log_archive VALUES(?,?,?)",name,body.blob,now).run();
      return json({created:now});
    }
    if (path === "erase-archive") {
      await stmt("DELETE FROM log_archive WHERE owner=?",name).run();
      return json({removed:true});
    }
    const file = await stmt("SELECT blob,created FROM log_archive WHERE owner=?",name).first();
    return file ? json(file) : fail("No saved archive.",404);
  }
  if (path === "logout") {
    await stmt("DELETE FROM sessions WHERE id=?", id).run();
    return json({ ok: true });
  }
  if (path === "load") {
    const row = await stmt(
      "SELECT revision,progress FROM profiles WHERE name=?",
      name,
    ).first();
    return json({
      name,
      revision: row.revision,
      rows: JSON.parse(row.progress || "null"),
    });
  }
  if (path === "save") {
    if (
      !Array.isArray(body.rows) ||
      !body.rows.length ||
      body.rows.length > 103 ||
      !Number.isSafeInteger(body.revision)
    )
      return fail("Invalid progress");
    const r = await stmt(
      "UPDATE profiles SET progress=?,revision=revision+1 WHERE name=? AND revision=?",
      JSON.stringify(body.rows),
      name,
      body.revision,
    ).run();
    return r.meta.changes
      ? json({ revision: body.revision + 1 })
      : fail("Progress changed elsewhere. Reload before saving.", 409);
  }
  if (path === "connect" || path === "revoke") {
    const code = path === "connect" ? random() : null;
    await stmt(
      "UPDATE profiles SET agent=?,report=NULL,seen=NULL WHERE name=?",
      code ? await digest(code) : null,
      name,
    ).run();
    return json({ code });
  }
  if (["asset", "unpair", "rotate"].includes(path)) {
    const origin = assetLabel(body.asset);
    if (!origin) return fail("Use an HTTPS domain or a valid machine alias.");
    if (path === "unpair") {
      const result = await stmt("DELETE FROM assets WHERE owner=? AND origin=?", name, origin).run();
      return result.meta.changes ? json({ removed: true }) : fail("Unknown asset", 404);
    }
    if (body.authorized !== true) return fail("Confirm authorization to monitor this asset.", 403);
    const code = random(), key = await digest(code);
    const result = path === "asset"
      ? await stmt(`INSERT OR IGNORE INTO assets(owner,origin,agent)
          SELECT ?,?,? WHERE (SELECT count(*) FROM assets WHERE owner=?) < 10`,
          name, origin, key, name).run()
      : await stmt("UPDATE assets SET agent=?,seen=NULL,report=json_object('latest',NULL,'days',coalesce(json_extract(report,'$.days'),json('[]'))) WHERE owner=? AND origin=?",
          key, name, origin).run();
    if (!result.meta.changes) return fail("Already registered, limit reached or asset missing.", 409);
    return json({ asset: origin, code });
  }
  if (path === "monitor") {
    const assets = await stmt(`SELECT json_group_array(json_object(
        'asset', origin, 'seen', seen, 'report', json(report))) AS items
        FROM assets WHERE owner=?`, name).first();
    const row = await stmt(
      "SELECT agent,report,seen FROM profiles WHERE name=?",
      name,
    ).first();
    return json({
      assets: JSON.parse(assets.items).map(asset => ({...assetView(asset, now),
        scanRequest:scanState(asset.report?.scanRequest,now)})),
      now,
      paired: !!row.agent,
      seen: row.seen,
      report: JSON.parse(row.report || "null"),
    });
  }
  return empty(404);
}
