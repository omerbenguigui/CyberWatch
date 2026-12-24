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
    body = await readBody(req, path === "save" ? 900000 : 2048);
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
  if (path === "monitor") {
    const row = await stmt(
      "SELECT agent,report,seen FROM profiles WHERE name=?",
      name,
    ).first();
    return json({
      paired: !!row.agent,
      seen: row.seen,
      report: JSON.parse(row.report || "null"),
    });
  }
  return empty(404);
}
