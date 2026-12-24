import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import app from "../dist/server/index.js";
const db = new DatabaseSync(":memory:");
const DB = {
  prepare(sql) {
    let args = [];
    const stmt = db.prepare(sql);
    return {
      bind(...a) {
        args = a;
        return this;
      },
      run() {
        return { meta: stmt.run(...args) };
      },
      first() {
        return stmt.get(...args);
      },
    };
  },
};
const request = (path, options = {}) =>
  app.fetch(new Request("https://demo.test" + path, options), { DB });
const page = await (await request("/")).text();
const script = page.split("<script>")[1].split("</script>")[0];
const nodes = {},
  memory = new Map();
const el = () => ({
  value: "",
  style: {},
  addEventListener() {},
  querySelectorAll() {
    return [];
  },
  showModal() {},
  close() {},
  scrollIntoView() {},
});
const doc = {
  addEventListener() {},
  querySelector(k) {
    return (nodes[k] ??= el());
  },
  querySelectorAll() {
    return [];
  },
};
const run = new Function(
  "document",
  "fetch",
  "localStorage",
  script.replace(/launch\(\);?\s*$/, "") +
    ";return {start,generate,api,restore,save,openAlert,progress,runs,score,rows:()=>incidents}",
);
const init = () =>
  run(doc, request, {
    setItem: (k, v) => memory.set(k, v),
    getItem: (k) => memory.get(k),
  });
const session = init();
await session.start();
assert.equal(session.rows().length, 3);
assert.equal(session.runs().length, 0);
for (const s of ["brute_force", "port_scan", "suspicious_process"])
  await session.generate(s);
assert.equal(session.runs().length, 3);
session.openAlert(6);
assert.match(nodes["#practice"].innerHTML, /KNOWLEDGE CHECK/);
session.rows()[0].answers = [1, 2];
await session.api("/api/alerts/6", {
  method: "PATCH",
  body: JSON.stringify({ status: "resolved", analyst_note: "checked" }),
});
const next = init();
await next.start();
assert.equal(next.runs().length, 3);
assert.equal(next.rows()[0].analyst_note, "checked");
assert.equal(next.score(next.rows()[0]), 1);
assert.match(nodes["#stats"].innerHTML, /50%/);
nodes["#history"].onclick();
assert.match(nodes["#list"].innerHTML, /checked/);
const data = JSON.stringify(next.rows());
const test = (method, code = "a", body) =>
  request("/api/snapshot", {
    method,
    headers: { "X-Backup": code.repeat(64) },
    body,
  });
assert.equal((await test("POST", "a", data)).status, 201);
assert.equal((await test("POST", "a", data)).status, 409);
assert.equal((await test("GET", "b")).status, 404);
assert.equal(await (await test("GET")).text(), data);
assert.equal((await test("DELETE")).status, 204);
assert.equal((await test("GET")).status, 404);
assert.equal((await test("POST", "a", "{}")).status, 400);
assert.equal((await test("POST", "b", data)).status, 201);
db.exec("update cw_snapshots set expires=0");
assert.equal((await test("GET", "b")).status, 404);
console.log(
  "Passed: simulations, practice, reload, notes, accuracy, history, backups, isolation, deletion, invalid inputs and expiry",
);
const action = (path, data = {}, token = "") =>
  request("/api/account/" + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CW-Token": token },
    body: JSON.stringify(data),
  });
const reg = { name: "test-user", password: crypto.randomUUID() };
const first = await (await action("register", reg)).json();
assert.ok(first.session);
assert.equal((await action("register", reg)).status, 409);
assert.equal(
  (await action("login", { ...reg, password: crypto.randomUUID() })).status,
  401,
);
const second = await (
  await action("register", { ...reg, name: "other-user" })
).json();
assert.equal(
  (await action("save", { revision: 0, rows: next.rows() }, first.session))
    .status,
  200,
);
assert.equal(
  (await action("save", { revision: 0, rows: next.rows() }, first.session))
    .status,
  409,
);
assert.equal(
  (await (await action("load", {}, second.session)).json()).rows,
  null,
);
const login = await (await action("login", reg)).json();
assert.equal(
  (await (await action("load", {}, login.session)).json()).rows.length,
  6,
);
const agent = await (await action("connect", {}, login.session)).json();
const report = {
  total_events: 10,
  open_alerts: 1,
  unique_sources: 3,
  critical_alerts: 0,
  login_failed: 5,
  network_connection: 2,
  process_start: 3,
  firewall_block: 0,
};
assert.equal(
  (await action("ingest", { ...report, extra: "private" }, agent.code)).status,
  204,
);
assert.equal((await action("load", {}, agent.code)).status, 401);
assert.deepEqual(
  (await (await action("monitor", {}, first.session)).json()).report,
  report,
);
assert.equal(
  (await (await action("monitor", {}, second.session)).json()).report,
  null,
);
await action("revoke", {}, login.session);
assert.equal((await action("ingest", report, agent.code)).status, 401);
await action("logout", {}, login.session);
assert.equal((await action("load", {}, login.session)).status, 401);
for (const level of ["guided", "standard", "advanced"]) {
  nodes["#level"].value = level;
  for (const s of [
    "phishing",
    "privilege_change",
    "bulk_read",
    "brute_force",
    "port_scan",
    "suspicious_process",
  ]) {
    await next.generate(s);
    const row = next.rows()[0];
    next.openAlert(row.id);
    assert.match(nodes["#practice"].innerHTML, /KNOWLEDGE CHECK/);
    row.answers = [1, 2];
    next.openAlert(row.id);
    assert.match(
      nodes["#practice"].innerHTML,
      level === "advanced" ? /3 \/ 3/ : /PRACTICE COMPLETE/,
    );
    if (level === "advanced") {
      row.answers.push(1);
      next.openAlert(row.id);
      assert.match(nodes["#practice"].innerHTML, /2 \/ 3 correct/);
    }
  }
}
console.log(
  "Passed: accounts, session invalidation, concurrent saves, account isolation, monitoring, key revocation, all 18 training combinations",
);
