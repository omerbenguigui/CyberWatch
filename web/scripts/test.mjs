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
    ";return {sealLog,openLog,assetCard,start,generate,api,restore,save,openAlert,progress,runs,score,rows:()=>incidents}",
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
const monitor = async token => (await (await action("monitor", {}, token)).json()).assets;
assert.deepEqual(await monitor(first.session), []);
const web = "https://one.example", other = "https://two.example";
const pair = (asset, token = first.session, authorized = true) =>
  action("asset", {asset, authorized}, token);
assert.equal((await pair(web, "")).status, 401);
assert.equal((await pair(web, first.session, false)).status, 403);
for (const bad of ["http://example.org", "https://a:b@foo.example", "https://127.0.0.1",
  "https://foo.example/path", "computer:<script>", "server:bad name"])
  assert.equal((await pair(bad)).status, 400);
const keys = {};
for (const name of [web, other, "computer:pc", "server:pc"]) {
  const r = await (await pair(name)).json();
  assert.equal(r.asset, name);
  assert.ok(r.code);
  keys[name] = r.code;
}
assert.equal((await pair(web+"/")).status, 409);
assert.equal((await pair(web, second.session)).status, 200);
assert.equal((await monitor(first.session)).length, 4);
const site = async name => (await monitor(first.session)).find(a => a.asset === name);
assert.match(session.assetCard(await site(web), Date.now()), /Waiting for first/);
const now = Date.now();
const baseline = {asset:web, started:now, last_event:null, skipped:0, health:null,
  email:false, source:"jsonl", total_events:0, unique_sources:0, open_alerts:0, login_failed:0};
const beat = {...baseline, login_success:0, firewall_block:0, sqli:0, xss:0};
const post = async (payload, key = keys[web]) => (await action("ingest", payload, key)).status;
assert.equal(await post(beat), 204);
assert.match(session.assetCard(await site(web), now), /No matching security events/);
assert.equal(await post({...beat,asset:other}),401);
assert.equal(await post(beat, first.session),401);
assert.equal((await action("monitor", {}, keys[web])).status,401);
for (const bad of [{message:"private"}, {login_failed:-1}, {source:"ssh"}, {sqli:1},
    {total_events:1}, {health:{status:"response",http:200,ms:-1,expires:now}}])
  assert.equal(await post({...beat,...bad}),400);
const payload = {...beat, total_events:2, unique_sources:1, last_event:now,
  firewall_block:2, sqli:1, xss:1, open_alerts:2,
  health:{status:"response",http:200,ms:80,expires:now+86400000}};
assert.equal(await post(payload),204);
assert.deepEqual((await site(web)).report,payload);
assert.match(session.assetCard(await site(web), now), /80 ms/);
assert.match(session.assetCard(await site(web), now+100000), /Stale/);
assert.equal((await site(other)).report,null);
assert.equal(await post({...payload,ddos:1}),400);
assert.equal(await post({...payload,ddos:1,xss:0}),204);
assert.match(session.assetCard(await site(web), now), /DDoS verdict/);
assert.equal((await monitor(second.session))[0].report,null);
assert.equal((await action("unpair",{asset:other},second.session)).status,404);
assert.equal(await post({...baseline, asset:"server:pc",source:"ssh"},keys["server:pc"]),204);
assert.equal(await post({...baseline, asset:"computer:pc",process_start:1,network_connection:0,
    login_success:0,firewall_block:0,total_events:1,unique_sources:1,last_event:now}, keys["computer:pc"]),204);
const winReport = {...baseline, asset:"computer:pc", source:"windows",process_start:0,
  network_connection:0,login_success:0,firewall_block:0,
  windows:{audit:"unavailable",protection:"active",scan:null,threats:0}};
assert.equal(await post(winReport,keys["computer:pc"]),204);
assert.equal(await post({...winReport,windows:{...winReport.windows,cmd:"private"}},keys["computer:pc"]),400);
assert.match(session.assetCard(await site("computer:pc"),now),/Coverage is incomplete/);
const pc = winReport.asset, pcKey = keys[pc];
const enabled = {...winReport,windows:{...winReport.windows,requests:true}};
const askScan = (kind="quick",token=first.session) =>
  action("scan-request",{asset:pc,kind,action:"request"},token);
assert.equal((await askScan()).status,409);
assert.equal(await post(enabled,pcKey),204);
assert.equal((await askScan("remediate")).status,400);
assert.equal((await askScan("quick",second.session)).status,404);
assert.equal((await askScan("quick",pcKey)).status,401);
const scanClock = Date.now;
let scanTime = scanClock();
Date.now = () => scanTime;
try {
  const reply = (job,status,key=pcKey) => action("scan-response",
    {asset:pc,id:job.id,kind:job.kind,action:status},key);
  const cancel = job => action("scan-request",
    {asset:pc,id:job.id,kind:job.kind,action:"cancelled"},first.session);
  const nextScan = async () => {
    scanTime+=61000;
    await post(enabled,pcKey);
    const res = await askScan("full");
    assert.equal(res.status,200);
    return res.json();
  };
  const pendingScan = await (await askScan()).json();
  assert.equal(pendingScan.state,"pending");
  assert.equal((await askScan()).status,409);
  const inbox = await (await action("ingest",enabled,pcKey)).json();
  assert.equal(inbox.scan.id,pendingScan.id);
  assert.match(session.assetCard(await site(pc),scanTime),/Cancel request/);
  assert.equal((await reply(pendingScan,"approved",keys[web])).status,404);
  assert.equal((await reply(pendingScan,"completed")).status,409);
  assert.equal((await cancel(pendingScan)).status,200);
  assert.equal((await reply(pendingScan,"approved")).status,409);
  const declined = await nextScan();
  assert.equal((await reply(declined,"declined")).status,200);
  assert.equal((await reply(declined,"approved")).status,409);
  const expired = await nextScan();
  scanTime+=300001;
  assert.equal((await reply(expired,"approved")).status,409);
  assert.equal((await site(pc)).scanRequest.state,"expired");
  const full = await nextScan();
  assert.equal((await reply({...full,kind:"quick"},"approved")).status,409);
  assert.equal((await reply(full,"approved")).status,200);
  assert.equal((await reply(full,"approved")).status,409);
  assert.equal((await cancel(full)).status,409);
  assert.equal(await post(enabled,pcKey),204);
  assert.equal((await reply(full,"completed")).status,200);
  assert.equal((await site(pc)).scanRequest.state,"completed");
  const disabled = await nextScan();
  assert.equal(await post(winReport,pcKey),204);
  assert.equal((await reply(disabled,"approved")).status,409);
  console.log("Passed scan consent, expiration, cancellation, ownership and replay prevention");
} finally { Date.now=scanClock; }
const webLog = {...beat,asset:other,source:"access",
  traffic:{requests:601,script_signals:1,sql_signals:0,bursts:1}};
assert.equal(await post(webLog,keys[other]),204);
assert.match(session.assetCard(await site(other),now),/Distributed spikes/);
assert.equal(await post({...webLog,traffic:{...webLog.traffic,uri:"private"}},keys[other]),400);
assert.equal(await post({...beat,asset:other,source:"https",health:{status:"unreachable"}},keys[other]),204);
assert.match(session.assetCard(await site(other),now),/Availability only/);
const bytes = new TextEncoder().encode("test log");
const blob = await session.sealLog(bytes,"test fixture only");
assert.equal((await action("archive",{blob},first.session)).status,200);
assert.equal((await action("download-archive",{},second.session)).status,404);
const savedLog=await (await action("download-archive",{},first.session)).json();
assert.deepEqual(new Uint8Array(await session.openLog(savedLog.blob,"test fixture only")),bytes);
await assert.rejects(session.openLog(blob,"other fixture"));
assert.equal((await action("erase-archive",{},first.session)).status,200);
assert.equal((await action("download-archive",{},first.session)).status,404);
console.log("Passed Windows, HTTPS, access logs and encrypted backup isolation");
const rotated = await (await action("rotate",{asset:web,authorized:true},first.session)).json();
assert.equal(await post(payload),401);
assert.equal((await site(web)).report,null);
assert.equal(await post(payload,rotated.code),204);
assert.equal((await action("unpair",{asset:web},first.session)).status,200);
assert.equal(await post(payload,rotated.code),401);
assert.equal((await monitor(first.session)).length,3);
// Exercise the real account API and SQLite storage with an isolated clock and feed.
const realNow = Date.now;
const today = Math.floor(realNow() / 86400000) * 86400000;
let clock = today;
Date.now = () => clock;
try {
  const name = "https://metrics.example";
  const token = (await (await pair(name)).json()).code;
  const history = () => site(name);
  const sample = async (started, n, ms = 100, skipped = 0) => {
    const body = {...beat, asset:name, started, total_events:n, login_failed:n,
      unique_sources:n ? 1 : 0, last_event:n ? clock : null, skipped,
      health: {status:"response",http:200,ms,expires:today+365*86400000}};
    assert.equal(await post(body,token),204);
  };
  assert.match(session.assetCard(await history(), clock), /No monitoring history/);
  for (let day = -7; day <= 0; day++) {
    clock = today + day * 86400000 + 60000;
    const started = clock;
    for (let i=0; i<=(day ? 60 : 15); i++) {
      await sample(started, day ? Math.floor(i/10) : i, day ? 100 : 900);
      clock += 60000;
    }
    const view = await history();
    assert.equal(view.days[0].counts.login_failed, day ? 6 : 15);
    assert.equal(view.days[0].coverage, (day ? 60 : 15)*60000);
    if (day) {
      assert.match(session.assetCard(view,clock), /insufficient data/);
      assert.ok(!view.metrics.some(m => m.elevated));
    }
  }
  const view = await history();
  assert.equal(view.days.length,8);
  const failed = view.metrics.find(m => m.key === "login_failed");
  assert.equal(failed.typical,6);
  assert.equal(failed.value,60);
  assert.equal(failed.samples,7);
  assert.ok(failed.elevated);
  assert.ok(view.metrics.find(m => m.key === "latency").elevated);
  assert.ok(!view.metrics.find(m => m.key === "firewall_block").elevated);
  assert.match(session.assetCard(view,clock), /Above usual activity/);
  assert.match(session.assetCard(view,clock), /Review authentication failures/);
  assert.equal(session.assetCard(view,clock,7).match(/class="asset-day"/g).length,7);
  assert.equal((await monitor(second.session)).some(a => a.asset === name), false);
  clock += 100000;
  assert.deepEqual((await history()).metrics,[]);
  await sample(view.report.started,100);
  clock += 30000;
  const restart = clock;
  await sample(restart,5);
  clock += 30000;
  await sample(restart,5);
  clock += 30000;
  await sample(restart,3);
  clock += 30000;
  await sample(restart,50,100,1);
  assert.equal((await history()).days[0].counts.total_events,15);
  assert.equal((await history()).days[0].coverage,930000);
  assert.equal(await post({...baseline,asset:name,started:clock,source:"ssh"},token),400);
  const replacement = await (await action("rotate",{asset:name,authorized:true},first.session)).json();
  assert.equal((await history()).days.length,8);
  assert.equal((await history()).report,null);
  assert.equal(await post({...beat,asset:name,started:clock},replacement.code),204);
  assert.equal((await history()).days.length,8);
  assert.equal((await action("unpair",{asset:name},first.session)).status,200);
  assert.equal((await pair(name)).status,200);
  assert.deepEqual((await history()).days,[]);
  await action("unpair",{asset:name},first.session);
  clock = today - 90*86400000;
  const oldKey = (await (await pair(name)).json()).code;
  assert.equal(await post({...beat,asset:name,started:clock},oldKey),204);
  clock = today;
  assert.deepEqual((await history()).days,[]);
  assert.equal(await post({...beat,asset:name,started:clock},oldKey),204);
  assert.equal((await history()).days.length,1);
  await action("unpair",{asset:name},first.session);
} finally {
  Date.now = realNow;
}
console.log("Passed: history retention, gaps, resets, account boundaries, daily rates, latency and guidance");
for (let i=0;i<7;i++) assert.equal((await pair("computer:pc"+i)).status,200);
assert.equal((await pair("server:overflow")).status,409);
console.log("Passed: asset isolation, source status, counters, HTTPS, authorization, rotation and removal");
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

nodes["#investigations"].onclick();
for (let i = 0; i < 10; i++) {
  nodes["#case-picker"].onchange({target:{value:i}});
  assert.match(nodes["#more"].innerHTML, /data-pin=/);
  nodes["#assessment"].onchange({target:{value:"Incident"}});
  nodes["#compare"].onclick();
  assert.match(nodes["#case-feedback"].textContent, /Detector: (True|False) (positive|negative)/);
}
nodes["#system-monitor"].onclick();
assert.equal(nodes["#origin"].textContent,"Simulation");
assert.match(nodes["#metrics"].innerHTML,/Disk/);
assert.match(nodes["#pressure"].textContent,/High usage/);
