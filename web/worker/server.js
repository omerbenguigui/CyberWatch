const examples = {
  brute_force: [
    {
      id: 1,
      created_at: "2026-12-22T13:47:09.760098Z",
      rule_id: "CW-AUTH-001",
      title: "Possible brute-force attack",
      description:
        "5 failed sign-in attempts from 2001:db8::cf7075 were observed within five minutes.",
      severity: "high",
      status: "open",
      source_ip: "2001:db8::cf7075",
      evidence: {
        failed_attempts: 5,
        mitre_id: "T1110",
        mitre_tactic: "Credential Access",
        mitre_technique: "Brute Force",
        usernames: ["administrator"],
      },
      analyst_note: "",
    },
    [
      {
        timestamp: "2026-12-22T13:47:09.760098Z",
        event_type: "login_failed",
        source_ip: "2001:db8::cf7075",
        destination_ip: "10.0.0.5",
        destination_port: 22,
        username: "administrator",
        message: "Invalid password in simulated attack",
        metadata: { simulation: true },
        id: 5,
      },
      {
        timestamp: "2026-12-22T13:47:08.760098Z",
        event_type: "login_failed",
        source_ip: "2001:db8::cf7075",
        destination_ip: "10.0.0.5",
        destination_port: 22,
        username: "administrator",
        message: "Invalid password in simulated attack",
        metadata: { simulation: true },
        id: 4,
      },
      {
        timestamp: "2026-12-22T13:47:07.760098Z",
        event_type: "login_failed",
        source_ip: "2001:db8::cf7075",
        destination_ip: "10.0.0.5",
        destination_port: 22,
        username: "administrator",
        message: "Invalid password in simulated attack",
        metadata: { simulation: true },
        id: 3,
      },
      {
        timestamp: "2026-12-22T13:47:06.760098Z",
        event_type: "login_failed",
        source_ip: "2001:db8::cf7075",
        destination_ip: "10.0.0.5",
        destination_port: 22,
        username: "administrator",
        message: "Invalid password in simulated attack",
        metadata: { simulation: true },
        id: 2,
      },
      {
        timestamp: "2026-12-22T13:47:05.760098Z",
        event_type: "login_failed",
        source_ip: "2001:db8::cf7075",
        destination_ip: "10.0.0.5",
        destination_port: 22,
        username: "administrator",
        message: "Invalid password in simulated attack",
        metadata: { simulation: true },
        id: 1,
      },
    ],
  ],
  port_scan: [
    {
      id: 2,
      created_at: "2026-12-22T13:47:09.782794Z",
      rule_id: "CW-NET-001",
      title: "Port scan detected",
      description:
        "Source 2001:db8::fdf5eb contacted 10 distinct ports within two minutes.",
      severity: "critical",
      status: "open",
      source_ip: "2001:db8::fdf5eb",
      evidence: {
        distinct_ports: 10,
        mitre_id: "T1046",
        mitre_tactic: "Discovery",
        mitre_technique: "Network Service Discovery",
        window_seconds: 120,
      },
      analyst_note: "",
    },
    [
      {
        timestamp: "2026-12-22T13:47:09.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8009,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 15,
      },
      {
        timestamp: "2026-12-22T13:47:08.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8008,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 14,
      },
      {
        timestamp: "2026-12-22T13:47:07.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8007,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 13,
      },
      {
        timestamp: "2026-12-22T13:47:06.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8006,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 12,
      },
      {
        timestamp: "2026-12-22T13:47:05.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8005,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 11,
      },
      {
        timestamp: "2026-12-22T13:47:04.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8004,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 10,
      },
      {
        timestamp: "2026-12-22T13:47:03.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8003,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 9,
      },
      {
        timestamp: "2026-12-22T13:47:02.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8002,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 8,
      },
      {
        timestamp: "2026-12-22T13:47:01.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8001,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 7,
      },
      {
        timestamp: "2026-12-22T13:47:00.782794Z",
        event_type: "network_connection",
        source_ip: "2001:db8::fdf5eb",
        destination_ip: "10.0.0.12",
        destination_port: 8000,
        username: null,
        message: "Connection attempt in simulated port scan",
        metadata: { simulation: true },
        id: 6,
      },
    ],
  ],
  suspicious_process: [
    {
      id: 3,
      created_at: "2026-12-22T13:47:09.818793Z",
      rule_id: "CW-ENDPOINT-001",
      title: "Suspicious process execution",
      description:
        "A process command line matched indicators commonly associated with malicious script execution.",
      severity: "critical",
      status: "open",
      source_ip: "2001:db8::34dc63",
      evidence: {
        matched_indicators: ["-encodedcommand"],
        mitre_id: "T1059.001",
        mitre_tactic: "Execution",
        mitre_technique: "PowerShell",
      },
      analyst_note: "",
    },
    [
      {
        timestamp: "2026-12-22T13:47:09.818793Z",
        event_type: "process_start",
        source_ip: "2001:db8::34dc63",
        destination_ip: null,
        destination_port: null,
        username: "demo-user",
        message: "Suspicious PowerShell process in simulated attack",
        metadata: {
          command_line: "powershell.exe -EncodedCommand [safe-demo-value]",
          simulation: true,
        },
        id: 16,
      },
    ],
  ],
  phishing: [
    {
      id: 1,
      rule_id: "CW-LAB-001",
      title: "Suspicious email reported",
      severity: "high",
      status: "open",
      source_ip: "192.0.2.1",
      description:
        "An external message asks the recipient to reauthenticate. The visible sender and reply domains differ.",
      evidence: {
        mitre_id: "T1566",
        mitre_tactic: "Initial Access",
        mitre_technique: "Phishing",
        observation:
          "An external message asks the recipient to reauthenticate. The visible sender and reply domains differ.",
      },
      analyst_note: "",
    },
    [
      {
        event_type: "mail_report",
        metadata: { simulation: true },
        message:
          "An external message asks the recipient to reauthenticate. The visible sender and reply domains differ.",
        username: "training-user",
        id: 1,
      },
    ],
  ],
  privilege_change: [
    {
      id: 1,
      rule_id: "CW-LAB-002",
      title: "Unexpected admin role granted",
      severity: "critical",
      status: "open",
      source_ip: "192.0.2.1",
      description:
        "A support identity received administrator rights outside the change window.",
      evidence: {
        mitre_id: "T1098",
        mitre_tactic: "Persistence",
        mitre_technique: "Privilege change",
        observation:
          "A support identity received administrator rights outside the change window.",
      },
      analyst_note: "",
    },
    [
      {
        event_type: "role_grant",
        metadata: { simulation: true },
        message:
          "A support identity received administrator rights outside the change window.",
        username: "training-user",
        id: 1,
      },
    ],
  ],
  bulk_read: [
    {
      id: 1,
      rule_id: "CW-LAB-003",
      title: "Unusual document access volume",
      severity: "medium",
      status: "open",
      source_ip: "192.0.2.1",
      description:
        "A single identity read 420 documents in ten minutes. Its usual volume is 12.",
      evidence: {
        mitre_id: "T1213",
        mitre_tactic: "Collection",
        mitre_technique: "Bulk file access",
        observation:
          "A single identity read 420 documents in ten minutes. Its usual volume is 12.",
      },
      analyst_note: "",
    },
    [
      {
        event_type: "file_access",
        metadata: { simulation: true },
        message:
          "A single identity read 420 documents in ten minutes. Its usual volume is 12.",
        username: "training-user",
        id: 1,
      },
    ],
  ],
};
function simulate(name) {
  const [alert, events] = structuredClone(examples[name]);
  const ip =
    "2001:db8::" + crypto.randomUUID().slice(0, 8).match(/.{4}/g).join(":");
  const now = Date.now();
  events.forEach((e, i) => {
    e.timestamp = new Date(now - i * 1000).toISOString();
    e.source_ip = ip;
  });
  const failed = events.filter(
    (e) =>
      e.event_type === "login_failed" &&
      now - Date.parse(e.timestamp) <= 300000,
  );
  const ports = new Set(
    events
      .filter(
        (e) => e.destination_port && now - Date.parse(e.timestamp) <= 120000,
      )
      .map((e) => e.destination_port),
  );
  const encoded = events.some(
    (e) =>
      e.event_type === "process_start" &&
      /-encodedcommand/i.test(e.metadata.command_line),
  );
  if (name === "brute_force" && failed.length >= 5)
    alert.evidence.failed_attempts = failed.length;
  else if (name === "port_scan" && ports.size >= 10)
    alert.evidence.distinct_ports = ports.size;
  else if (
    !alert.evidence.observation &&
    (name !== "suspicious_process" || !encoded)
  )
    return new Response(null, { status: 422 });
  alert.description = alert.description.replaceAll(alert.source_ip, ip);
  alert.source_ip = ip;
  alert.created_at = new Date(now).toISOString();
  return Response.json([alert, events], {
    headers: { "Cache-Control": "no-store" },
  });
}
export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path.startsWith("/api/account/"))
      return accounts(request, env.DB, path.slice(13));
    if (path === "/connector.zip")
      return new Response(
        Uint8Array.from(atob(connector), (c) => c.charCodeAt(0)),
        {
          headers: {
            "Content-Type": "application/zip",
            "Content-Disposition":
              "attachment; filename=CyberWatch-Connector.zip",
          },
        },
      );
    if (path === "/api/snapshot") return snapshot(request, env.DB);
    if (path === "/" && ["GET", "HEAD"].includes(request.method))
      return new Response(request.method === "HEAD" ? null : page, {
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
        },
      });
    const name = path.split("/").pop();
    if (
      path === "/api/demo/" + name &&
      Object.hasOwn(examples, name) &&
      request.method === "POST"
    )
      return simulate(name);
    return new Response("Not found", { status: 404 });
  },
};
const empty = (status) =>
  new Response(null, { status, headers: { "Cache-Control": "no-store" } });
async function snapshot(req, db) {
  const token = req.headers.get("X-Backup") || "";
  if (!db) return empty(503);
  if (!/^[a-f0-9]{64}$/.test(token)) return empty(400);
  const id = Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)),
    ),
    (v) => v.toString(16).padStart(2, "0"),
  ).join("");
  const now = Date.now();
  await db
    .prepare(
      "CREATE TABLE IF NOT EXISTS cw_snapshots (id TEXT PRIMARY KEY, expires INTEGER NOT NULL, payload TEXT NOT NULL)",
    )
    .run();
  if (req.method === "GET") {
    const row = await db
      .prepare("SELECT payload FROM cw_snapshots WHERE id=? AND expires>?")
      .bind(id, now)
      .first();
    return row
      ? new Response(row.payload, {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
          },
        })
      : empty(404);
  }
  if (req.method === "DELETE") {
    await db.prepare("DELETE FROM cw_snapshots WHERE id=?").bind(id).run();
    return empty(204);
  }
  if (req.method !== "POST") return empty(405);
  if (!req.body || Number(req.headers.get("Content-Length")) > 900000)
    return empty(413);
  const reader = req.body.getReader(),
    decoder = new TextDecoder();
  let bytes = 0,
    body = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.length;
    if (bytes > 900000) {
      await reader.cancel();
      return empty(413);
    }
    body += decoder.decode(value, { stream: true });
  }
  body += decoder.decode();
  try {
    const rows = JSON.parse(body);
    if (
      !Array.isArray(rows) ||
      !rows.length ||
      rows.length > 103 ||
      rows.some(
        (a) =>
          !Object.hasOwn(examples, a.scenario) ||
          !Array.isArray(a.events) ||
          a.events.length > 10 ||
          !Number.isSafeInteger(a.id),
      )
    )
      return empty(400);
  } catch {
    return empty(400);
  }
  await db.prepare("DELETE FROM cw_snapshots WHERE expires<=?").bind(now).run();
  const result = await db
    .prepare(
      "INSERT OR IGNORE INTO cw_snapshots(id,expires,payload) VALUES(?,?,?)",
    )
    .bind(id, now + 2592000000, body)
    .run();
  return empty(result.meta.changes ? 201 : 409);
}
