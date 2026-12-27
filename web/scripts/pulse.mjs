import { cpus, freemem, totalmem, platform } from "node:os";
import { statfs, readFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { setTimeout as delay } from "node:timers/promises";
const files = process.argv.slice(2);
if (files.length > 16) throw Error("Pass at most 16 trusted text logs");
const counter = fileURLToPath(
  new URL(
    "../../PulseLog/count" + (platform() === "win32" ? ".exe" : ""),
    import.meta.url,
  ),
);
function ticks() {
  const times = cpus().map((c) => c.times);
  return [
    times.reduce((n, t) => n + Object.values(t).reduce((a, b) => a + b, 0), 0),
    times.reduce((n, t) => n + t.idle, 0),
  ];
}
let previous = ticks(),
  lastLog = 0,
  logs = [],
  issue = false,
  cache;
async function collect() {
  await delay(300);
  const [total, idle] = ticks();
  const elapsed = total - previous[0],
    rest = idle - previous[1];
  previous = [total, idle];
  if (elapsed <= 0 || rest < 0 || rest > elapsed) throw Error("Counter reset");
  const disk = await statfs(process.cwd());
  let available = freemem();
  if (platform() === "linux") {
    const value = (await readFile("/proc/meminfo", "utf8")).match(
      /MemAvailable:\s+(\d+)/,
    );
    if (value) available = Number(value[1]) * 1024;
  }
  if (files.length && Date.now() - lastLog > 15000) {
    try {
      const result = await promisify(execFile)(counter, files, {
        timeout: 5000,
        windowsHide: true,
      });
      logs = JSON.parse(result.stdout);
      issue = false;
    } catch {
      logs = [];
      issue = true;
    }
    lastLog = Date.now();
  }
  return {
    at: Date.now(),
    values: [
      rest / elapsed,
      available / totalmem(),
      disk.bavail / disk.blocks,
    ].map((r) => Math.max(0, Math.min(100, Math.round(100 * (1 - r))))),
    logs,
    issue,
  };
}
export async function pulse(req, res, base) {
  res.setHeader("Cache-Control", "no-store");
  if (
    req.method !== "GET" ||
    req.headers["x-cw-local"] !== "1" ||
    (req.headers.origin && req.headers.origin !== base)
  ) {
    res.writeHead(403).end();
    return;
  }
  if (!cache) {
    cache = collect();
    setTimeout(() => {
      cache = undefined;
    }, 1800);
  }
  const result = await cache;
  res
    .writeHead(200, { "Content-Type": "application/json" })
    .end(JSON.stringify(result));
}
