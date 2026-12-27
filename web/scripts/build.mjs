import {
  readFileSync as read,
  writeFileSync,
  mkdirSync,
  mkdtempSync,
  cpSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
const get = (f) => read("worker/" + f, "utf8");
const evidence = JSON.stringify(JSON.parse(get("investigations/evidence.json"))).replaceAll("<", "\\u003c");
const investigationCode = get("cases.js").replace("/* EVIDENCE */ []", () => evidence);
const html = get("template.html")
  .replace("/* EXTRA */", () => get("extra.css"))
  .replace("/* CODE */", () =>
    get("client.js").replace(
      "/* LAB */",
      () => get("lab.js") + "\n" + get("profile.js") + "\n" + investigationCode + get('pulse.js'),
    ),
  );
const dir = mkdtempSync(join(tmpdir(), "cyberwatch-"));
try {
  const files = ["windows_source.py", "http_logs.py", "assets.py", "records.py", "connect.py", "README.md", "requirements.txt"];
  for (const f of files)
    cpSync("../connector/" + f, join(dir, f));
  cpSync("../LICENSE", join(dir, "LICENSE"));
  for (const f of [
    "__init__.py",
    "config.py",
    "database.py",
    "detection.py",
    "main.py",
    "models.py",
    "simulation.py",
    "static/favicon.svg",
    "static/index.html",
    "static/styles.css",
    "static/app.js",
  ])
    cpSync("../app/" + f, join(dir, "app", f));
  const zip = process.platform === "win32" ? execFileSync("python", ["-c", "import shutil,sys,pathlib,tempfile; d=tempfile.TemporaryDirectory(); p=shutil.make_archive(d.name+'/connector','zip','.');sys.stdout.buffer.write(pathlib.Path(p).read_bytes())"], {cwd:dir}).toString("base64") : execFileSync(
    "zip",
    [
      "-q",
      "-r",
      "-",
      ...files,
      "app",
      "LICENSE",
    ],
    { cwd: dir },
  ).toString("base64");
  mkdirSync("dist/server", { recursive: true });
  writeFileSync(
    "dist/server/index.js",
    'const connector="' +
      zip +
      '";\nconst page=' +
      JSON.stringify(html) +
      ";\n" +
      get("server.js") +
      "\n" +
      get("trends.js") + "\n" + get("accounts.js"),
  );
} finally {
  rmSync(dir, { recursive: true, force: true });
}
