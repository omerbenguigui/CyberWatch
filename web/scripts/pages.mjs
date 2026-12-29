// Build the practice lab without running a server. Account data stays on its original origin.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
const read = name => readFileSync("worker/" + name, "utf8");
function replace(source, marker, value) {
  if (marker instanceof RegExp ? !marker.test(source) : !source.includes(marker)) throw Error("Missing build marker: " + marker);
  return source.replace(marker, () => value);
}
const server = read("server.js");
const simulate = server.slice(0, server.indexOf("export default"));
const evidence = JSON.stringify(JSON.parse(read("investigations/evidence.json"))).replaceAll("<","\\u003c");
const cases = replace(read("cases.js"), "/* EVIDENCE */ []", evidence);
const pulse = replace(read("pulse.js"), 'globalThis.location?.hostname === "127.0.0.1"', 'false');
const lab = replace(read("lab.js"), /  cloudPanel\(\);[\s\S]*?\n}\n(?=\$\("#drawer"\))/, "};\n");
const code = replace(read("client.js"), 'fetch("/api/demo/" + name, { method: "POST" })', 'simulate(name)');
const guest = `
const username = "";
function launch() { return start(); }
const service = "https://cyberwatch-omer.impressiveoak17.chatgpt.site/";
$("#account").onclick = () => window.open(service, "_blank", "noopener,noreferrer");
`;
const js = replace(code,"/* LAB */",[simulate,lab,guest,cases,pulse].join("\n"));
let html = replace(read("template.html"), "/* EXTRA */", read("extra.css"));
html = replace(html,'<button class="secondary-button" id="monitor">Live monitoring</button>', '<a href="../" style="color:var(--cyan)">Portfolio</a>');
html = replace(html,'id="account">Sign in', 'id="account">Accounts &amp; live monitoring ↗');
html = replace(html,"Security Operations Center","Practice lab · saved in this browser");
html = replace(html,"/* CODE */",js);
mkdirSync("dist/lab",{recursive:true});
writeFileSync("dist/lab/index.html", html);
