import {pulse} from "./pulse.mjs";
import { createServer } from "node:http";
import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import app from "../dist/server/index.js";
mkdirSync(".data", { recursive: true });
const db = new DatabaseSync(
  process.env.CW_TEST_DB === "memory" ? ":memory:" : ".data/lab.db",
);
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
const port = Number(process.env.PORT || 3100);
const base = "http://127.0.0.1:" + port;
createServer(async (req, res) => {
  try {
    if (req.headers.host !== new URL(base).host) {
      res.writeHead(400).end();
      return;
    }
    if (req.url === "/api/local-pulse") return await pulse(req,res,base);
    const body = ["GET", "HEAD"].includes(req.method) ? undefined : req;
    const response = await app.fetch(
      new Request(base + req.url, {
        method: req.method,
        headers: req.headers,
        body,
        duplex: "half",
      }),
      { DB },
    );
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    res.writeHead(500).end("Request failed");
  }
}).listen(port, "127.0.0.1", () => console.log(base));
