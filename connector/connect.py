"""Publish only aggregate counters from a local CyberWatch FastAPI service."""

import argparse
import getpass
import ipaddress
import json
import os
import re
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

SITE = "https://cyberwatch-omer.impressiveoak17.chatgpt.site/api/account/ingest"
LOCAL = "http://127.0.0.1:8765/api/"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(url, data=None, headers=None):
    payload = None if data is None else json.dumps(data).encode()
    req = Request(url, payload, {"Content-Type": "application/json", **(headers or {})})
    with build_opener(NoRedirect()).open(req, timeout=12) as res:
        return json.loads(res.read() or b"{}")


def counters(summary):
    out = {
        k: int(summary[k])
        for k in ("total_events", "open_alerts", "critical_alerts", "unique_sources")
    }
    for k in ("login_failed", "network_connection", "process_start", "firewall_block"):
        out[k] = int(summary["events_by_type"].get(k, 0))
    return out


def event(line):
    if line.strip().startswith("{"):
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError()
        return obj
    match = re.search(
        r"sshd(?:-session)?(?:\[\d+\])?: Failed password .*? from ([0-9a-fA-F:.]+) port ", line
    )
    if match:
        return {"event_type": "login_failed", "source_ip": str(ipaddress.ip_address(match[1]))}
    raise ValueError()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--file", help="Follow new records in a local JSONL or SSH log")
    p.add_argument("--from-start", action="store_true")
    p.add_argument("--once", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Print totals without publishing")
    args = p.parse_args()
    key = os.environ.get("CYBERWATCH_API_KEY", "")
    if args.file and not key:
        p.error("Set CYBERWATCH_API_KEY for local ingestion.")
    if send(LOCAL + "health").get("service") != "cyberwatch":
        p.error("Expected the local CyberWatch service.")
    code = "" if args.dry_run else getpass.getpass("Private pairing key: ").strip()
    if not args.dry_run and not re.fullmatch("[a-f0-9]{64}", code):
        p.error("Invalid pairing key.")
    f = open(args.file, encoding="utf-8", errors="replace") if args.file else None
    if f and not args.from_start:
        f.seek(0, 2)
    skipped = 0
    while True:
        if f:
            if not os.path.samestat(os.stat(args.file), os.fstat(f.fileno())):
                f.close()
                f = open(args.file, encoding="utf-8", errors="replace")
            if os.fstat(f.fileno()).st_size < f.tell():
                f.seek(0)
            while True:
                pos = f.tell()
                line = f.readline()
                if not line:
                    break
                if not args.once and not line.endswith("\n"):
                    f.seek(pos)
                    break
                try:
                    send(LOCAL + "events", event(line), {"X-API-Key": key})
                except ValueError:
                    skipped += 1
                except HTTPError as err:
                    if err.code != 422:
                        raise
                    skipped += 1
        report = counters(send(LOCAL + "dashboard/summary"))
        print(report, "Skipped lines:", skipped, flush=True)
        if not args.dry_run:
            try:
                send(SITE, report, {"X-CW-Token": code})
            except HTTPError as err:
                if err.code < 500 or args.once:
                    raise
                print("Remote service unavailable. Retrying next cycle.")
            except URLError:
                if args.once:
                    raise
                print("Check Internet access. Retrying next cycle.")
        if args.once:
            break
        time.sleep(30)


if __name__ == "__main__":
    main()
