"""Relay aggregate reports from a local service or isolated authorized asset feed."""

import argparse
import getpass
import json
import os
import re
import sys
import time
from tempfile import TemporaryDirectory
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

if __package__:
    from .records import ssh_failure
else:
    from records import ssh_failure

SITE = "https://cyberwatch-omer.impressiveoak17.chatgpt.site/api/account/ingest"
LOCAL = "http://127.0.0.1:8765/api/"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def send(url, data=None, headers=None):
    payload = None if data is None else json.dumps(data).encode()
    req = Request(url, payload, {"Content-Type": "application/json", **(headers or {})})
    handlers = [NoRedirect()]
    if url.startswith("http://127.0.0.1:"):
        handlers.append(ProxyHandler({}))
    with build_opener(*handlers).open(req, timeout=12) as res:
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
    return ssh_failure(line)


def website_origin(value):
    host = value.lower().removeprefix("https://").removesuffix("/")
    if (
        not value.lower().startswith("https://")
        or len(host) > 253
        or not re.search(r"\.[a-z]{2,63}$", host)
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")
        )
    ):
        raise argparse.ArgumentTypeError("Use an HTTPS domain without a path or port.")
    return "https://" + host


def host_label(value):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", value):
        raise argparse.ArgumentTypeError("Use a short machine alias.")
    return value.lower()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--file", help="Follow new records in a local JSONL or SSH log")
    p.add_argument("--from-start", action="store_true")
    p.add_argument("--once", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Print totals without publishing")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--computer", type=host_label)
    group.add_argument("--server", type=host_label)
    p.add_argument("--ssh", action="store_true", help="Dedicated server SSH auth log")
    p.add_argument("--check-https", action="store_true", help="Authorized website HEAD and TLS")
    p.add_argument("--email", action="store_true", help="Enable local SMTP notifications")
    group.add_argument("--website", type=website_origin, help="Authorized HTTPS origin for JSONL")
    target = p.add_mutually_exclusive_group()
    target.add_argument("--hosted", action="store_true", help="Publish to CyberWatch over HTTPS")
    target.add_argument("--local-lab", action="store_true", help="Publish to 127.0.0.1:3100 only")
    p.add_argument("--windows", action="store_true", help="Read Windows Security and Defender")
    p.add_argument("--defender", choices=["quick", "full", "review", "remediate"])
    p.add_argument("--auto-block-ip", help="Preapprove ONE public IP for Windows inbound blocking")
    p.add_argument("--access-log", action="store_true", help="Dedicated combined website log")
    p.add_argument("--interval", type=int, choices=[15, 30, 60], default=30)
    p.add_argument(
        "--scan-requests",
        action="store_true",
        help="Offer local approval for quick/full Defender scan requests",
    )
    args = p.parse_args()
    if args.scan_requests and (
        not args.windows or not args.computer or args.dry_run or args.once or args.defender
    ):
        p.error("Scan requests require continuous --windows --computer monitoring.")
    if args.windows or args.defender:
        if __package__:
            from .windows_source import InboundGuard, ScanInbox, WindowsReader, defender
        else:
            from windows_source import InboundGuard, ScanInbox, WindowsReader, defender
        if os.name != "nt":
            p.error("This mode requires Windows.")
        if args.defender:
            if len(sys.argv) != 3:
                p.error("Use Defender actions separately.")
            defender(args.defender)
            return
        if not (args.computer or args.server) or args.file or args.ssh:
            p.error("--windows requires a computer or server without --file or --ssh.")
    if args.auto_block_ip and (not args.windows or args.dry_run):
        p.error("Blocking requires Windows monitoring and explicit local approval.")
    if args.access_log and not (args.website and args.file):
        p.error("--access-log requires --website and --file.")
    if args.ssh and not args.server or args.check_https and not args.website:
        p.error("--ssh requires a server and --check-https requires a website.")
    if args.dry_run and (args.email or args.check_https):
        p.error("Dry run disables HTTPS checks and mail.")
    if args.website or args.computer or args.server:
        if not (args.local_lab or args.hosted or args.dry_run):
            p.error("Select --hosted, --local-lab or --dry-run for offline validation.")
        if __package__:
            from .assets import AssetSource, mail_settings
        else:
            from assets import AssetSource, mail_settings
        direct = args.windows or (args.website and args.check_https and not args.file)
        if (not direct and not args.file) or args.from_start or (args.once and not direct):
            p.error("Asset mode requires --file and only follows new records.")
        asset = args.website or (
            f"computer:{args.computer}" if args.computer else f"server:{args.server}"
        )
        with TemporaryDirectory(prefix="cw-asset-") as directory:
            source = AssetSource(
                asset,
                directory,
                ssh=args.ssh,
                check=args.check_https,
                mail=mail_settings() if args.email else None,
            )
            if args.access_log:
                if __package__:
                    from .http_logs import RequestWindow
                else:
                    from http_logs import RequestWindow
                source.inspector = RequestWindow()
            if args.auto_block_ip:
                guard = InboundGuard(args.auto_block_ip)
                if (
                    input(
                        f"Allow persistent inbound block for {guard.address} on alert? Type YES: "
                    )
                    != "YES"
                ):
                    p.error("Not authorized.")
                source.guard = guard
            if args.scan_requests:
                try:
                    import tkinter

                    _ = tkinter.TkVersion
                except ImportError:
                    p.error("Scan requests require Python with Tk for local approval.")
            relay(
                args,
                p,
                source,
                WindowsReader() if args.windows else None,
                ScanInbox() if args.scan_requests else None,
            )
    elif args.email:
        p.error("Select an asset for email alerts.")
    else:
        relay(args, p)


def scan_reply(endpoint, code, asset, job):
    def respond(action):
        return send(
            endpoint.rsplit("/", 1)[0] + "/scan-response",
            {"asset": asset, "kind": job["kind"], "id": job["id"], "action": action},
            {"X-CW-Token": code},
        )

    return respond


def relay(args, p, source=None, reader=None, inbox=None):
    endpoint = "http://127.0.0.1:3100/api/account/ingest" if args.local_lab else SITE
    key = os.environ.get("CYBERWATCH_API_KEY", "")
    if not source and args.file and not key:
        p.error("Set CYBERWATCH_API_KEY for local ingestion.")
    if not source and send(LOCAL + "health").get("service") != "cyberwatch":
        p.error("Expected the local CyberWatch service.")
    if not source and not args.dry_run and send(LOCAL + "demo/status").get("enabled") is not False:
        p.error("Disable demo mode and use a dedicated production database before publishing.")
    code = "" if args.dry_run else getpass.getpass("Private pairing key: ").strip()
    if not args.dry_run and not re.fullmatch("[a-f0-9]{64}", code):
        p.error("Invalid pairing key.")
    f = open(args.file, encoding="utf-8", errors="replace") if args.file else None
    try:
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
                        if source:
                            source.accept(line)
                        else:
                            send(LOCAL + "events", event(line), {"X-API-Key": key})
                    except ValueError:
                        skipped += 1
                    except HTTPError as err:
                        if err.code != 422:
                            raise
                        skipped += 1
            if reader:
                state, misses = reader.poll(source)
                skipped += misses
            report = (
                source.report(skipped) if source else counters(send(LOCAL + "dashboard/summary"))
            )
            if reader:
                if inbox:
                    state["requests"] = True
                report.update(source="windows", windows=state)
            elif source and source.inspector:
                report.update(source="access", traffic=source.inspector.counts)
            elif source and not args.file:
                report.update(source="https")
            print(report, "Skipped lines:", skipped, flush=True)
            if not args.dry_run:
                try:
                    response = send(endpoint, report, {"X-CW-Token": code})
                    if inbox and response.get("scan"):
                        job = response["scan"]
                        inbox.offer(
                            job, source.asset, scan_reply(endpoint, code, source.asset, job)
                        )
                    if source:
                        source.flush_mail()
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
            time.sleep(args.interval)
    finally:
        if f:
            f.close()


if __name__ == "__main__":
    main()
