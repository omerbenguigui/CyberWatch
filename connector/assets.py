"""Per-asset input adapters for the existing CyberWatch detection engine."""

import ipaddress
import json
import os
import smtplib
import socket
import ssl
import time
from datetime import UTC, datetime
from email.message import EmailMessage
from http.client import HTTPException, HTTPResponse
from pathlib import Path

from app.database import Database
from app.detection import WAF_CATEGORIES, DetectionEngine
from app.models import LogEventCreate

if __package__:
    from .records import ssh_failure
else:
    from records import ssh_failure

BASE = ("login_success", "login_failed", "firewall_block")
HOST = ("process_start", "network_connection")


def probe(origin):
    """One HEAD on the explicitly selected public HTTPS origin. Never follow redirects."""
    host = origin.removeprefix("https://")
    start = time.monotonic()
    try:
        addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        if not addresses or any(
            not ipaddress.ip_address(a[4][0]).is_global
            or ipaddress.ip_address(a[4][0]).is_multicast
            for a in addresses
        ):
            return {"status": "blocked"}
        family, kind, proto, _, address = addresses[0]
        with socket.socket(family, kind, proto) as raw:
            raw.settimeout(6)
            raw.connect(address)
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as sock:
                expiry = ssl.cert_time_to_seconds(sock.getpeercert()["notAfter"])
                sock.sendall(
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                )
                with HTTPResponse(sock) as response:
                    response.begin()
                    return {
                        "status": "response",
                        "http": response.status,
                        "ms": round((time.monotonic() - start) * 1000),
                        "expires": int(expiry * 1000),
                    }
    except ssl.SSLCertVerificationError:
        return {"status": "certificate_error"}
    except (OSError, HTTPException):
        return {"status": "unreachable"}


def mail_settings():
    values = [os.getenv("CW_SMTP_" + k, "") for k in ("HOST", "USER", "PASSWORD", "FROM", "TO")]
    if not all(values) or any("\r" in x or "\n" in x for x in values):
        raise ValueError("Provide SMTP host, user, password, sender and recipient locally.")
    return values


def notify(settings, asset, reasons):
    host, user, password, sender, recipient = settings
    message = EmailMessage()
    message["Subject"] = "CyberWatch monitoring alert"
    message["From"], message["To"] = sender, recipient
    message.set_content(asset + "\n" + "\n".join(sorted(reasons)))
    with smtplib.SMTP_SSL(host, 465, timeout=10, context=ssl.create_default_context()) as smtp:
        smtp.login(user, password)
        smtp.send_message(message)


class AssetSource:
    def __init__(self, asset, directory, *, ssh=False, check=False, mail=None):
        self.asset = asset
        self.website = asset.startswith("https://")
        self.ssh = ssh
        self.check = check
        self.mail = mail
        self.pending = set()
        self.guard = None
        self.inspector = None
        self.last_sent = None
        self.problem = None
        self.db = Database(Path(directory) / "events.db")
        self.detector = DetectionEngine(self.db)
        self.started = int(time.time() * 1000)
        self.last_event = None
        self.types = ("login_failed",) if ssh else BASE if self.website else BASE + HOST
        self.attacks = dict.fromkeys(WAF_CATEGORIES, 0)

    def parse(self, line):
        if self.ssh:
            return LogEventCreate(**ssh_failure(line))
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("asset") != self.asset:
            raise ValueError("Wrong asset")
        kind = row.get("event_type")
        fields = {"asset", "timestamp", "event_type", "source_ip"}
        extra = {}
        if kind == "process_start":
            fields.add("message")
            if not isinstance(row.get("message"), str) or not row["message"].strip():
                raise ValueError("Missing process details")
            extra["message"] = row["message"]
        if kind == "network_connection":
            fields.add("destination_port")
            if type(row.get("destination_port")) is not int:
                raise ValueError("Missing destination port")
            extra["destination_port"] = row["destination_port"]
        if self.website and kind == "firewall_block" and "waf" in row:
            fields.add("waf")
            if not isinstance(row["waf"], str) or row["waf"] not in WAF_CATEGORIES:
                raise ValueError("Unknown WAF category")
            extra["metadata"] = {"waf": row["waf"]}
        if (
            kind not in self.types
            or set(row) != fields
            or not isinstance(row["source_ip"], str)
            or not isinstance(row["timestamp"], str)
        ):
            raise ValueError("Unexpected security event")
        stamp = datetime.fromisoformat(row["timestamp"])
        if stamp.tzinfo is None or not -30 <= (datetime.now(UTC) - stamp).total_seconds() <= 300:
            raise ValueError("Expected a recent timezone-aware timestamp")
        return LogEventCreate(
            event_type=kind,
            timestamp=stamp,
            source_ip=str(ipaddress.ip_address(row["source_ip"])),
            **extra,
        )

    def accept(self, line):
        if self.inspector:
            signals = self.inspector.accept(line)
            if self.mail:
                self.pending.update(signals)
            return
        self.ingest(self.parse(line))

    def ingest(self, payload):
        alerts = self.detector.evaluate(self.db.insert_event(payload))
        if self.guard:
            for alert in alerts:
                self.guard.consider(alert)
        if self.mail:
            self.pending.update(alert.title for alert in alerts)
        if "waf" in payload.metadata:
            self.attacks[payload.metadata["waf"]] += 1
        self.last_event = max(self.last_event or 0, int(payload.timestamp.timestamp() * 1000))

    def report(self, skipped):
        summary = self.db.dashboard_summary()
        health = probe(self.asset) if self.check else None
        if self.mail:
            problem = None
            if health and (health["status"] != "response" or health["http"] >= 500):
                problem = "Check HTTPS availability and certificate"
            elif health and health["expires"] < (time.time() + 14 * 86400) * 1000:
                problem = "TLS certificate expires within 14 days"
            if problem and problem != self.problem:
                self.pending.add(problem)
            self.problem = problem
        return {
            "asset": self.asset,
            "source": "ssh" if self.ssh else "jsonl",
            "started": self.started,
            "last_event": self.last_event,
            "skipped": skipped,
            "health": health,
            "email": bool(self.mail),
            **{k: summary[k] for k in ("total_events", "unique_sources", "open_alerts")},
            **{k: summary["events_by_type"].get(k, 0) for k in self.types},
            **(self.attacks if self.website else {}),
        }

    def flush_mail(self):
        if not self.pending or (
            self.last_sent is not None and time.monotonic() - self.last_sent < 600
        ):
            return
        self.last_sent = time.monotonic()
        try:
            notify(self.mail, self.asset, self.pending)
            self.pending.clear()
        except (OSError, ValueError):
            print("Mail delivery failed. Check local SMTP settings.")
