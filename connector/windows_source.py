"""Local Windows audit reader. Only fixed PowerShell programs are accepted."""

import json
import os
import re
import subprocess  # nosec B404
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from app.models import LogEventCreate

READ = r"""
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$state = @{audit="unavailable"; protection="unknown"; threats=$null; scan=$null}
try {
  $mp = Get-MpComputerStatus
  $state.protection = if ($mp.RealTimeProtectionEnabled) {"active"} else {"inactive"}
  $last = @($mp.FullScanEndTime,$mp.QuickScanEndTime) |
    Where-Object {$_ -and $_.Year -gt 2000} |
    Sort-Object -Descending | Select-Object -First 1
  if ($last) {$state.scan = ([DateTimeOffset]$last).ToUnixTimeMilliseconds()}
  $state.threats = @(Get-MpThreat | Where-Object {$_.IsActive}).Count
} catch {}
$rows = @()
$cursor = [long]$env:CW_AUDIT_CURSOR
try {
  $tip = [long](Get-WinEvent -LogName Security -MaxEvents 1).RecordId
  if ($cursor -lt 0 -or $cursor -gt $tip) { $cursor = $tip }
  $q = "*[System[(EventID=4624 or EventID=4625 or EventID=4688 or EventID=5156 " +
       "or EventID=5157) and EventRecordID > $cursor and EventRecordID <= $tip]]"
  if ($tip -gt $cursor) {
    try {
      $events = @(Get-WinEvent -LogName Security -FilterXPath $q -MaxEvents 501)
    } catch {
      if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {throw}
      $events = @()
    }
    if ($events.Count -gt 500) {$state.audit = "partial"}
    foreach ($e in ($events | Select-Object -First 500 | Sort-Object RecordId)) {
      $x = [xml]$e.ToXml()
      $v = @{}
      foreach ($node in $x.Event.EventData.Data) {$v[$node.Name] = $node.InnerText}
      $rows += @{id=$e.Id; at=$e.TimeCreated.ToUniversalTime().ToString("o");
        ip=$v.IpAddress; src=$v.SourceAddress; port=$v.DestPort; cmd=$v.CommandLine;
        image=$v.NewProcessName; direction=$v.Direction; dest=$v.DestAddress}
    }
  }
  if ($state.audit -ne "partial") {$state.audit = "reading"}
  $cursor = $tip
} catch {$state.audit="unavailable"; $rows=@()}
@{state=$state; rows=$rows; cursor=$cursor} | ConvertTo-Json -Depth 4 -Compress
"""
ACTIONS = {
    "quick": "Start-MpScan -ScanType QuickScan",
    "full": "Start-MpScan -ScanType FullScan",
    "review": "Start-Process 'windowsdefender://threat/'",
    "remediate": "Remove-MpThreat",
}


def powershell(program, cursor=-1, timeout=30):
    if os.name != "nt":
        raise SystemExit("Windows Security mode requires Windows and Windows PowerShell.")
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        return subprocess.run(  # nosec B603
            [str(exe), "-NoProfile", "-NonInteractive", "-Command", program],
            env={**os.environ, "CW_AUDIT_CURSOR": str(int(cursor))},
            capture_output=True,
            check=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise SystemExit("Windows command failed. Check permissions and Windows Security.") from exc


def defender(action):
    if action != "review":
        warning = (
            "Defender will remediate ALL active threats. Files may be quarantined or removed."
            if action == "remediate"
            else "Defender may automatically quarantine files according to local policy."
        )
        if input(f"{warning} Type {action} to continue: ") != action:
            return
    powershell("$ErrorActionPreference='Stop'; " + ACTIONS[action], timeout=None)
    print("Check Windows Security for the result and protection history.")


def windows_event(row):
    import ipaddress

    kind = {
        4624: "login_success",
        4625: "login_failed",
        4688: "process_start",
        5156: "network_connection",
        5157: "firewall_block",
    }.get(row.get("id"))
    if not kind:
        raise ValueError("Unsupported event")
    stamp = datetime.fromisoformat(row["at"])
    if stamp.tzinfo is None or not -30 <= (datetime.now(UTC) - stamp).total_seconds() <= 300:
        raise ValueError("Stale event")
    ip = row.get("ip")
    extra = {}
    if kind == "process_start":
        extra["message"] = str(row.get("cmd") or row.get("image") or "")[:1000]
    if kind in ("network_connection", "firewall_block"):
        # Do not attribute outbound activity to a remote port scanner.
        if row.get("direction") != "%%14592":
            return None
        ip = row.get("src")
        if kind == "network_connection":
            extra["destination_port"] = int(row.get("port") or 0)
    if ip in (None, "", "-"):
        ip = "127.0.0.1"
    return LogEventCreate(
        event_type=kind, timestamp=stamp, source_ip=str(ipaddress.ip_address(ip)), **extra
    )


class WindowsReader:
    def __init__(self):
        self.cursor = -1

    def poll(self, source):
        packet = json.loads(powershell(READ, self.cursor))
        self.cursor = packet["cursor"]
        state = packet["state"]
        skipped = int(state["audit"] == "partial")
        for row in packet["rows"]:
            try:
                event = windows_event(row)
                if event:
                    source.ingest(event)
            except (ValueError, KeyError, TypeError):
                skipped += 1
        return state, skipped


def approved_address(value):
    import ipaddress

    ip = ipaddress.ip_address(value)
    if not ip.is_global or ip.is_multicast or "%" in value:
        raise ValueError("Use one public unicast address")
    return str(ip)


class InboundGuard:
    """Local-only policy restricted to a preapproved remote address."""

    def __init__(self, address):
        self.address = approved_address(address)
        self.blocked = False

    def consider(self, alert):
        if (
            self.blocked
            or alert.source_ip != self.address
            or alert.rule_id not in ("CW-AUTH-001", "CW-NET-001")
        ):
            return
        # Only a canonical IP literal selected on the local command line enters the rule.
        powershell(
            "$ErrorActionPreference='Stop'; New-NetFirewallRule "
            f"-DisplayName 'CyberWatch inbound {self.address}' "
            f"-Direction Inbound -RemoteAddress '{self.address}' -Action Block"
        )
        self.blocked = True
        print("Persistent rule created. Review CyberWatch inbound in Windows Firewall.")


def local_consent(requester, asset, kind, expires):
    """A visible, time-limited prompt on the interactive Windows desktop."""
    import tkinter as tk

    accepted = False
    window = tk.Tk()
    window.title("CyberWatch · Defender request")
    window.resizable(False, False)
    tk.Label(
        window, text=f"Account {requester} requests a {kind} scan on {asset}.", padx=20, pady=14
    ).pack()
    tk.Label(
        window,
        text="Approve only if you recognize this request.\n"
        "Defender policy may quarantine files. Scan status is shared.",
    ).pack()

    def approve():
        nonlocal accepted
        accepted = True
        window.destroy()

    tk.Button(window, text="Decline", command=window.destroy).pack(side="left", padx=20, pady=20)
    tk.Button(window, text=f"Approve {kind} scan", command=approve).pack(
        side="right", padx=20, pady=20
    )
    window.after(max(1, min(300000, expires - int(time.time() * 1000))), window.destroy)
    window.mainloop()
    return accepted


def approved_scan(kind):
    # No data from the network is inserted into a PowerShell program.
    if kind not in ("quick", "full"):
        raise ValueError("Unsupported scan")
    field = "QuickScanEndTime" if kind == "quick" else "FullScanEndTime"
    script = (
        "$ErrorActionPreference='Stop'; $before=(Get-MpComputerStatus)."
        + field
        + "; $issued=Get-Date; "
        + ACTIONS[kind]
        + "; $after=(Get-MpComputerStatus)."
        + field
        + "; if ($after -and $after -gt $before -and $after -ge $issued) { 'completed' }"
    )
    try:
        result = powershell(script, timeout=86400)
    except SystemExit:
        return "failed"
    return "completed" if result.strip() == "completed" else "unconfirmed"


def handle_request(job, asset, respond):
    kind = job["kind"]
    if kind not in ("quick", "full") or time.time() * 1000 >= job["expires"]:
        return
    if not local_consent(job["requester"], asset, kind, job["expires"]):
        respond("declined")
        return
    if time.time() * 1000 >= job["expires"]:
        return
    # Require an atomic, fresh approval from the service before invoking Defender.
    ack = respond("approved")
    if not (
        ack.get("id") == job["id"]
        and ack.get("state") == "approved"
        and ack.get("kind") == kind
        and time.time() * 1000 < job["expires"]
    ):
        return
    outcome = approved_scan(kind)
    print("Defender scan:", outcome, "Review Windows Security for details.", flush=True)
    respond(outcome)


class ScanInbox:
    def __init__(self):
        self.thread = None
        self.last_id = None

    def offer(self, job, asset, respond):
        if not isinstance(job, dict) or not asset.startswith("computer:"):
            return
        if not (
            job.get("kind") in ("quick", "full")
            and job.get("state") == "pending"
            and isinstance(job.get("requester"), str)
            and re.fullmatch(r"[a-z0-9_-]{3,32}", job["requester"])
            and isinstance(job.get("id"), str)
            and re.fullmatch("[a-f0-9]{64}", job["id"])
            and type(job.get("expires")) is int
        ):
            return
        if self.last_id == job["id"] or (self.thread and self.thread.is_alive()):
            return
        self.last_id = job["id"]

        def process():
            try:
                handle_request(job, asset, respond)
            except Exception:
                print(
                    "Request unavailable. Check approval window, expiry and connection.", flush=True
                )

        self.thread = threading.Thread(target=process, daemon=True)
        self.thread.start()
