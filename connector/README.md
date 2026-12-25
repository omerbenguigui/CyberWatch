# CyberWatch private connector

## Asset monitoring

For the **published lab**, use --hosted with the pairing key from
https://cyberwatch-omer.impressiveoak17.chatgpt.site on the authorized source system.
The connector sends aggregate reports over HTTPS to this fixed address. It never follows
redirects. Use --local-lab instead for a separate local account on 127.0.0.1:3100. Never expose the loopback service over a public interface.
Use Python 3.11+ with the dependencies from requirements.txt. From the repository root,
substitute `python -m connector.connect` for `python connect.py` in the examples.

1. In the matching lab, sign in and open **Live monitoring**. Choose **Connect your website**,
   **Connect Computer** or **Connect Server**. Use an HTTPS origin without paths or ports,
   or a short non-sensitive alias. Confirm you have permission for the asset and log.
2. When ready for actual use, register it and enter its one-time displayed key only at the
   matching connector's hidden prompt. Each key permits uploads for one account and asset.
   Only its hash is stored. Replacing it clears the report. Removing the asset revokes it.
   Registration does not verify domain ownership. Protect the input file and key. A key
   holder can submit inaccurate data. Never pair a test feed or shared demo database.
3. Choose one command. Replace paths and identifiers with authorized values. No probes
   or email are enabled by default. Use **--dry-run instead of --hosted or --local-lab** for offline
   validation without a key, uploads, HTTPS requests or notifications.

```sh
python connect.py --website https://shop.example --file security.jsonl --hosted
python connect.py --computer laptop --file workstation.jsonl --hosted
python connect.py --server app01 --file server.jsonl --hosted
python connect.py --server app01 --file /var/log/auth.log --ssh --hosted
```

Use one running connector per asset. Up to ten assets share an account. Select an
asset in **Show** to filter the dashboard. The last report becomes stale after 90
seconds. A connected but quiet log cannot establish that an asset is safe or online.
Counters cover only records received since the current process started. The connector
uses the existing SQLite repository and DetectionEngine in a private temporary directory.
Events may contain sensitive process details. Secure the temporary volume and the host.
Normal exit removes the temporary database. The account keeps daily summaries and the latest aggregate
report, including asset label, source type, counts, timestamps, optional health and mail
status. The automated feed excludes SMTP credentials, IP addresses and raw security logs.

### Connect a Windows PC

Select **Connect Computer**, then **Windows Security + Defender**. Use an alias such
as `omer-pc`. Download a fresh connector ZIP and extract it into a trusted folder.
In a terminal in that folder use an existing Python 3.11+ environment with the
requirements installed, or prepare one with the following commands.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe connect.py --computer omer-pc --windows --dry-run --once
.\.venv\Scripts\python.exe connect.py --computer omer-pc --windows --hosted
```

Use the exact alias registered on the site. The first run checks access locally.
Only the hosted command requests your pairing key. Leave the window open, or stop
with Ctrl+C. The command shown on the site assumes the dependencies are available to
your default Python. You can use the virtual environment executable instead.

The connector reads **new** Windows Security events 4624/4625 (sign-ins),
4688 (process creation), 5156/5157 (inbound allowed/blocked connections).
Reading requires permission and the relevant audit policies. Command lines are
only available when Windows logs them. It does not change audit policy.
Local sign-ins without a remote IP share the loopback label. At most 500 recent
records per cycle are read. Overflow marks coverage partial. A quiet feed cannot
establish safety. Use --interval 15, 30 (default) or 60 seconds between cycles.

Use a separate local terminal to run `py connect.py --defender review` to open
Windows Security. The actions `--defender quick` and `--defender full` request
Defender scans after local confirmation. Defender policy controls exclusions and
quarantine. Review findings before using `--defender remediate`, which instructs
Defender to act on **all** active threats after a second explicit local confirmation.
Administrator rights may be required. Defender must be available on the host.
Always check Windows Security for findings. The site cannot issue removal commands.

#### Optional family scan requests

Use a fresh connector download on each consenting person's Windows PC. Keep pairing
keys separate. For an interactive desktop with Python and Tk, enable prompts locally
by adding `--scan-requests` to the normal monitoring command, for example

```powershell
.\.venv\Scripts\python.exe connect.py --computer omer-pc --windows --hosted --scan-requests
```

In Live monitoring, the paired account can request a quick or full Defender scan
after a current report. The person at the PC sees the requesting account, PC alias
and scan type. Only approve if you recognize all three. The request expires after
five minutes. The requester can cancel before approval. Closing the prompt declines.
A cancelled prompt may remain visible until timeout, but the server will reject it.
Local Defender policy can quarantine files. No automatic approval, remote shell,
screen access, file browsing or remote removal is provided.

The dashboard shows the latest request state. Completion requires a new Defender
scan end time. Concurrent scans can affect attribution. Connectivity loss can leave
the final state unconfirmed. Check the local Protection history for the actual result.
Restart without the flag to disable future requests. Closing the connector cannot
undo an already approved scan. Windows integration still needs on-device validation.

Blocking is off by default. Only an administrator with console recovery access should
use --auto-block-ip with one preapproved public address and --windows. After local
confirmation the connector creates a persistent inbound Windows Firewall rule only
if that address triggers a repeated sign-in failure or port scan alert. Shared IPs can
cause collateral blocking. Never select trusted infrastructure or your management address.
To undo, disable or remove the matching “CyberWatch inbound” entry in Windows Defender
Firewall with Advanced Security. Closing the connector does not remove firewall rules.

### Website sources without a custom exporter

Use --website with --check-https and --hosted for public availability and TLS alone.
Internal events require a separate data source. For one site's dedicated Apache or
NGINX combined access log use --access-log --file access.log instead, optionally with
--check-https. New request targets are inspected locally for basic SQL-like and script-like
patterns. Only the first 8192 characters of the request target are examined. No request
bodies, cookies or raw URLs are uploaded. Feed chronological records with standard English
month abbreviations and the real client IP in the first field. A burst requires 600 requests
from 30 distinct addresses within 60 seconds. This heuristic is not proof of a DDoS attack.
Proxies, caching, low-volume attacks and normal busy periods can affect results.

### Optional encrypted backup

Live monitoring can back up a single user-selected log file up to 512 KiB per account.
Only upload files you are authorized to store. The browser encrypts with AES-GCM and
a separate passphrase derived using PBKDF2-SHA256 with a random salt. Keep this phrase
outside the site. It cannot be recovered. The encrypted file stays until overwritten or
deleted, independently of the 90-day summaries and asset removal. The connector does
not automatically upload raw event records. Treat downloaded decrypted files as sensitive.

### JSONL source contract

Supply a dedicated, trusted UTF-8 log. The connector follows new complete lines from
the end, approximately every 30 seconds. The exporter must write one JSON object per
line. Required fields are `asset` (exact lowercase label shown in the dashboard),
`timestamp` (ISO 8601 with timezone, up to five minutes old or 30 seconds ahead),
`source_ip` (IP literal) and `event_type`. Other fields are rejected except as below.
Configure the exporter to map authentic audit events and exclude simulations.
For direct sources, select the matching mode above.

| Source | Accepted records |
| --- | --- |
| All JSONL | `login_success`, `login_failed`, `firewall_block` |
| Website, e.g. `https://shop.example` | A firewall block can include `waf` set to `sqli`, `xss` or `ddos` by the upstream firewall. These produce separate alerts with the engine's cooldown. No raw request inspection or proof of compromise. |
| Computer or server, e.g. `computer:laptop`, `server:app01` | `process_start` requires `message` with process details. `network_connection` requires integer `destination_port`. |
| Server with `--ssh` | Dedicated OpenSSH failed-password lines only, at receipt time. This replaces JSONL. The operator must bind the correct host file. |

### Optional website health and mail

- **--check-https** requires express authorization for the website. Each cycle the
  connector checks public DNS results, connects to one resolved address, verifies
  TLS and issues a single HEAD request to the root without following redirects.
  The dashboard shows the latest status, elapsed time through response headers and
  certificate expiry when available. A rejected HEAD can be a server policy.
  This is a point-in-time check from the connector, not an uptime percentage.
- **--email** requires an authorized local SMTP account over verified TLS on port 465.
  The connector reads CW_SMTP_HOST, CW_SMTP_USER, CW_SMTP_PASSWORD, CW_SMTP_FROM and
  CW_SMTP_TO from its environment. Keep them out of the repository. No email is sent
  without explicit opt-in. After successful report upload it can send the asset label
  and rule titles for new alerts, HTTPS failures, server errors or certificates within
  14 days of expiry. Messages are grouped at most once per ten minutes per process.
  Pending notifications are in memory. A stopped or disconnected connector cannot notify
  you of its own outage. Delivery is not tracked.

### History and baseline

In **Live monitoring**, select one asset or all assets, then 7, 30 or 90 days.
Expand **Daily history** and a UTC date to see observed counts, time covered,
check outcomes and short investigation steps. The range only changes the chart.
The practice history and the general aggregate relay do not enter this calculation.

- The account stores the latest report and daily summaries together in D1 (hosted) or SQLite (local).
  A comparison-and-swap update prevents two requests from overwriting each other's
  history. Existing reports remain readable. Earlier days cannot be reconstructed.
  The last 90 UTC calendar days are visible. Older buckets are pruned on the next
  accepted report. Inactive rows remain on disk until updated or removed.
  Key replacement preserves daily summaries and clears the current report.
  Removing an asset deletes its row including history. Protect the local database.
- Daily counts are increments between consecutive reports from the same session and
  source. The first sample, date boundaries, changed skipped-line counters, resets and
  gaps of at least 90 seconds are excluded. Missing days are omitted. Intervals without
  new records count as quiet observations only. The exporter may still be silent or
  incomplete. New alerts count increases in the isolated engine's open-alert counter.
  The chart is not a raw event audit log. Category counts can overlap.
- Per asset and source format, the baseline uses the previous 30 UTC days. Event rates
  need 7 prior days with at least one observed event and 60 minutes of coverage each,
  plus 15 minutes and observed activity today. Mean HTTP latency requires 7 days with
  at least 20 responses each and 10 today. Each day has equal weight. SSH, JSONL and
  website formats with different classification support have separate baselines.
- A spike exceeds the median plus the largest of four median absolute deviations,
  the median itself and a floor of 3 events/hour or 200 ms. Event spikes also need
  at least three occurrences today. These heuristic thresholds may miss brief bursts,
  changing schedules and slow trends. Daily flags retain crossings even after recovery.
  Stale sources have no current comparison. Anomaly notices appear in the dashboard
  only. Optional connector email covers rule and health alerts separately.
- Health failures include connection, certificate and HTTP 5xx errors. A 4xx response
  is a client error. Local policy blocks are separate. Daily mean response time includes
  all received HTTP responses. No checks are inferred during downtime.
- SQLi, XSS and DDoS labels require upstream firewall classifications. Higher volumes
  alone do not establish a DDoS attack. Automatic asset discovery, traffic capture,
  packet capture and general-purpose traffic blocking are unavailable.

## General Python source

Use Python 3.11+ on an authorized computer. This bundle includes the original CyberWatch FastAPI app. Keep it on loopback. The website receives only eight aggregate counts. Local records remain in data/cyberwatch.db. Protect and rotate that file according to your retention policy.

If you cloned the repository, run the commands from its root. Install with `python -m pip install .` and use `python connector/connect.py` in place of `python connect.py`. This older relay defaults to the hosted site. Use --local-lab for local accounts.

### Start the local service
In the extracted directory run `python -m venv .venv`. In both terminals activate it with `.venv\Scripts\activate.bat` in Windows Command Prompt or `source .venv/bin/activate` on Linux/macOS.
For the downloaded ZIP, install once with `python -m pip install -r requirements.txt`.

Set CYBERWATCH_ENV to production and CYBERWATCH_API_KEY to the same new random value in both terminals. Use a password manager. Keep this local key separate from the web pairing key.
In Windows Command Prompt use `set CYBERWATCH_ENV=production` and `set CYBERWATCH_API_KEY=YOUR_RANDOM_VALUE`.
On Linux/macOS use `export CYBERWATCH_ENV=production` and `export CYBERWATCH_API_KEY=YOUR_RANDOM_VALUE`.
Replace the placeholder before running.

Terminal 1: `python -m uvicorn app.main:app --host 127.0.0.1 --port 8765`
If your CyberWatch service already listens on this port, use that instance instead.
Terminal 2: `python connect.py --dry-run --once` checks totals without uploading.

### Monitor
Sign in on the site. Select Live monitoring and Create key. Run `python connect.py` to relay an existing service's counts, or `python connect.py --file "path/to/authorized.log"` to ingest new lines. Paste the pairing key at the hidden prompt. Keep both terminals running. Refresh happens every 30 seconds. Ctrl+C stops the process. Disconnect on the site invalidates the pairing key and clears the report.

Accepts OpenSSH failed-password lines (receipt time) or one CyberWatch event object per line, for example
`{"event_type":"login_failed","source_ip":"192.0.2.8"}`.
Use --from-start only for the first import of an existing file. Replaying a file duplicates records. No automatic discovery or background startup. Do not enable production monitoring for a shared demo database.
