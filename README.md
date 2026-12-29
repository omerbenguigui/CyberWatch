# CyberWatch 3.1

[Portfolio](https://omerbenguigui.github.io/portfolio/#cyberwatch) · [עברית](https://omerbenguigui.github.io/portfolio/he.html#cyberwatch) · [Full video · 4:16](https://omerbenguigui.github.io/portfolio/cyberwatch.html) · [Direct MP4](https://raw.githubusercontent.com/omerbenguigui/CyberWatch/main/docs/walkthrough.mp4) · [LinkedIn](https://www.linkedin.com/in/omer-benguigui-04296835a/)

**JavaScript · Python · C++20 · FastAPI · SQLite** &nbsp; [![Build and tests](https://github.com/omerbenguigui/CyberWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/omerbenguigui/CyberWatch/actions/workflows/ci.yml)

Investigate a suspicious email in a browser lab, explain your reasoning and save a decision. A separate Python service analyzes security events from authorized sources.

**[Open the interactive SOC lab](https://omerbenguigui.github.io/portfolio/lab/#investigations)** · Trace a phishing alert from monitored events to detection rules and MITRE ATT&CK techniques. Choose evidence, write an analyst report and compare true positives with false positives.

**The public dashboard simulates system data.** Run PulseLog locally for real CPU, RAM and disk measurements. Use **Export JSON** and **Open JSON** to save and review monitoring snapshots.

[System monitoring](https://omerbenguigui.github.io/portfolio/lab/#monitoring) · [PulseLog setup](PulseLog/) — Explore CPU, memory and storage graphs in a simulation or run the local lab on Linux or Windows. Count log levels across up to 16 files in parallel and export a snapshot.

[Investigations](https://omerbenguigui.github.io/portfolio/lab/#investigations) · [Evidence notebook](web/worker/investigations/) — Review 43 synthetic events across ten cases. Select evidence, assess each case, compare your findings with the scenario and download a text report. Drafts expire on reload.

**[Open the live lab](https://omerbenguigui.github.io/portfolio/lab/)** · [Try a case](#try-a-case) · [Local setup](#run-the-training-lab-locally) · [Python API](docs/local-api.md#quick-start) · [Connector](connector/README.md)

The practice lab saves progress in this browser. Export a backup before switching devices or sites. Hosted accounts use separate storage. Build the standalone lab with `cd web && node scripts/pages.mjs`.
![SOC dashboard showing simulated events](docs/images/dashboard.png)

**[Investigate ten cases](docs/investigations.md)** · [Rule catalogue](docs/investigations.md#detection-reference) · [Evidence JSON](docs/evidence.json) · [Release](https://github.com/omerbenguigui/CyberWatch/releases/latest)

Replay 43 synthetic events in a disposable SQLite database with `python -m scripts.replay_lab`. One Linux run took 138 ms including writes and rule evaluation, excluding database setup. The ten scenarios include two false alarms and a missed case. Timing varies with storage and the small labelled sample does not estimate real-world accuracy.

## Demo

**[Watch the full tour · 04:16](https://omerbenguigui.github.io/portfolio/cyberwatch.html)** · [Transcript](docs/walkthrough.md) · [Hebrew subtitles](docs/walkthrough.he.srt) · [Still preview](docs/walkthrough.png)

Investigate six simulated cases, review the evidence and learn how to interpret a connector report. At 2:52, review a SOC case. At 3:40, compare simulated pressure with a local Linux sample and example logs. No Windows scan was run.

[![Full CyberWatch tour · 4:16](https://raw.githubusercontent.com/omerbenguigui/omerbenguigui/main/previews/CyberWatch.png?v=full256)](https://omerbenguigui.github.io/portfolio/cyberwatch.html)

00:00 Lab setup · 00:16 Detection rules · 00:56 Phishing · 01:20 Case history · 01:44 Asset monitoring · 02:08 Defender · 02:24 Backups · 02:32 Python API

Download the MP4 for chapter navigation, original music and optional Hebrew subtitles in a compatible player. The poster opens the complete 4:16 tour.

## Try a case

1. Choose **Advanced** and select **Run simulation → Phishing**.
2. Review the evidence and answer three questions. Each answer has a short explanation.
3. Set the status to **Investigating**, add a synthetic note and choose **Save investigation**.
4. Open **History** to review your score or resume an unfinished run.

The lab covers failed sign-ins, port scans, suspicious processes, phishing, privilege
changes and bulk document access. Beginner mode includes hints. Intermediate removes
the hints, and Advanced adds a third question. The three starter alerts are excluded
from scores. Only completed runs count toward accuracy.

![Advanced phishing scenario and investigation evidence](docs/images/lab-investigation.png)

## Live monitoring

Choose **Accounts & live monitoring** to open the hosted service. Sign in and open **Live monitoring** to [connect a website, computer or server](connector/README.md#asset-monitoring).
The dashboard shows the source and last report for each asset. Compare daily activity
over 7, 30 or 90 days and review guidance when activity rises above its usual range.
The lab keeps practice data separate. Live metrics require an authorized connector feed.

### Windows Security and Microsoft Defender

Follow the [Windows setup guide](connector/README.md#connect-a-windows-pc) to check
permissions locally before pairing. The [connector](connector/)
reads new Windows Security events and reports Defender status. Optional
[scan requests](connector/README.md#optional-family-scan-requests) require local
approval for each quick or full scan and expire after five minutes. Review findings
in Windows Security. Windows integration still needs verification on a real PC.

## Run the training lab locally

Use Node.js 24, npm and the Info-ZIP `zip` utility on Linux, macOS or WSL.
From the repository root run these commands.

```bash
cd web
npm test
npm start
```

Open [the local lab](http://127.0.0.1:3100). The server listens on loopback and stores
account data in `web/.data/lab.db`. Local and hosted accounts are separate.
The web build packages the connector directly from the Python sources in this repository.

### What gets saved

- Guests keep progress in the current browser profile. Signed-in users sync practice
  history to their account. Use a unique password. Password recovery is unavailable.
- **My data** exports results and backups. A cloud snapshot expires after 30 days.
  Anyone with the backup code can restore or delete that snapshot. Keep the code private.
- Use synthetic notes only. Scores are calculated in the browser for self-assessment.
- **Live monitoring** supports up to ten websites, computers and
  servers per account. Follow the [asset connector guide](connector/README.md#asset-monitoring)
  for permissions, log formats, optional HTTPS checks and opt-in mail. The lab shows
  the latest report and [up to 90 days of daily history](connector/README.md#history-and-baseline)
  with per-asset activity and latency comparisons when enough observations exist.
  Use --hosted for the published lab or --local-lab for local accounts.
  The general Python source remains a separate aggregate feed.

## Architecture

```mermaid
flowchart LR
    Browser --> Lab[JavaScript training lab]
    Lab --> Profiles[(D1 hosted or SQLite local)]
    Logs[Authorized JSONL or SSH logs] --> Connector[Python connector]
    Connector -->|General service| API[FastAPI]
    Connector -->|Isolated asset sessions| Engine
    API --> Engine[Python detection rules]
    Engine --> Events[(Local SQLite)]
    Events --> Dashboard[Local SOC dashboard]
    API -->|Summary| Connector
    Connector -->|Aggregate reports| Lab
```

The [web source](web/worker/) includes the UI, simulation scenarios and account API.
The [local adapter](web/scripts/local.mjs) uses Node SQLite. The hosted Worker uses a
D1 binding named `DB`. The lab uses synthetic scenarios. The [Python engine](docs/local-api.md#detection-rules)
checks sign-ins, port activity, process indicators and classified WAF blocks.

## Development checks

Use `npm --prefix web test` to build the lab and test the scenarios, account sessions,
saved progress and monitoring summaries. See the [Python setup](docs/local-api.md#local-python-setup)
and [quality checks](docs/local-api.md#tests-and-quality-checks) for the local service and connector.

## Screens and recordings

[Training dashboard](docs/images/lab-overview.png) · [Earlier local dashboard demo](docs/demo/cyberwatch-walkthrough.mp4)

## Author

**Omer Benguigui** — Computer Science student at Holon Institute of Technology.

[More projects](https://github.com/omerbenguigui)
