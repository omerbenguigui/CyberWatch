# CyberWatch 3.0 | SOC investigation lab and mini-SIEM

[![CI](https://github.com/omerbenguigui/CyberWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/omerbenguigui/CyberWatch/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-4e8cff)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-25d9e8)](https://fastapi.tiangolo.com/)

<a id="demo"></a>

**[Open the live investigation lab](https://cyberwatch-omer.impressiveoak17.chatgpt.site/)** · [Run locally](#run-the-training-lab-locally) · [Python API](docs/local-api.md#quick-start) · [Monitoring connector](connector/README.md)

Practice investigating a suspicious email, explain the evidence and record a decision.
CyberWatch combines a browser-based training lab with a Python service that analyzes security
events on your own machine. You can try the lab as a guest without installing anything.

[![CyberWatch training dashboard with a completed exercise](docs/images/lab-overview.png)](https://cyberwatch-omer.impressiveoak17.chatgpt.site/)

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
- **Live monitoring** is optional. The [connector](connector/README.md) reads a local
  FastAPI summary and sends eight aggregate counters to the hosted account every 30 seconds.
  Raw logs and addresses stay local. Use only authorized sources and keep pairing keys private.

## Architecture

```mermaid
flowchart LR
    Browser --> Lab[JavaScript training lab]
    Lab --> Profiles[(D1 hosted or SQLite local)]
    Logs[Authorized JSONL or SSH logs] --> Connector[Python connector]
    Connector -->|Local ingestion| API[FastAPI]
    API --> Engine[Python detection rules]
    Engine --> Events[(Local SQLite)]
    Events --> Dashboard[Local SOC dashboard]
    API -->|Summary| Connector
    Connector -->|Optional HTTPS counters| Lab
```

The [web source](web/worker/) includes the UI, simulation scenarios and account API.
The [local adapter](web/scripts/local.mjs) uses Node SQLite. The hosted Worker uses a
D1 binding named `DB`. The lab uses synthetic scenarios. The [Python engine](docs/local-api.md#detection-rules)
applies three detection rules to incoming events.

## Development checks

Use `npm --prefix web test` to build the lab and test the scenarios, account sessions,
saved progress and monitoring summaries. See the [Python setup](docs/local-api.md#local-python-setup)
and [quality checks](docs/local-api.md#tests-and-quality-checks) for the local service and connector.

## Author

**Omer Benguigui** — Computer Science student at Holon Institute of Technology.

[More projects](https://github.com/omerbenguigui)
