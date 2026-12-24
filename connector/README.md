# CyberWatch private connector
Use Python 3.11+ on an authorized computer. This bundle includes the original CyberWatch FastAPI app. Keep it on loopback. The website receives only eight aggregate counts. Local records remain in data/cyberwatch.db. Protect and rotate that file according to your retention policy.

If you cloned the repository, run the commands from its root. Install with `python -m pip install .` and use `python connector/connect.py` in place of `python connect.py`. The relay targets the hosted site. Use a hosted account to create the pairing key.

## Start the local service
In the extracted directory run `python -m venv .venv`. In both terminals activate it with `.venv\Scripts\activate.bat` in Windows Command Prompt or `source .venv/bin/activate` on Linux/macOS.
For the downloaded ZIP, install once with `python -m pip install -r requirements.txt`.

Set CYBERWATCH_ENV to production and CYBERWATCH_API_KEY to the same new random value in both terminals. Use a password manager. Keep this local key separate from the web pairing key.
In Windows Command Prompt use `set CYBERWATCH_ENV=production` and `set CYBERWATCH_API_KEY=YOUR_RANDOM_VALUE`.
On Linux/macOS use `export CYBERWATCH_ENV=production` and `export CYBERWATCH_API_KEY=YOUR_RANDOM_VALUE`.
Replace the placeholder before running.

Terminal 1: `python -m uvicorn app.main:app --host 127.0.0.1 --port 8765`
If your CyberWatch service already listens on this port, use that instance instead.
Terminal 2: `python connect.py --dry-run --once` checks totals without uploading.

## Monitor
Sign in on the site. Select Live monitoring and Create key. Run `python connect.py` to relay an existing service's counts, or `python connect.py --file "path/to/authorized.log"` to ingest new lines. Paste the pairing key at the hidden prompt. Keep both terminals running. Refresh happens every 30 seconds. Ctrl+C stops the process. Disconnect on the site invalidates the pairing key and clears the report.

Accepts OpenSSH failed-password lines (receipt time) or one CyberWatch event object per line, for example
`{"event_type":"login_failed","source_ip":"192.0.2.8"}`.
Use --from-start only for the first import of an existing file. Replaying a file duplicates records. No automatic discovery or background startup. Do not enable production monitoring for a shared demo database.
