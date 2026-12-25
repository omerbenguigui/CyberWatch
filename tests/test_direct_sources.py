"""Use only fixtures. Never call Windows APIs or send live requests."""

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from connector import windows_source as win
from connector.assets import AssetSource
from connector.http_logs import RequestWindow


@pytest.mark.parametrize(
    ("event_id", "kind"),
    [
        (4624, "login_success"),
        (4625, "login_failed"),
        (4688, "process_start"),
        (5156, "network_connection"),
        (5157, "firewall_block"),
    ],
)
def test_security(event_id, kind, tmp_path):
    source = AssetSource("computer:test", tmp_path)
    row = dict(
        id=event_id,
        at=datetime.now(UTC).isoformat(),
        direction="%%14592",
        src="192.0.2.1",
        port="443",
        cmd="private -encodedcommand",
    )
    source.ingest(win.windows_event(row))
    data = source.report(0)
    assert data[kind] == 1
    assert "private" not in str(data)
    if event_id == 4688:
        assert data["open_alerts"] == 1
    if event_id == 5156:
        assert win.windows_event(dict(row, direction="%%14593")) is None


def test_local_approval():
    with patch.object(win, "powershell") as run, patch("builtins.input", return_value="no"):
        win.defender("remediate")
        run.assert_not_called()
    with patch.object(win, "powershell") as run, patch("builtins.input", return_value="quick"):
        win.defender("quick")
        assert "QuickScan" in run.call_args.args[0]


def test_guard_scope():
    with pytest.raises(ValueError):
        win.InboundGuard("127.0.0.1")
    with patch.object(win, "powershell") as run:
        guard = win.InboundGuard("8.8.8.8")
        alert = SimpleNamespace(source_ip="192.0.2.55", rule_id="CW-AUTH-001")
        guard.consider(alert)
        run.assert_not_called()
        alert.source_ip = guard.address
        guard.consider(alert)
        guard.consider(alert)
        run.assert_called_once()


def test_combined():
    window = RequestWindow()
    now = datetime.now(UTC).strftime("%d/%b/%Y:%H:%M:%S %z")
    for n in range(600):
        window.accept(f'192.0.2.{n % 40 + 1} - - [{now}] "GET / HTTP/1.1" 200 11')
    assert window.counts["bursts"] == 1
    window.accept(f'192.0.2.5 - - [{now}] "GET /?q=%3Cscript%3E HTTP/1.1" 403 1')
    assert window.counts["script_signals"] == 1
    with pytest.raises(ValueError):
        window.accept("broken")


@pytest.mark.parametrize("kind", ["quick", "full", "remediate", "other"])
def test_request_consent(kind):
    job = dict(id="a" * 64, kind=kind, expires=9999999999999, requester="owner")
    actions = []

    def reply(action):
        actions.append(action)
        return dict(job, state=action)

    with (
        patch.object(win, "local_consent", return_value=True) as ask,
        patch.object(win, "approved_scan", return_value="completed") as run,
    ):
        win.handle_request(job, "computer:pc", reply)
        if kind in ("quick", "full"):
            run.assert_called_once_with(kind)
            assert actions == ["approved", "completed"]
        else:
            ask.assert_not_called()
            run.assert_not_called()


def test_scan_fail_closed():
    job = dict(id="b" * 64, kind="quick", expires=9999999999999, requester="owner")
    with (
        patch.object(win, "local_consent", return_value=False) as ask,
        patch.object(win, "approved_scan") as run,
    ):
        actions = []
        win.handle_request(job, "computer:pc", actions.append)
        assert actions == ["declined"]
        ask.return_value = True
        win.handle_request(job, "computer:pc", lambda _: dict(job, state="cancelled"))
        win.handle_request(dict(job, expires=0), "computer:pc", actions.append)
        with pytest.raises(OSError):
            win.handle_request(job, "computer:pc", lambda _: (_ for _ in ()).throw(OSError()))
        run.assert_not_called()


def test_defender_confirmation():
    with patch.object(win, "powershell", return_value="") as ps:
        assert win.approved_scan("quick") == "unconfirmed"
        assert "QuickScanEndTime" in ps.call_args.args[0]
        ps.return_value = "completed\n"
        assert win.approved_scan("full") == "completed"
        assert "FullScanEndTime" in ps.call_args.args[0]
        ps.side_effect = SystemExit()
        assert win.approved_scan("quick") == "failed"
