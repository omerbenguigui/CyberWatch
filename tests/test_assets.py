"""Offline fixtures only. No live connections, credentials or mail delivery."""

import json
import socket
import ssl
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from connector import assets, connect

WEB = "https://shop.example"


def row(asset=WEB, kind="login_failed", **fields):
    return json.dumps(
        {
            "asset": asset,
            "event_type": kind,
            "source_ip": "192.0.2.55",
            "timestamp": datetime.now(UTC).isoformat(),
            **fields,
        }
    )


def test_website_rules_privacy_and_cooldown(tmp_path):
    src = assets.AssetSource(WEB, tmp_path)
    assert src.report(0)["last_event"] is None
    for _ in range(5):
        src.accept(row())
    for category in ["sqli", "sqli", "xss", "ddos"]:
        src.accept(row(kind="firewall_block", waf=category))
    report = src.report(1)
    assert report["open_alerts"] == 4
    assert report["ddos"] == 1
    assert report["total_events"] == 9
    assert report["sqli"] == 2 and report["xss"] == 1
    assert "192.0.2.55" not in json.dumps(report)
    assert not report["email"] and report["health"] is None
    assert not src.pending


@pytest.mark.parametrize(
    "invalid",
    [
        row("https://other.example"),
        row(simulated=True),
        row(kind="process_start"),
        row(timestamp=(datetime.now(UTC) - timedelta(minutes=10)).isoformat()),
        row(timestamp="2020-01-01"),
        row(kind="firewall_block", waf="other"),
        row(source_ip="host"),
        row(message="extra"),
        "{}",
        "invalid",
    ],
)
def test_rejected_events(tmp_path, invalid):
    src = assets.AssetSource(WEB, tmp_path)
    with pytest.raises(ValueError):
        src.accept(invalid)
    assert src.report(1)["total_events"] == 0


def test_machine_sources(tmp_path):
    pc = assets.AssetSource("computer:pc", tmp_path / "computer")
    pc.accept(row(pc.asset, "process_start", message="powershell -encodedcommand"))
    for port in range(100, 110):
        pc.accept(row(pc.asset, "network_connection", destination_port=port))
    server = assets.AssetSource("server:pc", tmp_path / "server", ssh=True)
    server.accept("host sshd[5]: Failed password for test from 192.0.2.55 port 1234 ssh2")
    with pytest.raises(ValueError):
        server.accept(row(server.asset))
    assert server.report(0)["login_failed"] == 1
    assert "network_connection" not in server.report(0)
    assert pc.report(0)["open_alerts"] == 2
    assert "powershell" not in json.dumps(pc.report(0))


def test_health_offline():
    with (
        patch.object(socket, "getaddrinfo") as dns,
        patch.object(socket, "socket") as sock,
        patch.object(ssl, "create_default_context") as ctx,
        patch.object(assets, "HTTPResponse") as response,
    ):
        dns.return_value = [(2, 1, 6, "", ("127.0.0.1", 443))]
        assert assets.probe(WEB)["status"] == "blocked"
        sock.assert_not_called()
        dns.return_value = [(2, 1, 6, "", ("8.8.8.8", 443))]
        tls = ctx.return_value.wrap_socket
        tls.return_value.__enter__.return_value.getpeercert.return_value = {
            "notAfter": "Dec 31 23:59:59 2030 GMT"
        }
        response.return_value.__enter__.return_value.status = 302
        health = assets.probe(WEB)
        assert health["http"] == 302 and health["ms"] >= 0 and health["expires"] > 0
        assert dns.call_count == 2
        assert tls.call_args.kwargs["server_hostname"] == "shop.example"
        tls.side_effect = ssl.SSLCertVerificationError()
        assert assets.probe(WEB)["status"] == "certificate_error"
        dns.side_effect = TimeoutError()
        assert assets.probe(WEB)["status"] == "unreachable"


def test_mail_offline(tmp_path, monkeypatch):
    monkeypatch.delenv("CW_SMTP_PASSWORD", raising=False)
    with pytest.raises(ValueError):
        assets.mail_settings()
    src = assets.AssetSource(WEB, tmp_path, check=True, mail=MagicMock())
    with (
        patch.object(assets, "probe", return_value={"status": "unreachable"}),
        patch.object(assets, "notify") as mock_notify,
    ):
        src.report(0)
        src.flush_mail()
        src.accept(row(kind="firewall_block", waf="xss"))
        src.flush_mail()
        mock_notify.assert_called_once()
        assert len(src.pending) == 1


def test_tail_only_new_events(tmp_path, monkeypatch):
    log = tmp_path / "auth.jsonl"
    log.write_text(row() + "\n")
    monkeypatch.setattr(
        "sys.argv", ["connect.py", "--website", WEB, "--file", str(log), "--dry-run"]
    )
    with (
        patch.object(connect, "send") as send,
        patch.object(connect, "getpass") as prompt,
        patch.object(connect.time, "sleep") as sleep,
        patch("builtins.print") as output,
    ):

        def tick(_):
            if sleep.call_count > 1:
                raise KeyboardInterrupt
            with log.open("a") as f:
                f.write(row() + "\n" + row(simulated=True) + "\n")

        sleep.side_effect = tick
        with pytest.raises(KeyboardInterrupt):
            connect.main()
        assert output.call_args_list[0].args[0]["total_events"] == 0
        assert output.call_args_list[1].args[0]["total_events"] == 1
        assert output.call_args_list[1].args[0]["skipped"] == 1
        send.assert_not_called()
        prompt.getpass.assert_not_called()
