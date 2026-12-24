"""Verify the connector's local parsing and outbound privacy boundary."""

import pytest

from connector.connect import counters, event


def test_ssh_record_excludes_username_and_host():
    line = "private-host sshd[42]: Failed password for alice from 192.0.2.44 port 5201 ssh2"
    assert event(line) == {"event_type": "login_failed", "source_ip": "192.0.2.44"}


def test_jsonl_record():
    assert event('{"event_type":"login_success","source_ip":"192.0.2.11"}') == {
        "event_type": "login_success",
        "source_ip": "192.0.2.11",
    }


@pytest.mark.parametrize(
    "line", ["invalid", "{bad", "sshd: Failed password for a from 999.1.1.1 port 1"]
)
def test_invalid_input(line):
    with pytest.raises(ValueError):
        event(line)


def test_connector_sends_only_counters():
    summary = dict(total_events=6, open_alerts=1, critical_alerts=0, unique_sources=2)
    assert counters(
        {**summary, "events_by_type": {"login_failed": 5, "private": 1}, "notes": "private"}
    ) == {
        **summary,
        "login_failed": 5,
        "network_connection": 0,
        "process_start": 0,
        "firewall_block": 0,
    }
