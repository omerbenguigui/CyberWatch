"""Local log adapters shared by the relay and isolated server feeds."""

import ipaddress
import re


def ssh_failure(line):
    if line.lstrip().startswith("{"):
        raise ValueError("Expected a dedicated SSH log")
    match = re.search(
        r"sshd(?:-session)?(?:\[\d+\])?: Failed password .*? from ([0-9a-fA-F:.]+) port ", line
    )
    if match:
        return {"event_type": "login_failed", "source_ip": str(ipaddress.ip_address(match[1]))}
    raise ValueError()
