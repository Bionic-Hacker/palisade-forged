"""Built-in stand-ins for SIMULATED integrations: realistic data, no network call (ADR-0006).

A simulated Wazuh lets a demo or a training session show the Assets page working without a lab.
Everything it produces is labelled SIMULATED, so it can never pass for a real tool and never
counts towards posture.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from app.integrations.wazuh import WazuhAgent

_HOSTS = (
    ("000", "wazuh.manager", "172.30.90.10", "active", "Amazon Linux", "2023", "amzn", ()),
    (
        "001",
        "dc01.corp.example",
        "10.20.0.10",
        "active",
        "Microsoft Windows Server 2022",
        "10.0.20348",
        "windows",
        ("default", "domain-controllers"),
    ),
    (
        "002",
        "fs01.corp.example",
        "10.20.0.21",
        "active",
        "Microsoft Windows Server 2019",
        "10.0.17763",
        "windows",
        ("default", "file-servers"),
    ),
    (
        "003",
        "web01.corp.example",
        "10.20.1.15",
        "active",
        "Ubuntu",
        "24.04.3 LTS",
        "ubuntu",
        ("default", "linux", "dmz"),
    ),
    (
        "004",
        "ws-finance-07",
        "10.20.8.47",
        "disconnected",
        "Microsoft Windows 11 Pro",
        "10.0.26100",
        "windows",
        ("default", "workstations"),
    ),
    ("005", "lab-kiosk-02", None, "never_connected", None, None, None, ("default",)),
)


def simulated_wazuh_agents(now: datetime) -> list[WazuhAgent]:
    agents = []
    for index, (agent_id, name, ip, status, os_name, os_version, platform, groups) in enumerate(
        _HOSTS
    ):
        seen = None
        if status == "active":
            seen = now - timedelta(seconds=20 + index * 7)
        elif status == "disconnected":
            seen = now - timedelta(days=3, hours=index)
        agents.append(
            WazuhAgent(
                agent_id=agent_id,
                name=name,
                ip=ip,
                status=status,
                os_name=os_name,
                os_version=os_version,
                os_platform=platform,
                agent_version=None if status == "never_connected" else "v4.14.11",
                groups=groups,
                registered_at=now - timedelta(days=90 - index * 9),
                last_seen_at=seen,
            )
        )
    return agents
