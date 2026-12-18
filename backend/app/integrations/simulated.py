"""Built-in stand-ins for SIMULATED integrations: realistic data, no network call (ADR-0006).

A simulated Wazuh indexer produces plausible alerts against the simulated Wazuh's hosts, so the
Detections page can be shown without a lab (ADR-0010), and a small set of vulnerabilities on
those hosts for the Vulnerabilities page (ADR-0012).

A simulated Greenbone reports a few network vulnerabilities on the same hosts' addresses, the
way a scan of them would (ADR-0017), and a few results that name no CVE (ADR-0020).

A simulated Wazuh lets a demo or a training session show the Assets page working without a lab.
Everything it produces is labelled SIMULATED, so it can never pass for a real tool and never
counts towards posture.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.integrations.gmp import NetworkSnapshot, NetworkVulnerability, severity_for_score
from app.integrations.wazuh import WazuhAgent
from app.integrations.wazuh_indexer import (
    Cursor,
    VulnerabilitySnapshot,
    WazuhAlert,
    WazuhVulnerability,
)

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


# (rule id, level, description, groups, MITRE technique IDs, MITRE tactics, host index)
_RULES = (
    (
        "5710",
        5,
        "sshd: Attempt to login using a non-existent user",
        ("sshd", "authentication_failed"),
        ("T1110.001",),
        ("Credential Access",),
        3,
    ),
    (
        "5712",
        10,
        "sshd: brute force trying to get access to the system. Non existent user.",
        ("sshd", "authentication_failures"),
        ("T1110",),
        ("Credential Access",),
        3,
    ),
    (
        "5402",
        3,
        "Successful sudo to ROOT executed.",
        ("sudo",),
        ("T1548.003",),
        ("Privilege Escalation", "Defense Evasion"),
        3,
    ),
    (
        "550",
        7,
        "Integrity checksum changed.",
        ("ossec", "syscheck", "syscheck_file"),
        ("T1565.001",),
        ("Impact",),
        2,
    ),
    (
        "60122",
        5,
        "Logon failure - Unknown user or bad password.",
        ("windows", "authentication_failed"),
        ("T1078", "T1531"),
        ("Defense Evasion", "Persistence", "Impact"),
        1,
    ),
    (
        "60204",
        10,
        "Multiple Windows logon failures.",
        ("windows", "authentication_failures"),
        ("T1110",),
        ("Credential Access",),
        4,
    ),
    ("19007", 7, "CIS benchmark: Ensure SSH root login is disabled.", ("sca",), (), (), 3),
    (
        "92213",
        12,
        "Executable file dropped in folder commonly used by malware.",
        ("windows", "sysmon"),
        ("T1105",),
        ("Command and Control",),
        4,
    ),
)


def simulated_wazuh_alerts(
    now: datetime, cursor: Cursor | None
) -> tuple[list[WazuhAlert], Cursor | None]:
    """A day of plausible alerts, a few an hour, then a few more each hour after.

    Deterministic per hour, so a re-read hour produces the same alert IDs and nothing is stored
    twice; the cursor is the last hour already produced.
    """
    end = int(now.timestamp()) // 3600
    start = end - 23 if cursor is None else int(cursor.timestamp) + 1
    alerts: list[WazuhAlert] = []
    for hour in range(max(start, end - 23), end + 1):
        for n in range((hour * 7) % 4):
            rule = _RULES[(hour * 3 + n * 5) % len(_RULES)]
            rule_id, level, title, groups, techniques, tactics, host = rule
            agent_id, name, ip = _HOSTS[host][0], _HOSTS[host][1], _HOSTS[host][2]
            at = datetime.fromtimestamp(hour * 3600 + (n * 761 + hour) % 3600, tz=UTC)
            if at > now:
                continue
            alert_id = f"sim-{hour}-{n}"
            alerts.append(
                WazuhAlert(
                    alert_id=alert_id,
                    detected_at=at,
                    rule_id=rule_id,
                    rule_level=level,
                    title=title,
                    rule_groups=groups,
                    mitre_techniques=techniques,
                    mitre_tactics=tactics,
                    agent_id=agent_id,
                    agent_name=name,
                    agent_ip=ip,
                    location="simulated",
                    full_log=None,
                    cursor=Cursor(hour, alert_id),
                )
            )
    return alerts, Cursor(end - 1, "hour")


# (host index in _HOSTS, CVE, severity, score, package, version, arch, category, condition,
#  fixed version, description). Real, well-known CVEs on plausible packages for each host.
_FINDINGS = (
    (
        3,
        "CVE-2024-6387",
        "high",
        8.1,
        "openssh-server",
        "1:9.6p1-3ubuntu13",
        "amd64",
        "Packages",
        "Package less than 1:9.6p1-3ubuntu13.3",
        "1:9.6p1-3ubuntu13.3",
        "regreSSHion: a signal handler race in OpenSSH's sshd allows unauthenticated remote "
        "code execution as root on glibc-based Linux.",
    ),
    (
        3,
        "CVE-2024-6387",
        "high",
        8.1,
        "openssh-client",
        "1:9.6p1-3ubuntu13",
        "amd64",
        "Packages",
        "Package less than 1:9.6p1-3ubuntu13.3",
        "1:9.6p1-3ubuntu13.3",
        "regreSSHion: a signal handler race in OpenSSH's sshd allows unauthenticated remote "
        "code execution as root on glibc-based Linux.",
    ),
    (
        1,
        "CVE-2024-38063",
        "critical",
        9.8,
        "Microsoft Windows Server 2022 Datacenter",
        "10.0.20348",
        "x86_64",
        "OS",
        None,
        None,
        "Windows TCP/IP remote code execution through specially crafted IPv6 packets.",
    ),
    (
        2,
        "CVE-2024-38063",
        "critical",
        9.8,
        "Microsoft Windows Server 2019 Standard",
        "10.0.17763",
        "x86_64",
        "OS",
        None,
        None,
        "Windows TCP/IP remote code execution through specially crafted IPv6 packets.",
    ),
    (
        4,
        "CVE-2023-4863",
        "high",
        8.8,
        "Google Chrome",
        "116.0.5845.141",
        "x86_64",
        "Packages",
        "Package less than 116.0.5845.187",
        "116.0.5845.187",
        "Heap buffer overflow in libwebp lets a crafted WebP image run code in the browser.",
    ),
)


def simulated_wazuh_vulnerabilities(now: datetime) -> VulnerabilitySnapshot:
    """A small, fixed set of findings against the simulated hosts: a complete snapshot."""
    findings = []
    for (
        host,
        cve,
        severity,
        score,
        package,
        version,
        arch,
        category,
        cond,
        fixed,
        text,
    ) in _FINDINGS:
        agent_id, name = _HOSTS[host][0], _HOSTS[host][1]
        findings.append(
            WazuhVulnerability(
                finding_id=f"{agent_id}_{package}_{version}_{cve}",
                cve=cve,
                severity=severity,
                score=score,
                score_version="3.1",
                under_evaluation=False,
                category=category,
                package_name=package,
                package_version=version,
                package_arch=arch,
                package_path=None,
                condition=cond,
                fixed_version=fixed,
                title=text,
                reference=f"https://nvd.nist.gov/vuln/detail/{cve}",
                published_at=None,
                detected_at=now.replace(minute=0, second=0, microsecond=0),
                agent_id=agent_id,
                agent_name=name,
            )
        )
    return VulnerabilitySnapshot(findings, frozenset(f.finding_id for f in findings), complete=True)


# (host index, port, test name, CVE, score, fix). The test identifiers below are made up for the
# simulation and say so; a real scan reports Greenbone's own.
_NETWORK = (
    (3, "22/tcp", "OpenSSH 'regreSSHion' signal handler race", "CVE-2024-6387", 8.1,
     "Update OpenSSH to 9.8p1 or later."),
    (3, "22/tcp", "SSH 'Terrapin' prefix truncation", "CVE-2023-48795", 5.9,
     "Update the SSH server and disable ChaCha20-Poly1305 and Encrypt-then-MAC ciphers."),
    (3, "443/tcp", "HTTP/2 'Rapid Reset' denial of service", "CVE-2023-44487", 7.5,
     "Update the web server to a release that limits stream resets."),
    (1, "445/tcp", "Netlogon 'Zerologon' privilege escalation", "CVE-2020-1472", 10.0,
     "Install the August 2020 security update and enforce secure RPC."),
    # Results without a CVE (ADR-0020): configuration, not a known flaw in a product.
    (3, "443/tcp", "TLS 1.0 and TLS 1.1 still accepted", None, 4.3,
     "Disable TLS 1.0 and 1.1; allow TLS 1.2 and later only."),
    (1, "3389/tcp", "RDP without Network Level Authentication", None, 4.8,
     "Require Network Level Authentication for Remote Desktop."),
    (3, "8443/tcp", "Default credentials on the management console", None, 9.8,
     "Change the default administrator password and restrict the console to the admin network."),
)  # fmt: skip


def simulated_greenbone_snapshot(now: datetime) -> NetworkSnapshot:
    """A complete scan of the simulated hosts that have an address: a few CVE findings, and a few
    results without a CVE."""
    snapshot = NetworkSnapshot(tasks=1, reports=1)
    snapshot.scanned_hosts = {h[2] for h in _HOSTS if h[2] is not None and h[0] != "000"}
    for index, (host, port_label, name, cve, score, fix) in enumerate(_NETWORK):
        ip, hostname = _HOSTS[host][2], _HOSTS[host][1]
        if ip is None:  # pragma: no cover - the table above uses hosts that have one
            continue
        port, _, protocol = port_label.partition("/")
        oid = f"1.3.6.1.4.1.25623.1.0.999{index:03d}"  # simulated
        snapshot.findings.append(
            NetworkVulnerability(
                finding_id=f"{ip}|{port_label}|{oid}|{cve}" if cve else f"{ip}|{port_label}|{oid}",
                host_ip=ip,
                host_name=hostname,
                port=int(port),
                protocol=protocol,
                port_label=port_label,
                nvt_oid=oid,
                nvt_name=name,
                cve=cve,
                severity=severity_for_score(score),
                score=score,
                qod=80,
                solution_type="VendorFix" if cve else "Mitigation",
                solution=fix,
                detected_at=now.replace(minute=0, second=0, microsecond=0),
                task_id="00000000-0000-4000-8000-00000000517a",
                report_id="00000000-0000-4000-8000-0000000051e9",
            )
        )
    snapshot.results = len(snapshot.findings)
    snapshot.without_cve = sum(f.cve is None for f in snapshot.findings)
    return snapshot
