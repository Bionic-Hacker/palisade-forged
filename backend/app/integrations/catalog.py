"""The connector catalog: which tools Palisade Forged can connect to, and how (ADR-0006).

Free and open-source tools only (Nessus Essentials is free, not open source, and is labelled so).
Each connector states:
  * how data arrives: pulled from the tool's API, pushed by the tool (or a shipper/agent next to
    it), or imported from the tool's export files;
  * how Palisade Forged checks the tool is alive: an HTTPS reachability probe of its web or API
    endpoint, or the arrival of pushed data, or nothing (file imports have no live endpoint);
  * which credential it needs, and what kinds of data it produces.

The catalog is code, reviewed like code. A tenant connects an *integration*: an instance of a
connector with its own address and credential (app/models/integration.py). Deep, per-tool health
checks and data ingestion arrive connector by connector in Phase 2: Wazuh first (ADR-0009), which
signs in for its health check and syncs its agents into Assets. Greenbone's scanner follows in
Phase 3 (ADR-0017), over its own protocol, GMP, rather than HTTP.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType


class Category(StrEnum):
    SIEM_XDR = "siem_xdr"
    ENDPOINT_DFIR = "endpoint_dfir"
    ASSET_INVENTORY = "asset_inventory"
    REMOTE_MANAGEMENT = "remote_management"
    NETWORK_DETECTION = "network_detection"
    VULNERABILITY_SCANNER = "vulnerability_scanner"


class Ingestion(StrEnum):
    PULL = "pull"  # Palisade Forged calls the tool's API
    PUSH = "push"  # the tool, or a shipper beside it, sends data in
    IMPORT = "import"  # a person uploads the tool's export file


class HealthCheck(StrEnum):
    HTTP = "http"  # HTTPS reachability probe of the tool's endpoint
    PUSH = "push"  # alive if data arrived recently
    NONE = "none"  # file imports: nothing to probe


class CredentialKind(StrEnum):
    NONE = "none"
    API_TOKEN = "api_token"  # noqa: S105 - a kind of credential, not a credential  # nosec B105
    USERNAME_PASSWORD = "username_password"  # noqa: S105  # nosec B105
    API_CLIENT_CONFIG = "api_client_config"  # a client certificate bundle (Velociraptor)
    # Issued BY Palisade Forged to the shipper that pushes data in; arrives with ingestion.
    INGEST_TOKEN = "ingest_token"  # noqa: S105  # nosec B105


class DataKind(StrEnum):
    ALERTS = "alerts"
    ASSETS = "assets"
    VULNERABILITIES = "vulnerabilities"
    ENDPOINT_TELEMETRY = "endpoint_telemetry"
    NETWORK_TELEMETRY = "network_telemetry"
    RESPONSE_ACTIONS = "response_actions"
    REMOTE_SESSIONS = "remote_sessions"


@dataclass(frozen=True)
class Connector:
    key: str
    name: str
    category: Category
    open_source: bool
    ingestion: Ingestion
    health_check: HealthCheck
    credential: CredentialKind
    produces: frozenset[DataKind]
    summary: str
    default_port: int | None = None
    health_path: str = "/"
    # Signs in for its health check (app/integrations/<key>.py), not just a reachability probe.
    authenticated_health: bool = False
    # Pulls its hosts into Assets on "Sync assets".
    syncs_assets: bool = False
    # Pulls its alerts into Detections on "Sync alerts".
    syncs_alerts: bool = False
    # Reads the vulnerabilities its agents report, with each alerts sync (ADR-0012).
    syncs_vulnerabilities: bool = False
    # Reads its scans' finished reports into network findings on "Sync scan results" (ADR-0017).
    syncs_scan_results: bool = False


_C = Connector
_D = DataKind

CONNECTORS: Mapping[str, Connector] = MappingProxyType(
    {
        c.key: c
        for c in (
            _C(
                "wazuh",
                "Wazuh",
                Category.SIEM_XDR,
                True,
                Ingestion.PULL,
                HealthCheck.HTTP,
                CredentialKind.USERNAME_PASSWORD,
                frozenset({_D.ASSETS}),
                "SIEM and XDR server API: the agent inventory (Assets). Its alerts and "
                "vulnerabilities are read from the Wazuh indexer, a second integration.",
                default_port=55000,
                authenticated_health=True,
                syncs_assets=True,
            ),
            _C(
                "wazuh_indexer",
                "Wazuh indexer",
                Category.SIEM_XDR,
                True,
                Ingestion.PULL,
                HealthCheck.HTTP,
                CredentialKind.USERNAME_PASSWORD,
                frozenset({_D.ALERTS, _D.VULNERABILITIES}),
                "Wazuh's alerts (rule, level, MITRE ATT&CK, agent) and the vulnerabilities its "
                "agents report, read with an indexer user that can read only those indices.",
                default_port=9200,
                authenticated_health=True,
                syncs_alerts=True,
                syncs_vulnerabilities=True,
            ),
            _C(
                "velociraptor",
                "Velociraptor",
                Category.ENDPOINT_DFIR,
                True,
                Ingestion.PULL,
                HealthCheck.HTTP,
                CredentialKind.API_CLIENT_CONFIG,
                frozenset({_D.ENDPOINT_TELEMETRY, _D.RESPONSE_ACTIONS}),
                "Endpoint forensics and response: hunts, artifact collection and containment, "
                "through an API client certificate.",
                default_port=8889,
            ),
            _C(
                "fleet",
                "Fleet (osquery)",
                Category.ASSET_INVENTORY,
                True,
                Ingestion.PULL,
                HealthCheck.HTTP,
                CredentialKind.API_TOKEN,
                frozenset({_D.ASSETS, _D.ENDPOINT_TELEMETRY}),
                "Device inventory and live osquery queries across the fleet.",
                default_port=8080,
                health_path="/healthz",
            ),
            _C(
                "meshcentral",
                "MeshCentral",
                Category.REMOTE_MANAGEMENT,
                True,
                Ingestion.PULL,
                HealthCheck.HTTP,
                CredentialKind.USERNAME_PASSWORD,
                frozenset({_D.ASSETS, _D.REMOTE_SESSIONS}),
                "Remote management: device groups and remote sessions, each one audited.",
                default_port=443,
            ),
            _C(
                "suricata",
                "Suricata",
                Category.NETWORK_DETECTION,
                True,
                Ingestion.PUSH,
                HealthCheck.PUSH,
                CredentialKind.INGEST_TOKEN,
                frozenset({_D.ALERTS, _D.NETWORK_TELEMETRY}),
                "Network IDS: EVE JSON alerts shipped in by a log forwarder.",
            ),
            _C(
                "zeek",
                "Zeek",
                Category.NETWORK_DETECTION,
                True,
                Ingestion.PUSH,
                HealthCheck.PUSH,
                CredentialKind.INGEST_TOKEN,
                frozenset({_D.NETWORK_TELEMETRY}),
                "Network security monitoring: connection, DNS, HTTP and TLS logs shipped in.",
            ),
            _C(
                "openvas",
                "Greenbone OpenVAS",
                Category.VULNERABILITY_SCANNER,
                True,
                Ingestion.PULL,
                HealthCheck.HTTP,
                CredentialKind.USERNAME_PASSWORD,
                frozenset({_D.VULNERABILITIES}),
                "Network vulnerability scanning (Greenbone Community Edition): the finished "
                "reports of the scan tasks a read-only Observer may see, over GMP (port 9390).",
                default_port=9390,
                authenticated_health=True,
                syncs_scan_results=True,
            ),
            _C(
                "nuclei",
                "Nuclei",
                Category.VULNERABILITY_SCANNER,
                True,
                Ingestion.PUSH,
                HealthCheck.PUSH,
                CredentialKind.INGEST_TOKEN,
                frozenset({_D.VULNERABILITIES}),
                "Template-based web and network checks: JSONL results pushed in by the scan job.",
            ),
            _C(
                "nessus_essentials",
                "Nessus Essentials",
                Category.VULNERABILITY_SCANNER,
                False,
                Ingestion.IMPORT,
                HealthCheck.NONE,
                CredentialKind.NONE,
                frozenset({_D.VULNERABILITIES}),
                "Free (not open-source) scanner, limited to a small number of hosts: results "
                "come in as exported .nessus reports, labelled IMPORTED.",
            ),
        )
    }
)


def connector(key: str) -> Connector | None:
    return CONNECTORS.get(key)
