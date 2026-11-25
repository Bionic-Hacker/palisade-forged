"""The integration registry: every external system Palisade Forged plans to talk to (ADR-0032).

Permissions and prerequisites are written from the Phase 0 architecture and must be re-checked
against the provider's current documentation in the phase that builds each live adapter.
"""

from __future__ import annotations

from app.core.provenance import Provenance
from app.integrations.base import (
    Adapter,
    Category,
    IntegrationDefinition,
    PendingAdapter,
    Prerequisite,
    PrerequisiteKind,
    SimulatedAdapter,
)

K = PrerequisiteKind


def _p(kind: PrerequisiteKind, text: str) -> Prerequisite:
    return Prerequisite(kind, text)


DEFINITIONS: tuple[IntegrationDefinition, ...] = (
    IntegrationDefinition(
        key="aws_security",
        name="AWS security services",
        provider="Amazon Web Services",
        category=Category.CLOUD,
        auth_method="IAM role assumed with an external ID (no access keys)",
        real_provenance=Provenance.REAL_AWS,
        permissions=("SecurityAudit (AWS managed)", "ViewOnlyAccess (AWS managed)"),
        prerequisites=(
            _p(K.ACCOUNT, "The AWS account in us-east-2, inside its free-plan credits"),
            _p(K.PERMISSION, "A read-only role for Palisade Forged, created by Terraform"),
            _p(K.SETTING, "IAM Access Analyzer is denied by the account's guardrails"),
        ),
        settings=("aws_security_role_arn",),
        data_sources=(
            "CloudTrail",
            "Security Hub",
            "GuardDuty",
            "AWS Config",
            "Inspector",
            "IAM",
        ),
        actions=("Inventory resources", "Analyse IAM policies", "Import findings"),
        phase=2,
    ),
    IntegrationDefinition(
        key="amazon_bedrock",
        name="Amazon Bedrock",
        provider="Amazon Web Services",
        category=Category.AI,
        auth_method="IAM role limited to named model ARNs",
        real_provenance=Provenance.REAL_AWS,
        permissions=("bedrock:InvokeModel on us.amazon.nova-micro-v1:0",),
        prerequisites=(_p(K.ACCOUNT, "Model access enabled in us-east-2"),),
        settings=(),
        data_sources=("Model responses",),
        actions=("Analyse findings", "Run the AI security harness"),
        phase=3,
        notes="The inherited AI engine already calls Bedrock when PALISADE_AI_PROVIDER=bedrock.",
    ),
    IntegrationDefinition(
        key="azure_resource_manager",
        name="Azure Resource Manager and Defender for Cloud",
        provider="Microsoft Azure",
        category=Category.CLOUD,
        auth_method="Entra ID app with workload identity federation or a certificate",
        real_provenance=Provenance.REAL_AZURE,
        permissions=("Reader", "Security Reader"),
        prerequisites=(
            _p(K.ACCOUNT, "An Azure subscription you own (no spend until a deploy window)"),
            _p(K.CREDENTIAL, "An app registration for Palisade Forged"),
        ),
        settings=("azure_tenant_id", "azure_client_id", "azure_subscription_id"),
        data_sources=("Resources", "Role assignments", "Azure Policy", "Defender recommendations"),
        actions=("Inventory resources", "Review RBAC", "Import recommendations"),
        phase=2,
    ),
    IntegrationDefinition(
        key="entra_id",
        name="Microsoft Entra ID",
        provider="Microsoft",
        category=Category.IDENTITY,
        auth_method="Microsoft Graph with application permissions (admin consent)",
        real_provenance=Provenance.REAL_AZURE,
        permissions=(
            "Directory.Read.All",
            "AuditLog.Read.All",
            "RoleManagement.Read.Directory",
            "Policy.Read.All",
        ),
        prerequisites=(
            _p(K.ACCOUNT, "An Entra ID tenant you own"),
            _p(K.LICENSE, "Conditional Access needs Entra ID P1; PIM needs P2"),
        ),
        settings=("azure_tenant_id", "azure_client_id"),
        data_sources=("Users and groups", "Directory roles", "Sign-in and audit logs"),
        actions=("Review privileged roles", "Review app registrations"),
        phase=2,
    ),
    IntegrationDefinition(
        key="microsoft_sentinel",
        name="Microsoft Sentinel",
        provider="Microsoft",
        category=Category.SIEM,
        auth_method="Entra ID app; Sentinel REST API and Log Analytics query API",
        real_provenance=Provenance.REAL_AZURE,
        permissions=("Microsoft Sentinel Reader", "Log Analytics Reader"),
        prerequisites=(
            _p(K.ACCOUNT, "A Log Analytics workspace with Sentinel enabled"),
            _p(K.LICENSE, "Ingestion is billed per GB after the trial; set a daily cap"),
        ),
        settings=("azure_tenant_id", "azure_client_id", "sentinel_workspace_id"),
        data_sources=("Incidents", "Alerts", "KQL query results"),
        actions=("Import incidents", "Run saved queries"),
        phase=4,
    ),
    IntegrationDefinition(
        key="splunk",
        name="Splunk Enterprise",
        provider="Splunk",
        category=Category.SIEM,
        auth_method="REST API on port 8089 with a scoped token",
        real_provenance=Provenance.REAL_EXTERNAL,
        permissions=("A custom role with search on named indexes only",),
        prerequisites=(
            _p(K.ACCOUNT, "Splunk Enterprise in Docker on your machine (60-day trial, then Free)"),
            _p(K.CREDENTIAL, "A token for a dedicated Palisade Forged user"),
        ),
        settings=("splunk_url", "splunk_token"),
        data_sources=("Search jobs", "Saved searches", "Alerts"),
        actions=("Run searches", "Import alerts"),
        phase=4,
    ),
    IntegrationDefinition(
        key="defender_endpoint",
        name="Microsoft Defender for Endpoint",
        provider="Microsoft",
        category=Category.ENDPOINT,
        auth_method="Entra ID app with Defender API permissions",
        real_provenance=Provenance.REAL_AZURE,
        permissions=("Machine.Read.All", "Alert.Read.All", "Machine.Isolate (approval-gated)"),
        prerequisites=(
            _p(K.LICENSE, "Defender for Endpoint P2, Defender for Business, or an E5 trial"),
            _p(K.ACCOUNT, "A tenant you own or written authorisation to connect"),
        ),
        settings=(),
        data_sources=("Devices", "Alerts", "Vulnerabilities"),
        actions=("Isolate a device (with approval)",),
        phase=4,
        simulated_until_real=True,
    ),
    IntegrationDefinition(
        key="sophos_central",
        name="Sophos Central and XDR",
        provider="Sophos",
        category=Category.ENDPOINT,
        auth_method="OAuth 2.0 client credentials from Sophos Central",
        real_provenance=Provenance.REAL_EXTERNAL,
        permissions=("A read-only API role; isolation needs a higher role",),
        prerequisites=(
            _p(K.ACCOUNT, "A Sophos Central tenant you own or are authorised to connect"),
            _p(K.LICENSE, "The XDR Data Lake needs an XDR licence"),
        ),
        settings=(),
        data_sources=("Endpoints", "Alerts", "Detections"),
        actions=("Isolate an endpoint (with approval)",),
        phase=4,
        simulated_until_real=True,
    ),
    IntegrationDefinition(
        key="connectwise_rmm",
        name="ConnectWise RMM",
        provider="ConnectWise",
        category=Category.ENDPOINT,
        auth_method="Partner API keys (product to confirm: RMM, Automate or ScreenConnect)",
        real_provenance=Provenance.REAL_EXTERNAL,
        permissions=("Read devices and patch status; scripts approval-gated",),
        prerequisites=(_p(K.ACCOUNT, "An MSP partner account with API access"),),
        settings=(),
        data_sources=("Devices", "Patch status", "Script history"),
        actions=("Run a script (with approval)", "Deploy a patch (with approval)"),
        phase=4,
        simulated_until_real=True,
    ),
    IntegrationDefinition(
        key="anthropic",
        name="Anthropic API",
        provider="Anthropic",
        category=Category.AI,
        auth_method="Workspace API key with a spend limit",
        real_provenance=Provenance.REAL_EXTERNAL,
        permissions=("A workspace-scoped key",),
        prerequisites=(_p(K.CREDENTIAL, "An Anthropic API key (not yet obtained)"),),
        settings=("anthropic_api_key",),
        data_sources=("Model responses",),
        actions=("Analyse findings", "Run the AI security harness"),
        phase=3,
    ),
    IntegrationDefinition(
        key="github",
        name="GitHub and GitHub Actions",
        provider="GitHub",
        category=Category.DEVSECOPS,
        auth_method="GitHub App installed on the repository",
        real_provenance=Provenance.REAL_EXTERNAL,
        permissions=("Contents: read", "Actions: read", "Checks: read", "Security events: read"),
        prerequisites=(_p(K.CREDENTIAL, "A GitHub App for Palisade Forged"),),
        settings=("github_app_id",),
        data_sources=("Workflow runs", "Check results", "Code scanning alerts"),
        actions=("Import pipeline results",),
        phase=5,
    ),
    IntegrationDefinition(
        key="vulnerability_feeds",
        name="NVD, CISA KEV and FIRST EPSS",
        provider="NIST, CISA and FIRST",
        category=Category.VULNERABILITY_DATA,
        auth_method="Public APIs; an NVD API key raises the rate limit",
        real_provenance=Provenance.REAL_EXTERNAL,
        permissions=("Public read",),
        prerequisites=(_p(K.CREDENTIAL, "An NVD API key (free)"),),
        settings=("nvd_api_key",),
        data_sources=("CVE records", "Known exploited vulnerabilities", "Exploit prediction"),
        actions=("Enrich findings",),
        phase=4,
    ),
)

BY_KEY: dict[str, IntegrationDefinition] = {d.key: d for d in DEFINITIONS}


def adapter_for(definition: IntegrationDefinition) -> Adapter:
    """Phase 1: real integrations report what is missing; the rest are labelled simulations."""
    if definition.simulated_until_real:
        return SimulatedAdapter(definition)
    return PendingAdapter(definition)
