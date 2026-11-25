"""The adapter interface and the rules that keep integration status honest (ADR-0032).

An integration is only ever "connected" because an authenticated connection test against the real
provider passed. A simulated adapter can report that it works, but its status is SIMULATED and its
data is labelled SIMULATED: it can never produce a real provenance.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from app.core.config import Settings
from app.core.provenance import REAL_PROVENANCES, Provenance


class IntegrationStatus(StrEnum):
    NOT_CONFIGURED = "not_configured"  # settings or prerequisites are missing
    NOT_VERIFIED = "not_verified"  # configured, but no live connection test has passed yet
    CONNECTED = "connected"  # the last live connection test passed
    ERROR = "error"  # the last live connection test failed
    SIMULATED = "simulated"  # a labelled simulation stands in for the real provider


class AdapterMode(StrEnum):
    REAL = "real"
    SIMULATED = "simulated"


class Category(StrEnum):
    CLOUD = "cloud"
    IDENTITY = "identity"
    SIEM = "siem"
    ENDPOINT = "endpoint"
    AI = "ai"
    DEVSECOPS = "devsecops"
    VULNERABILITY_DATA = "vulnerability_data"


class PrerequisiteKind(StrEnum):
    ACCOUNT = "account"
    LICENSE = "license"
    CREDENTIAL = "credential"
    PERMISSION = "permission"
    SETTING = "setting"


@dataclass(frozen=True)
class Prerequisite:
    kind: PrerequisiteKind
    text: str


@dataclass(frozen=True)
class IntegrationDefinition:
    """What an integration is and what it needs. Static: lives in code, reviewed like code."""

    key: str
    name: str
    provider: str
    category: Category
    auth_method: str
    # The provenance its data will carry once a live connection test passes.
    real_provenance: Provenance
    # The least privilege the integration asks for, in the provider's own terms.
    permissions: tuple[str, ...]
    prerequisites: tuple[Prerequisite, ...]
    # Settings (app.core.config.Settings field names) that must be set to attempt a live test.
    settings: tuple[str, ...]
    data_sources: tuple[str, ...]
    actions: tuple[str, ...]
    phase: int  # the build phase that delivers the live adapter
    simulated_until_real: bool = False  # no authorised tenant: ships as a labelled simulation
    notes: str = ""

    def __post_init__(self) -> None:
        if self.real_provenance not in REAL_PROVENANCES | {Provenance.LOCAL}:
            raise ValueError(f"{self.key}: real_provenance must be a real or local provenance")


@dataclass(frozen=True)
class ConnectionResult:
    ok: bool
    status: IntegrationStatus
    provenance: Provenance
    detail: str
    missing: tuple[str, ...] = ()
    granted_permissions: tuple[str, ...] = field(default=())


class Adapter(Protocol):
    definition: IntegrationDefinition
    mode: AdapterMode

    def test_connection(self, settings: Settings) -> ConnectionResult: ...


class IntegrityError(RuntimeError):
    """An adapter tried to report a status its mode cannot have."""


def check_result(adapter: Adapter, result: ConnectionResult) -> ConnectionResult:
    """Refuse any result that would overstate what an adapter proved (ADR-0032)."""
    if adapter.mode is AdapterMode.SIMULATED:
        if result.status is not IntegrationStatus.SIMULATED:
            raise IntegrityError(f"{adapter.definition.key}: a simulation must report SIMULATED")
        if result.provenance is not Provenance.SIMULATED:
            raise IntegrityError(f"{adapter.definition.key}: simulated data must be SIMULATED")
    if result.status is IntegrationStatus.CONNECTED:
        if adapter.mode is not AdapterMode.REAL or not result.ok:
            raise IntegrityError(f"{adapter.definition.key}: only a passing live test connects")
        if result.provenance is not adapter.definition.real_provenance:
            raise IntegrityError(f"{adapter.definition.key}: wrong provenance for live data")
    if result.provenance in REAL_PROVENANCES and result.status is not IntegrationStatus.CONNECTED:
        raise IntegrityError(f"{adapter.definition.key}: real provenance without a connection")
    return result


def missing_settings(definition: IntegrationDefinition, settings: Settings) -> tuple[str, ...]:
    """The PALISADE_* variables still unset for this integration."""
    return tuple(
        f"PALISADE_{name.upper()}" for name in definition.settings if not getattr(settings, name)
    )


@dataclass
class PendingAdapter:
    """A real integration whose live client arrives in a later phase.

    It reports exactly what is missing; once everything is set it says the live test is not built
    yet. It never claims a connection.
    """

    definition: IntegrationDefinition
    mode: AdapterMode = AdapterMode.REAL

    def test_connection(self, settings: Settings) -> ConnectionResult:
        missing = missing_settings(self.definition, settings)
        if missing:
            return ConnectionResult(
                ok=False,
                status=IntegrationStatus.NOT_CONFIGURED,
                provenance=Provenance.LOCAL,
                detail="Settings missing: " + ", ".join(missing) + ".",
                missing=missing,
            )
        start = "Configured." if self.definition.settings else "No settings are needed here."
        return ConnectionResult(
            ok=False,
            status=IntegrationStatus.NOT_VERIFIED,
            provenance=Provenance.LOCAL,
            detail=(
                f"{start} The live connection test arrives in Phase {self.definition.phase}; "
                "until then nothing is read from this provider."
            ),
        )


@dataclass
class SimulatedAdapter:
    """A labelled stand-in for a provider with no authorised tenant."""

    definition: IntegrationDefinition
    mode: AdapterMode = AdapterMode.SIMULATED

    def test_connection(self, settings: Settings) -> ConnectionResult:
        return ConnectionResult(
            ok=True,
            status=IntegrationStatus.SIMULATED,
            provenance=Provenance.SIMULATED,
            detail=(
                f"Simulated. No authorised {self.definition.provider} tenant is connected; every "
                "record from this integration is labelled SIMULATED."
            ),
        )


AdapterFactory = Callable[[IntegrationDefinition], Adapter]
