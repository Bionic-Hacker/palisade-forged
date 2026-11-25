"""The integration framework cannot overstate what it proved (ADR-0032)."""

from __future__ import annotations

from dataclasses import dataclass, replace

import pytest

from app.core.config import Settings
from app.core.provenance import REAL_PROVENANCES, Provenance
from app.integrations import catalogue
from app.integrations.base import (
    AdapterMode,
    ConnectionResult,
    IntegrationDefinition,
    IntegrationStatus,
    IntegrityError,
    PendingAdapter,
    SimulatedAdapter,
    check_result,
)
from tests.conftest import make_settings

pytestmark = pytest.mark.security

AWS = catalogue.BY_KEY["aws_security"]
SOPHOS = catalogue.BY_KEY["sophos_central"]


@dataclass
class _Fake:
    definition: IntegrationDefinition
    mode: AdapterMode
    result: ConnectionResult

    def test_connection(self, settings: Settings) -> ConnectionResult:
        return self.result


def _result(status: IntegrationStatus, provenance: Provenance, *, ok: bool) -> ConnectionResult:
    return ConnectionResult(ok=ok, status=status, provenance=provenance, detail="x")


def test_a_simulation_can_never_report_connected() -> None:
    fake = _Fake(
        SOPHOS,
        AdapterMode.SIMULATED,
        _result(IntegrationStatus.CONNECTED, Provenance.SIMULATED, ok=True),
    )
    with pytest.raises(IntegrityError):
        check_result(fake, fake.result)


def test_a_simulation_can_never_label_data_real() -> None:
    for provenance in REAL_PROVENANCES | {Provenance.LOCAL}:
        result = _result(IntegrationStatus.SIMULATED, provenance, ok=True)
        with pytest.raises(IntegrityError):
            check_result(_Fake(SOPHOS, AdapterMode.SIMULATED, result), result)


def test_only_a_passing_live_test_connects() -> None:
    failed = _result(IntegrationStatus.CONNECTED, Provenance.REAL_AWS, ok=False)
    with pytest.raises(IntegrityError):
        check_result(_Fake(AWS, AdapterMode.REAL, failed), failed)
    passed = _result(IntegrationStatus.CONNECTED, Provenance.REAL_AWS, ok=True)
    assert check_result(_Fake(AWS, AdapterMode.REAL, passed), passed) is passed


def test_live_data_carries_the_integrations_own_provenance() -> None:
    wrong = _result(IntegrationStatus.CONNECTED, Provenance.REAL_AZURE, ok=True)
    with pytest.raises(IntegrityError):
        check_result(_Fake(AWS, AdapterMode.REAL, wrong), wrong)


def test_real_provenance_requires_a_connection() -> None:
    result = _result(IntegrationStatus.NOT_VERIFIED, Provenance.REAL_AWS, ok=False)
    with pytest.raises(IntegrityError):
        check_result(_Fake(AWS, AdapterMode.REAL, result), result)


def test_a_definition_cannot_promise_simulated_or_demo_data_as_real() -> None:
    with pytest.raises(ValueError, match="real or local"):
        replace(AWS, real_provenance=Provenance.SIMULATED)


def test_pending_adapters_name_every_missing_setting_and_never_connect() -> None:
    result = PendingAdapter(AWS).test_connection(make_settings())
    assert result.status is IntegrationStatus.NOT_CONFIGURED
    assert result.missing == ("PALISADE_AWS_SECURITY_ROLE_ARN",)
    configured = make_settings(aws_security_role_arn="arn:aws:iam::123456789012:role/palisade")
    result = PendingAdapter(AWS).test_connection(configured)
    assert result.status is IntegrationStatus.NOT_VERIFIED
    assert not result.ok


def test_every_adapter_in_the_catalogue_passes_its_own_integrity_check() -> None:
    settings = make_settings()
    for definition in catalogue.DEFINITIONS:
        adapter = catalogue.adapter_for(definition)
        check_result(adapter, adapter.test_connection(settings))


def test_providers_without_an_authorised_tenant_are_simulations() -> None:
    simulated = {d.key for d in catalogue.DEFINITIONS if d.simulated_until_real}
    assert simulated == {"defender_endpoint", "sophos_central", "connectwise_rmm"}
    for key in simulated:
        assert isinstance(catalogue.adapter_for(catalogue.BY_KEY[key]), SimulatedAdapter)


def test_registry_keys_are_unique_and_settings_exist() -> None:
    assert len(catalogue.BY_KEY) == len(catalogue.DEFINITIONS)
    fields = Settings.model_fields
    for definition in catalogue.DEFINITIONS:
        for name in definition.settings:
            assert name in fields, (definition.key, name)
