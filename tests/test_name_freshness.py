from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nethound_identity import InterfaceScope
from nethound_models import AssetRef, Confidence
from nethound_names import (
    NameObservation, NameProtocolContext, NameType,
    derive_current_names, normalize_name,
)


NOW = datetime(2026, 9, 3, 6, 0, tzinfo=timezone.utc)


def observed(name="host.example", *, kind=NameType.HOSTNAME, at=NOW,
             expires=None, success=True, context=None):
    return NameObservation(
        session_id=uuid4(), asset_id=uuid4(), asset=AssetRef(ip_address="192.0.2.2"),
        name_type=kind, name=name if success else None,
        normalized_name=normalize_name(kind, name) if success else None,
        source="synthetic", interface=None,
        interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        observed_at=at, reliability=Confidence.MEDIUM, success=success,
        error_type=None if success else "timeout",
        error_message=None if success else "deadline expired",
        expires_at=expires, protocol_context=context,
    )


def test_unexpired_explicit_ttl_observation_is_current():
    item = observed(expires=NOW + timedelta(seconds=60))
    result = derive_current_names([item], evaluated_at=NOW, ttl_by_name_type={})
    assert result[0].observation is item and not result[0].stale


def test_expiration_boundary_is_stale_and_history_is_unchanged():
    item = observed(expires=NOW + timedelta(seconds=60))
    result = derive_current_names(
        [item], evaluated_at=NOW + timedelta(seconds=60),
        ttl_by_name_type={}, include_stale=True,
    )
    assert result[0].stale
    assert item.expires_at == NOW + timedelta(seconds=60)


def test_stale_is_omitted_by_default_and_optionally_included():
    item = observed(expires=NOW)
    assert derive_current_names([item], evaluated_at=NOW, ttl_by_name_type={}) == ()
    assert derive_current_names(
        [item], evaluated_at=NOW, ttl_by_name_type={}, include_stale=True
    )[0].stale


def test_ttl_zero_is_immediately_stale():
    item = observed(
        expires=NOW, context=NameProtocolContext(ttl_seconds=0),
    )
    assert derive_current_names([item], evaluated_at=NOW, ttl_by_name_type={}) == ()


def test_missing_protocol_ttl_uses_name_type_fallback():
    item = observed()
    policy = {NameType.HOSTNAME: timedelta(minutes=5)}
    assert derive_current_names([item], evaluated_at=NOW + timedelta(minutes=4), ttl_by_name_type=policy)
    assert not derive_current_names([item], evaluated_at=NOW + timedelta(minutes=5), ttl_by_name_type=policy)


def test_missing_ttl_and_fallback_remains_current_without_invented_expiry():
    item = observed()
    assert derive_current_names([item], evaluated_at=NOW + timedelta(days=365), ttl_by_name_type={})
    assert item.expires_at is None


def test_failed_observation_does_not_erase_or_refresh_success():
    success = observed(expires=NOW + timedelta(minutes=1))
    failure = observed(success=False, at=NOW + timedelta(seconds=30))
    result = derive_current_names(
        [success, failure], evaluated_at=NOW + timedelta(seconds=45), ttl_by_name_type={}
    )
    assert [item.observation for item in result] == [success]


def test_multiple_current_names_are_retained_without_preference():
    first = observed("alpha.example")
    second = observed("beta.example")
    result = derive_current_names([second, first], evaluated_at=NOW, ttl_by_name_type={})
    assert {item.observation.name for item in result} == {"alpha.example", "beta.example"}


def test_current_view_order_is_deterministic():
    first, second = observed("alpha.example"), observed("beta.example")
    forward = derive_current_names([first, second], evaluated_at=NOW, ttl_by_name_type={})
    reverse = derive_current_names([second, first], evaluated_at=NOW, ttl_by_name_type={})
    assert forward == reverse


def test_future_successful_observation_is_excluded():
    future = observed(at=NOW + timedelta(seconds=1))
    assert derive_current_names(
        [future], evaluated_at=NOW, ttl_by_name_type={}
    ) == ()


def test_future_observation_is_not_stale_history_when_stale_is_included():
    future = observed(
        at=NOW + timedelta(minutes=1), expires=NOW + timedelta(minutes=2)
    )
    assert derive_current_names(
        [future], evaluated_at=NOW, ttl_by_name_type={}, include_stale=True
    ) == ()


def test_current_and_future_mixture_returns_only_current_evidence():
    current = observed("current.example", at=NOW)
    future = observed("future.example", at=NOW + timedelta(seconds=1))
    result = derive_current_names(
        [future, current], evaluated_at=NOW, ttl_by_name_type={}
    )
    assert [item.observation for item in result] == [current]


def test_observation_at_exact_evaluation_time_is_eligible():
    item = observed(at=NOW)
    result = derive_current_names([item], evaluated_at=NOW, ttl_by_name_type={})
    assert [entry.observation for entry in result] == [item]


def test_future_observation_with_fallback_ttl_is_excluded():
    future = observed(at=NOW + timedelta(minutes=1))
    assert derive_current_names(
        [future], evaluated_at=NOW,
        ttl_by_name_type={NameType.HOSTNAME: timedelta(hours=1)},
        include_stale=True,
    ) == ()


def test_future_filter_preserves_deterministic_ordering_of_eligible_names():
    first = observed("alpha.example", at=NOW)
    second = observed("beta.example", at=NOW)
    future = observed("future.example", at=NOW + timedelta(seconds=1))
    forward = derive_current_names(
        [future, second, first], evaluated_at=NOW, ttl_by_name_type={}
    )
    reverse = derive_current_names(
        [first, second, future], evaluated_at=NOW, ttl_by_name_type={}
    )
    assert forward == reverse


@pytest.mark.parametrize(
    "evaluated_at",
    [datetime(2026, 9, 3), datetime(2026, 9, 3, tzinfo=timezone(timedelta(hours=1)))],
)
def test_current_view_requires_strict_utc(evaluated_at):
    with pytest.raises(ValueError):
        derive_current_names([], evaluated_at=evaluated_at, ttl_by_name_type={})


def test_fallback_policy_rejects_invalid_keys_and_values():
    with pytest.raises(TypeError):
        derive_current_names([], evaluated_at=NOW, ttl_by_name_type={"hostname": timedelta(1)})
    with pytest.raises(ValueError):
        derive_current_names([], evaluated_at=NOW, ttl_by_name_type={NameType.HOSTNAME: timedelta(-1)})
