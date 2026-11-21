from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nethound_models import AssetRef, Confidence, ScanStatus, ServiceRef
from nethound_observations import (
    FreshnessPolicy,
    Observation,
    ScanSession,
    ServiceObservation,
    ServiceState,
    derive_current_observations,
    derive_current_services,
    resolve_asset_key,
)


BASE = datetime(2026, 8, 29, 10, 0, tzinfo=timezone.utc)
ASSET = AssetRef(asset_id="asset-1", mac_address="00:11:22:33:44:55")
SERVICE_445 = ServiceRef(
    protocol="tcp", port=445, address="192.0.2.10", service_name="smb"
)
POLICY = FreshnessPolicy(service_state_ttl=timedelta(hours=24))


def session(
    *,
    started_at=BASE,
    completed_at=None,
    status=ScanStatus.COMPLETED,
    interface="eth0",
    configuration=None,
):
    if completed_at is None and status not in {ScanStatus.PENDING, ScanStatus.RUNNING}:
        completed_at = started_at + timedelta(minutes=1)
    return ScanSession(
        session_id=uuid4(),
        started_at=started_at,
        completed_at=completed_at,
        status=status,
        target="192.0.2.0/24",
        interface=interface,
        scan_type="tcp_connect",
        configuration={} if configuration is None else configuration,
    )


def service_observation(
    scan_session,
    *,
    timestamp=None,
    state=ServiceState.OPEN,
    success=True,
    service=SERVICE_445,
    asset=ASSET,
    banner=None,
    product=None,
    version=None,
    error_type=None,
):
    return ServiceObservation(
        session_id=scan_session.session_id,
        timestamp=timestamp or scan_session.started_at,
        source="scanner.tcp_connect",
        asset=asset,
        service=service,
        state=state,
        reliability=Confidence.HIGH,
        success=success,
        banner=banner,
        product=product,
        version=version,
        error_type=error_type,
    )


def only_state(result):
    assert len(result) == 1
    return next(iter(result.values()))


def test_later_closed_supersedes_open_and_history_is_unchanged():
    first = session()
    second = session(started_at=BASE + timedelta(hours=1))
    history = [
        service_observation(first, state=ServiceState.OPEN),
        service_observation(second, state=ServiceState.CLOSED),
    ]
    result = derive_current_services(
        [first, second], history, as_of=BASE + timedelta(hours=2), policy=POLICY
    )
    assert only_state(result).state is ServiceState.CLOSED
    assert len(history) == 2
    assert history[0].state is ServiceState.OPEN


def test_failed_observation_does_not_replace_or_refresh_successful_state():
    first = session()
    second = session(started_at=BASE + timedelta(hours=23))
    history = [
        service_observation(first, state=ServiceState.OPEN),
        service_observation(
            second,
            state=ServiceState.UNKNOWN,
            success=False,
            error_type="TimeoutError",
        ),
    ]
    current = derive_current_services(
        [first, second], history, as_of=BASE + timedelta(hours=23), policy=POLICY
    )
    assert only_state(current).state is ServiceState.OPEN
    expired = derive_current_services(
        [first, second], history, as_of=BASE + timedelta(hours=25), policy=POLICY
    )
    assert expired == {}
    assert len(history) == 2


def test_failed_session_does_not_erase_successful_state():
    first = session()
    failed = session(started_at=BASE + timedelta(hours=1), status=ScanStatus.FAILED)
    observations = [
        service_observation(first),
        service_observation(failed, state=ServiceState.CLOSED),
    ]
    assert only_state(
        derive_current_services(
            [first, failed], observations, as_of=BASE + timedelta(hours=2), policy=POLICY
        )
    ).state is ServiceState.OPEN


def test_partial_scan_only_contributes_observations_it_made():
    first = session()
    partial = session(started_at=BASE + timedelta(hours=1), status=ScanStatus.PARTIAL)
    port_80 = ServiceRef(protocol="tcp", port=80, address="192.0.2.10")
    observations = [
        service_observation(first),
        service_observation(partial, service=port_80),
    ]
    current = derive_current_services(
        [first, partial], observations, as_of=BASE + timedelta(hours=2), policy=POLICY
    )
    assert {state.identity.port for state in current.values()} == {80, 445}
    assert next(state for state in current.values() if state.identity.port == 445).state is ServiceState.OPEN


def test_later_banner_supersedes_old_banner():
    first = session()
    second = session(started_at=BASE + timedelta(hours=1))
    observations = [
        service_observation(first, banner="old", product="Samba", version="4.10"),
        service_observation(second, banner="new", product="Samba", version="4.19"),
    ]
    state = only_state(
        derive_current_services(
            [first, second], observations, as_of=BASE + timedelta(hours=2), policy=POLICY
        )
    )
    assert (state.banner, state.product, state.version) == ("new", "Samba", "4.19")


def test_closed_current_state_does_not_carry_old_banner():
    first = session()
    second = session(started_at=BASE + timedelta(hours=1))
    state = only_state(
        derive_current_services(
            [first, second],
            [
                service_observation(first, banner="SMB", product="Samba"),
                service_observation(second, state=ServiceState.CLOSED),
            ],
            as_of=BASE + timedelta(hours=2),
            policy=POLICY,
        )
    )
    assert state.state is ServiceState.CLOSED
    assert state.banner is state.product is state.version is None


def test_stale_state_can_be_omitted_or_included_without_deleting_history():
    scan = session()
    history = [service_observation(scan)]
    as_of = BASE + timedelta(hours=25)
    assert derive_current_services([scan], history, as_of=as_of, policy=POLICY) == {}
    stale = only_state(
        derive_current_services(
            [scan], history, as_of=as_of, policy=POLICY, include_stale=True
        )
    )
    assert stale.stale is True
    assert history[0].state is ServiceState.OPEN


def test_same_timestamp_conflict_returns_unknown_with_provenance():
    first = session()
    second = session()
    opened = service_observation(first, state=ServiceState.OPEN)
    closed = service_observation(second, state=ServiceState.CLOSED)
    state = only_state(
        derive_current_services(
            [first, second], [opened, closed], as_of=BASE, policy=POLICY
        )
    )
    assert state.state is ServiceState.UNKNOWN
    assert state.conflicted is True
    assert set(state.supporting_observation_ids) == {
        opened.observation_id,
        closed.observation_id,
    }


def test_same_timestamp_agreement_is_not_a_conflict():
    first = session()
    second = session()
    state = only_state(
        derive_current_services(
            [first, second],
            [service_observation(first), service_observation(second)],
            as_of=BASE,
            policy=POLICY,
        )
    )
    assert state.state is ServiceState.OPEN
    assert state.conflicted is False
    assert len(state.supporting_observation_ids) == 1


@pytest.mark.parametrize("state", [ServiceState.FILTERED, ServiceState.UNKNOWN])
def test_filtered_and_successful_unknown_are_legitimate_current_states(state):
    scan = session()
    assert only_state(
        derive_current_services(
            [scan], [service_observation(scan, state=state)], as_of=BASE, policy=POLICY
        )
    ).state is state


def test_closed_is_successful_negative_and_failure_is_not_closed():
    scan = session()
    closed = service_observation(scan, state=ServiceState.CLOSED)
    failed = service_observation(
        scan, state=ServiceState.UNKNOWN, success=False, error_type="TimeoutError"
    )
    assert closed.success is True
    assert closed.state is ServiceState.CLOSED
    assert failed.success is False
    assert failed.state is ServiceState.UNKNOWN


def test_different_interfaces_remain_separate():
    wired = session(interface="eth0")
    wireless = session(interface="wlan0")
    current = derive_current_services(
        [wired, wireless],
        [
            service_observation(wired, state=ServiceState.OPEN),
            service_observation(wireless, state=ServiceState.CLOSED),
        ],
        as_of=BASE,
        policy=POLICY,
    )
    assert len(current) == 2
    assert {state.identity.interface for state in current.values()} == {"eth0", "wlan0"}


def test_tcp_and_udp_same_port_are_separate_services():
    scan = session()
    udp = ServiceRef(protocol="udp", port=445, address="192.0.2.10")
    current = derive_current_services(
        [scan],
        [service_observation(scan), service_observation(scan, service=udp)],
        as_of=BASE,
        policy=POLICY,
    )
    assert len(current) == 2
    assert {state.identity.protocol for state in current.values()} == {"tcp", "udp"}


def test_service_observation_owns_product_and_version_not_service_ref():
    scan = session()
    legacy_ref = ServiceRef(
        protocol="tcp", port=445, address="192.0.2.10", product="wrong", version="0"
    )
    state = only_state(
        derive_current_services(
            [scan],
            [
                service_observation(
                    scan, service=legacy_ref, product="Samba", version="4.19"
                )
            ],
            as_of=BASE,
            policy=POLICY,
        )
    )
    assert (state.product, state.version) == ("Samba", "4.19")


def test_asset_resolution_priority_and_randomized_mac_behavior():
    assert resolve_asset_key(AssetRef(asset_id="a", mac_address="00:11:22:33:44:55"), "eth0") == "asset:a"
    assert resolve_asset_key(AssetRef(mac_address="00:11:22:33:44:55"), "eth0") == "mac:00:11:22:33:44:55"
    randomized = AssetRef(mac_address="02:11:22:33:44:55", ip_address="192.0.2.10")
    assert resolve_asset_key(randomized, "eth0") == "ip:eth0:192.0.2.10"
    assert resolve_asset_key(randomized, "wlan0") == "ip:wlan0:192.0.2.10"


def test_ip_change_is_current_state_change_not_history_deletion():
    first = session()
    second = session(started_at=BASE + timedelta(hours=1))
    old = Observation(
        session_id=first.session_id,
        timestamp=BASE,
        source="arp",
        observation_type="ip_address",
        asset=ASSET,
        service=None,
        value="192.0.2.10",
        reliability=Confidence.HIGH,
        success=True,
    )
    new = Observation(
        session_id=second.session_id,
        timestamp=BASE + timedelta(hours=1),
        source="arp",
        observation_type="ip_address",
        asset=ASSET,
        service=None,
        value="192.0.2.20",
        reliability=Confidence.HIGH,
        success=True,
    )
    history = [old, new]
    current = derive_current_observations(
        [first, second], history, as_of=BASE + timedelta(hours=2), ttl_by_type={}
    )
    assert next(iter(current.values())).value == "192.0.2.20"
    assert [item.value for item in history] == ["192.0.2.10", "192.0.2.20"]


def test_generic_stale_observation_expires_without_deletion():
    scan = session()
    item = Observation(
        session_id=scan.session_id,
        timestamp=BASE,
        source="netbios",
        observation_type="hostname",
        asset=ASSET,
        service=None,
        value="host-one",
        reliability=Confidence.MEDIUM,
        success=True,
    )
    history = [item]
    current = derive_current_observations(
        [scan],
        history,
        as_of=BASE + timedelta(days=2),
        ttl_by_type={"hostname": timedelta(days=1)},
    )
    assert current == {}
    assert history == [item]


def test_failed_generic_observation_is_not_negative_or_current():
    scan = session()
    failed = Observation(
        session_id=scan.session_id,
        timestamp=BASE,
        source="arp",
        observation_type="host_presence",
        asset=ASSET,
        service=None,
        value=None,
        reliability=Confidence.HIGH,
        success=False,
        error_type="PermissionError",
    )
    assert derive_current_observations(
        [scan], [failed], as_of=BASE, ttl_by_type={}
    ) == {}
    assert failed.success is False


def test_scan_session_configuration_is_defensively_copied():
    original = {"ports": [80, 445]}
    scan = session(configuration=original)
    original["ports"].append(3389)
    assert scan.configuration == {"ports": [80, 445]}


def test_scan_session_completion_validation():
    with pytest.raises(ValueError, match="terminal"):
        ScanSession(
            session_id=uuid4(),
            started_at=BASE,
            completed_at=None,
            status=ScanStatus.COMPLETED,
            target="192.0.2.0/24",
            interface="eth0",
            scan_type="tcp_connect",
            configuration={},
        )
    with pytest.raises(ValueError, match="cannot have completed_at"):
        session(status=ScanStatus.RUNNING, completed_at=BASE + timedelta(minutes=1))
    with pytest.raises(ValueError, match="cannot precede"):
        session(started_at=BASE, completed_at=BASE - timedelta(seconds=1))


def test_scan_session_rejects_naive_and_non_utc_times():
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        session(started_at=datetime(2026, 8, 29, 10, 0))
    non_utc = datetime(2026, 8, 29, 18, 0, tzinfo=timezone(timedelta(hours=8)))
    with pytest.raises(ValueError, match="zero offset"):
        session(started_at=non_utc)


def test_partial_and_failed_sessions_may_record_error_summary():
    for status in (ScanStatus.PARTIAL, ScanStatus.FAILED):
        scan = ScanSession(
            session_id=uuid4(),
            started_at=BASE,
            completed_at=BASE + timedelta(minutes=1),
            status=status,
            target="192.0.2.0/24",
            interface="eth0",
            scan_type="tcp_connect",
            configuration={},
            error_summary="some targets could not be assessed",
        )
        assert scan.error_summary is not None


def test_service_failure_requires_unknown_and_error_information():
    scan = session()
    with pytest.raises(ValueError, match="require error"):
        service_observation(scan, state=ServiceState.UNKNOWN, success=False)
    with pytest.raises(ValueError, match="must use UNKNOWN"):
        service_observation(
            scan, state=ServiceState.CLOSED, success=False, error_type="OSError"
        )


def test_non_open_service_cannot_claim_banner_or_version():
    scan = session()
    with pytest.raises(ValueError, match="require an OPEN"):
        service_observation(scan, state=ServiceState.CLOSED, banner="stale")
