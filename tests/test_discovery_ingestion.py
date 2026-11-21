import ipaddress
import sqlite3
from datetime import datetime, timezone
from uuid import uuid4

import pytest

from nethound_discovery import (
    ActiveDiscoveryAuthorization, ActiveDiscoveryCapability, ArpCollector,
    ArpDiscoveryOrchestrator, CollectionStatus, DiscoveryError,
    DiscoveryErrorType, DiscoveryRunResult, RawArpReply,
)
from nethound_identity import AssetStatus, IdentifierType, InterfaceScope
from nethound_models import ScanStatus
from nethound_persistence import (
    AssetRepository, IdentityRepository, ObservationRepository, SessionRepository,
    V4Database,
)


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)


class FakeTransport:
    def __init__(self, replies=(), error=None):
        self.replies, self.error, self.calls = replies, error, []

    def exchange(self, target, interface, authorization):
        self.calls.append(target)
        for item in self.replies:
            yield item
        if self.error:
            raise self.error


@pytest.fixture
def db(tmp_path):
    database = V4Database(tmp_path / "phase5-v4.db")
    database.initialize()
    return database


def authorization(scope="192.168.50.0/24"):
    return ActiveDiscoveryAuthorization(
        uuid4(), NOW, frozenset({ActiveDiscoveryCapability.ARP}),
        (ipaddress.ip_network(scope),), "test authorization",
    )


def orchestrator(db, replies=(), error=None, **repositories):
    transport = FakeTransport(replies, error)
    collector = ArpCollector(transport, clock=lambda: NOW)
    runner = ArpDiscoveryOrchestrator(db, collector, clock=lambda: NOW, **repositories)
    return runner, transport


def table_count(db, table):
    c = db.connect()
    try:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    finally:
        c.close()


def test_preflight_rejection_persists_nothing_and_returns_no_session(db):
    for target in ("192.168.50.10/24", "192.168.51.0/24"):
        runner, transport = orchestrator(db)
        result = runner.run(target, "eth0", authorization())
        assert result.session_id is None
        assert result.status is None
        assert transport.calls == []
    assert table_count(db, "sessions") == 0
    assert table_count(db, "assets") == 0
    assert table_count(db, "observation_entities") == 0


def test_authorized_subnet_and_host_scope_are_accepted(db):
    runner, _ = orchestrator(db)
    result = runner.run("192.168.50.20/32", None, authorization("192.168.0.0/16"))
    assert result.status is ScanStatus.COMPLETED
    assert result.session_id is not None


def test_zero_replies_complete_session_without_negative_facts(db):
    runner, _ = orchestrator(db)
    result = runner.run("192.168.50.0/24", "eth0", authorization())
    session = SessionRepository(db).get_scan_session(result.session_id)
    assert result.status is session.status is ScanStatus.COMPLETED
    assert result.discovered_asset_ids == result.arp_observation_ids == result.identifier_observation_ids == ()
    assert table_count(db, "observation_entities") == 0


def test_accepted_run_persists_authorization_metadata(db):
    auth = authorization()
    runner, _ = orchestrator(db)
    result = runner.run("192.168.50.20/32", "eth0", auth)
    config = SessionRepository(db).get_scan_session(result.session_id).configuration
    assert config == {
        "requested_target": "192.168.50.20/32",
        "canonical_target": "192.168.50.20/32",
        "authorization_id": str(auth.authorization_id),
        "authorization_granted_at": auth.granted_at.isoformat(),
        "capability": "arp",
        "authorization_ipv4_networks": ["192.168.50.0/24"],
    }


def test_reply_ingestion_persists_asset_fact_identifiers_and_lineage(db):
    runner, _ = orchestrator(db, [RawArpReply("192.168.50.10", "00:11:22:33:44:55")])
    result = runner.run("192.168.50.0/24", "eth0", authorization())
    assert result.status is ScanStatus.COMPLETED
    assert len(result.discovered_asset_ids) == len(result.arp_observation_ids) == 1
    assert len(result.identifier_observation_ids) == 2
    asset = AssetRepository(db).get(result.discovered_asset_ids[0])
    observation = ObservationRepository(db).get(result.arp_observation_ids[0])
    identifiers = [IdentityRepository(db).get_identifier(item) for item in result.identifier_observation_ids]
    assert asset.status is AssetStatus.PROVISIONAL
    assert observation.observation_type == "arp_reply"
    assert observation.asset.mac_address == "00:11:22:33:44:55"
    assert {item.identifier_type for item in identifiers} == {IdentifierType.MAC_ADDRESS, IdentifierType.IP_ADDRESS}
    assert all(item.interface == "eth0" and item.interface_scope is InterfaceScope.COLLECTION_INTERFACE for item in identifiers)
    assert all(item.derived_from_observation_ids == (observation.observation_id,) for item in identifiers)
    assert table_count(db, "correlation_results") == 0


def test_partial_batch_persists_only_valid_replies_and_marks_partial(db):
    runner, _ = orchestrator(db, [
        RawArpReply("192.168.50.10", "00:11:22:33:44:55"),
        RawArpReply("bad", "bad"),
        RawArpReply("192.168.50.11", "00:11:22:33:44:66"),
    ])
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.status is ScanStatus.PARTIAL
    assert len(result.arp_observation_ids) == 2
    assert len(result.identifier_observation_ids) == 4
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.PARTIAL


def test_permission_failure_marks_failed_and_creates_no_facts(db):
    runner, _ = orchestrator(db, error=PermissionError("root required"))
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.status is ScanStatus.FAILED
    assert result.errors[0].error_type is DiscoveryErrorType.PERMISSION_DENIED
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.FAILED
    assert table_count(db, "assets") == table_count(db, "observation_entities") == 0


def test_stable_mac_two_ips_creates_one_asset_and_two_identifier_pairs(db):
    runner, _ = orchestrator(db, [
        RawArpReply("192.168.50.10", "00:11:22:33:44:55"),
        RawArpReply("192.168.50.11", "00:11:22:33:44:55"),
    ])
    result = runner.run("192.168.50.0/24", "eth0", authorization())
    assert len(result.discovered_asset_ids) == 1
    identifiers = [IdentityRepository(db).get_identifier(item) for item in result.identifier_observation_ids]
    assert len([i for i in identifiers if i.identifier_type is IdentifierType.MAC_ADDRESS]) == 2
    assert len([i for i in identifiers if i.identifier_type is IdentifierType.IP_ADDRESS]) == 2
    assert all(len(item.derived_from_observation_ids) == 1 for item in identifiers)


def test_stable_grouping_precedes_ip_conflict_rule(db):
    runner, _ = orchestrator(db, [
        RawArpReply("192.168.50.10", "00:11:22:33:44:55"),
        RawArpReply("192.168.50.11", "00:11:22:33:44:55"),
        RawArpReply("192.168.50.11", "10:11:22:33:44:66"),
    ])
    result = runner.run("192.168.50.0/24", "eth0", authorization())
    assert len(result.discovered_asset_ids) == 2
    identifiers = IdentityRepository(db).list_identifiers_for_asset(result.discovered_asset_ids[0])
    all_counts = sorted(len(IdentityRepository(db).list_identifiers_for_asset(a)) for a in result.discovered_asset_ids)
    assert all_counts == [2, 4]


def test_nonstable_same_ip_conflicting_macs_are_separate_candidates(db):
    runner, _ = orchestrator(db, [
        RawArpReply("192.168.50.10", "02:11:22:33:44:55"),
        RawArpReply("192.168.50.10", "06:11:22:33:44:66"),
    ])
    result = runner.run("192.168.50.0/24", "eth0", authorization())
    assert len(result.discovered_asset_ids) == 2


def test_same_stable_mac_in_two_sessions_gets_distinct_assets(db):
    ids = []
    for _ in range(2):
        runner, _ = orchestrator(db, [RawArpReply("192.168.50.10", "00:11:22:33:44:55")])
        ids.append(runner.run("192.168.50.0/24", None, authorization()).discovered_asset_ids[0])
    assert ids[0] != ids[1]


class FailingObservationRepository(ObservationRepository):
    def add(self, *args, **kwargs):
        raise sqlite3.IntegrityError("injected persistence failure")


def test_persistence_failure_rolls_back_batch_and_marks_session_failed(db):
    runner, _ = orchestrator(
        db, [RawArpReply("192.168.50.10", "00:11:22:33:44:55")],
        observation_repository=FailingObservationRepository(db),
    )
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.status is ScanStatus.FAILED
    assert any(error.error_type is DiscoveryErrorType.PERSISTENCE_ERROR for error in result.errors)
    assert table_count(db, "assets") == table_count(db, "observation_entities") == 0
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.FAILED


class FailingFinalizationSessionRepository(SessionRepository):
    def update_scan_session(self, session, **kwargs):
        if session.status is ScanStatus.FAILED:
            raise sqlite3.OperationalError("cannot finalize")
        return super().update_scan_session(session, **kwargs)


def test_failed_session_finalization_uses_specific_error(db):
    runner, _ = orchestrator(
        db, error=PermissionError("root required"),
        session_repository=FailingFinalizationSessionRepository(db),
    )
    result = runner.run("192.168.50.0/24", None, authorization())
    assert any(error.error_type is DiscoveryErrorType.SESSION_FINALIZATION_ERROR for error in result.errors)
    assert result.status is ScanStatus.RUNNING
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.RUNNING


@pytest.mark.parametrize("interface", ["", "   ", 42])
def test_invalid_interface_preflight_persists_nothing(db, interface):
    runner, transport = orchestrator(
        db, [RawArpReply("192.168.50.10", "00:11:22:33:44:55")]
    )
    result = runner.run("192.168.50.0/24", interface, authorization())
    assert result.session_id is None
    assert result.status is None
    assert result.errors[0].error_type is DiscoveryErrorType.INVALID_INTERFACE
    assert transport.calls == []
    assert table_count(db, "sessions") == 0
    assert table_count(db, "assets") == 0
    assert table_count(db, "observation_entities") == 0


def test_authorization_network_audit_metadata_is_sorted(db):
    auth = ActiveDiscoveryAuthorization(
        uuid4(), NOW, frozenset({ActiveDiscoveryCapability.ARP}),
        (ipaddress.ip_network("192.168.50.0/24"),
         ipaddress.ip_network("10.0.0.0/8")), "test authorization",
    )
    runner, transport = orchestrator(db)
    result = runner.run("192.168.50.20/32", " eth0 ", auth)
    session = SessionRepository(db).get_scan_session(result.session_id)
    assert session.interface == "eth0"
    assert session.configuration["authorization_ipv4_networks"] == [
        "10.0.0.0/8", "192.168.50.0/24"
    ]
    assert len(transport.calls) == 1


def test_persistence_and_finalization_failure_reports_running_state(db):
    runner, _ = orchestrator(
        db, [RawArpReply("192.168.50.10", "00:11:22:33:44:55")],
        observation_repository=FailingObservationRepository(db),
        session_repository=FailingFinalizationSessionRepository(db),
    )
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.status is ScanStatus.RUNNING
    assert any(e.error_type is DiscoveryErrorType.PERSISTENCE_ERROR for e in result.errors)
    assert any(e.error_type is DiscoveryErrorType.SESSION_FINALIZATION_ERROR for e in result.errors)
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.RUNNING


class FailingPendingInsertSessionRepository(SessionRepository):
    def add_scan_session(self, session, **kwargs):
        raise sqlite3.OperationalError("pending insert failed")


class FailingRunningTransitionSessionRepository(SessionRepository):
    def update_scan_session(self, session, **kwargs):
        if session.status is ScanStatus.RUNNING:
            raise sqlite3.OperationalError("running transition failed")
        return super().update_scan_session(session, **kwargs)


class FailingRunningAndFailedTransitionSessionRepository(SessionRepository):
    def update_scan_session(self, session, **kwargs):
        if session.status in {ScanStatus.RUNNING, ScanStatus.FAILED}:
            raise sqlite3.OperationalError(f"{session.status.value} transition failed")
        return super().update_scan_session(session, **kwargs)


def test_pending_insert_failure_returns_no_session_and_persists_no_row(db):
    runner, transport = orchestrator(
        db,
        session_repository=FailingPendingInsertSessionRepository(db),
    )
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.session_id is None
    assert result.status is None
    assert result.errors[0].error_type is DiscoveryErrorType.PERSISTENCE_ERROR
    assert table_count(db, "sessions") == 0
    assert transport.calls == []


def test_running_transition_failure_can_finalize_pending_as_failed(db):
    runner, transport = orchestrator(
        db,
        session_repository=FailingRunningTransitionSessionRepository(db),
    )
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.session_id is not None
    assert result.status is ScanStatus.FAILED
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.FAILED
    assert [error.error_type for error in result.errors] == [
        DiscoveryErrorType.PERSISTENCE_ERROR
    ]
    assert transport.calls == []


def test_running_and_failed_transition_failures_report_persisted_pending(db):
    runner, transport = orchestrator(
        db,
        session_repository=FailingRunningAndFailedTransitionSessionRepository(db),
    )
    result = runner.run("192.168.50.0/24", None, authorization())
    assert result.session_id is not None
    assert result.status is ScanStatus.PENDING
    assert SessionRepository(db).get_scan_session(result.session_id).status is ScanStatus.PENDING
    assert [error.error_type for error in result.errors] == [
        DiscoveryErrorType.PERSISTENCE_ERROR,
        DiscoveryErrorType.SESSION_FINALIZATION_ERROR,
    ]
    assert transport.calls == []


@pytest.mark.parametrize("invalid_authorization", [None, object()])
def test_invalid_authorization_preflight_creates_no_session_or_transport_call(
    db, invalid_authorization
):
    runner, transport = orchestrator(db)
    result = runner.run("192.168.50.0/24", None, invalid_authorization)
    assert result.session_id is None
    assert result.status is None
    assert result.errors[0].error_type is DiscoveryErrorType.AUTHORIZATION_REQUIRED
    assert table_count(db, "sessions") == 0
    assert transport.calls == []


def test_discovery_run_result_accepts_preflight_failure_without_session():
    error = DiscoveryError(DiscoveryErrorType.INVALID_TARGET, "invalid target")
    result = DiscoveryRunResult(None, None, (), (), (), (error,))
    assert result.session_id is result.status is None


def test_discovery_run_result_without_session_rejects_status_or_persisted_ids():
    with pytest.raises(ValueError, match="without a session cannot have a status"):
        DiscoveryRunResult(None, ScanStatus.FAILED, (), (), (), ())
    with pytest.raises(ValueError, match="cannot contain persisted IDs"):
        DiscoveryRunResult(None, None, (uuid4(),), (), (), ())


def test_discovery_run_result_with_session_requires_uuid_and_scan_status():
    with pytest.raises(TypeError, match="session_id"):
        DiscoveryRunResult("not-a-uuid", ScanStatus.RUNNING, (), (), (), ())
    with pytest.raises(TypeError, match="ScanStatus"):
        DiscoveryRunResult(uuid4(), None, (), (), (), ())


@pytest.mark.parametrize(
    "field_values",
    [
        ([uuid4()], (), (), ()),
        ((), ("not-a-uuid",), (), ()),
        ((), (), [uuid4()], ()),
        ((), (), (), (object(),)),
    ],
)
def test_discovery_run_result_requires_typed_tuples(field_values):
    with pytest.raises(TypeError):
        DiscoveryRunResult(
            uuid4(), ScanStatus.RUNNING,
            field_values[0], field_values[1], field_values[2], field_values[3],
        )
