import sqlite3
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nethound_identity import (
    Asset, AssetStatus, Confidence, CorrelationDecision, CorrelationPolicy,
    CorrelationResult, CorrelationSignal, CorrelationSignalFamily,
    CorrelationSignalType, IdentifierObservation, IdentifierType,
    InterfaceScope, SignalDirection, SignalStrength,
    propose_asset_correlation,
)
from nethound_models import AssetRef, ScanStatus, ServiceRef
from nethound_observations import Observation, ScanSession, ServiceObservation, ServiceState
from nethound_persistence import (
    IDENTITY_ENGINE_VERSION, AssetRepository, CorrelationRepository,
    IdentityRepository, ObservationRepository, SessionRepository, V4Database,
)
from nethound_persistence.migrations import MIGRATION_001, MIGRATION_002, TABLES
from nethound_persistence.migrations import Migration
from nethound_persistence.repositories import PersistenceIntegrityError
from nethound_persistence.serialization import json_to_db


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    db = V4Database(tmp_path / "nethound_v4.db")
    db.initialize()
    return db


def asset(label="asset"):
    return Asset(uuid4(), NOW, AssetStatus.ACTIVE, label)


def scan(status=ScanStatus.COMPLETED, **changes):
    terminal = status in {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.CANCELLED}
    values = dict(
        session_id=uuid4(), started_at=NOW, completed_at=NOW + timedelta(minutes=1) if terminal else None,
        status=status, target="192.0.2.0/24", interface="eth0",
        scan_type="tcp_connect", configuration={"ports": [80, 445]},
        error_summary="partial" if status in {ScanStatus.PARTIAL, ScanStatus.FAILED} else None,
    )
    values.update(changes)
    return ScanSession(**values)


def setup_asset_session(db, session_status=ScanStatus.COMPLETED):
    a, s = asset(), scan(session_status)
    AssetRepository(db).add(a)
    SessionRepository(db).add_scan_session(s)
    return a, s


def generic(s, ref=None, value=None):
    return Observation(
        s.session_id, NOW, "test", "host_presence",
        ref or AssetRef(asset_id="legacy-7", mac_address="aa:bb:cc:dd:ee:ff", ip_address="192.0.2.8", hostname="host"),
        None, {"seen": True} if value is None else value, Confidence.HIGH, True,
    )


def service(s, ref=None, state=ServiceState.OPEN):
    return ServiceObservation(
        s.session_id, NOW, "tcp", ref or AssetRef(ip_address="192.0.2.8"),
        ServiceRef("tcp", 445, "192.0.2.8", "smb"), state,
        Confidence.HIGH, True, "SMB" if state is ServiceState.OPEN else None,
        "Samba" if state is ServiceState.OPEN else None,
        "4.19" if state is ServiceState.OPEN else None,
    )


def ident(a, s, kind=IdentifierType.HOSTNAME, value="Host.Example.", **changes):
    values = dict(
        asset_id=a.asset_id, identifier_type=kind, value=value, source="test",
        timestamp=NOW, session_id=s.session_id, reliability=Confidence.HIGH,
        interface="eth0", interface_scope=InterfaceScope.COLLECTION_INTERFACE,
    )
    values.update(changes)
    return IdentifierObservation(**values)


def test_fresh_bootstrap_records_schema_through_002_atomically(store):
    assert store.schema_version() == 2
    with store.connect() as c:
        names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert set(TABLES) <= names
        rows = c.execute("SELECT * FROM schema_migrations ORDER BY migration_version").fetchall()
        assert [(row["migration_version"], row["migration_name"], row["migration_hash"]) for row in rows] == [
            (1, "create_v4_schema", MIGRATION_001.checksum),
            (2, "add_name_observation_persistence", MIGRATION_002.checksum),
        ]


def test_migration_is_idempotent_and_wal_is_initialized(store):
    store.initialize()
    with store.connect() as c:
        assert c.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert c.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert c.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()[0] == 2


def test_v3_sentinel_is_never_accessed(tmp_path):
    sentinel = tmp_path / "nethound.db"
    sentinel.write_bytes(b"v3-must-remain-untouched")
    db = V4Database(tmp_path / "nethound_v4.db")
    db.initialize()
    assert sentinel.read_bytes() == b"v3-must-remain-untouched"


def test_asset_and_scan_session_round_trip(store):
    a, s = setup_asset_session(store)
    assert AssetRepository(store).get(a.asset_id) == a
    assert SessionRepository(store).get_scan_session(s.session_id) == s


def test_json_is_deterministic_and_rejects_nonfinite():
    assert json_to_db({"b": 2, "a": [None, True, 1.5]}) == '{"a":[null,true,1.5],"b":2}'
    with pytest.raises(ValueError):
        json_to_db(float("nan"))


def test_generic_asset_ref_and_json_round_trip_exactly(store):
    a, s = setup_asset_session(store)
    ref = AssetRef(asset_id="not-the-canonical-uuid", mac_address="aa:bb:cc:dd:ee:ff", ip_address="192.0.2.9", hostname="old-name")
    item = generic(s, ref, {"none": None, "bool": True, "list": [1, "x"]})
    ObservationRepository(store).add(item, asset_id=a.asset_id)
    loaded = ObservationRepository(store).get(item.observation_id)
    assert loaded == item
    assert loaded.asset.asset_id != str(a.asset_id)


def test_service_asset_ref_round_trip_exactly(store):
    a, s = setup_asset_session(store)
    ref = AssetRef(asset_id="historical", mac_address="00:11:22:33:44:55", ip_address="192.0.2.8", hostname="host")
    item = service(s, ref)
    ObservationRepository(store).add_service(item, asset_id=a.asset_id)
    assert ObservationRepository(store).get_service(item.observation_id) == item


def test_observation_requires_valid_explicit_canonical_asset(store):
    _, s = setup_asset_session(store)
    with pytest.raises(sqlite3.IntegrityError):
        ObservationRepository(store).add(generic(s), asset_id=uuid4())


def test_observation_history_is_append_only(store):
    a, s = setup_asset_session(store)
    opened, closed = service(s), service(s, state=ServiceState.CLOSED)
    repo = ObservationRepository(store)
    repo.add_service(opened, asset_id=a.asset_id)
    repo.add_service(closed, asset_id=a.asset_id)
    assert repo.get_service(opened.observation_id).state is ServiceState.OPEN
    assert repo.get_service(closed.observation_id).state is ServiceState.CLOSED


def test_identifier_round_trip_lineage_and_null_outcome(store):
    a, s = setup_asset_session(store)
    unknown = uuid4()
    item = ident(a, s, derived_from_observation_ids=(unknown,))
    repo = IdentityRepository(store)
    repo.add_identifier(item)
    assert repo.get_identifier(item.observation_id) == item
    with store.connect() as c:
        row = c.execute("SELECT success,error_type,error_message FROM observation_entities WHERE observation_id=?", (str(item.observation_id),)).fetchone()
        assert tuple(row) == (None, None, None)
        assert c.execute("SELECT materialized FROM observation_ids WHERE observation_id=?", (str(unknown),)).fetchone()[0] == 0


def test_normalized_identifier_lookup_finds_equivalent_forms(store):
    a, s = setup_asset_session(store)
    item = ident(a, s)
    repo = IdentityRepository(store)
    repo.add_identifier(item)
    assert repo.find_identifiers_by_normalized_value(IdentifierType.HOSTNAME, " host.example ") == [item]
    with store.connect() as c:
        assert c.execute("SELECT normalized_value FROM identifier_observations WHERE observation_id=?", (str(item.observation_id),)).fetchone()[0] == "host.example"


@pytest.mark.parametrize("terminal", [ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.CANCELLED])
def test_running_can_transition_to_each_terminal(store, terminal):
    a, pending = setup_asset_session(store, ScanStatus.PENDING)
    repo = SessionRepository(store)
    running = replace(pending, status=ScanStatus.RUNNING)
    repo.update_scan_session(running)
    end = replace(running, status=terminal, completed_at=NOW + timedelta(minutes=2), error_summary="ended" if terminal in {ScanStatus.PARTIAL, ScanStatus.FAILED} else None)
    repo.update_scan_session(end)
    assert repo.get_scan_session(pending.session_id) == end


@pytest.mark.parametrize("terminal", [ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.CANCELLED])
def test_pending_can_transition_directly_to_terminal(store, terminal):
    _, pending = setup_asset_session(store, ScanStatus.PENDING)
    end = replace(pending, status=terminal, completed_at=NOW + timedelta(minutes=2), error_summary="ended" if terminal in {ScanStatus.PARTIAL, ScanStatus.FAILED} else None)
    SessionRepository(store).update_scan_session(end)
    assert SessionRepository(store).get_scan_session(end.session_id) == end


def test_invalid_session_lifecycle_and_immutable_changes_are_rejected(store):
    _, pending = setup_asset_session(store, ScanStatus.PENDING)
    repo = SessionRepository(store)
    running = replace(pending, status=ScanStatus.RUNNING)
    repo.update_scan_session(running)
    completed = replace(running, status=ScanStatus.COMPLETED, completed_at=NOW + timedelta(minutes=2))
    repo.update_scan_session(completed)
    with pytest.raises(ValueError): repo.update_scan_session(replace(completed, status=ScanStatus.RUNNING, completed_at=None))
    with pytest.raises(ValueError): repo.update_scan_session(replace(completed, status=ScanStatus.CANCELLED))
    for changed in (
        replace(completed, started_at=NOW - timedelta(seconds=1)),
        replace(completed, target="other"), replace(completed, interface="wlan0"),
        replace(completed, scan_type="syn"), replace(completed, configuration={"ports": [22]}),
    ):
        with pytest.raises(ValueError): repo.update_scan_session(changed)
    assert repo.get_scan_session(completed.session_id) == completed


def test_cross_repository_transaction_composes_and_rolls_back(store):
    a, s = asset(), scan()
    item = generic(s)
    with pytest.raises(RuntimeError):
        with store.transaction() as c:
            AssetRepository(store).add(a, connection=c)
            SessionRepository(store).add_scan_session(s, connection=c)
            ObservationRepository(store).add(item, asset_id=a.asset_id, connection=c)
            raise RuntimeError("rollback")
    assert AssetRepository(store).get(a.asset_id) is None
    assert SessionRepository(store).get_scan_session(s.session_id) is None


def persisted_correlation(store):
    a, s = setup_asset_session(store)
    b = asset("b")
    AssetRepository(store).add(b)
    left = ident(a, s, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")
    right = ident(b, s, IdentifierType.MAC_ADDRESS, "00:11:22:33:44:55")
    ir = IdentityRepository(store)
    ir.add_identifier(left); ir.add_identifier(right)
    policy = CorrelationPolicy(timedelta(days=30), timedelta(days=1), timedelta(days=365))
    result = propose_asset_correlation(a, b, [left], [right], evaluated_at=NOW, policy=policy)
    return a, b, left, right, result, policy


def test_correlation_round_trip_engine_version_and_deterministic_id(store):
    _, _, _, _, result, policy = persisted_correlation(store)
    repo = CorrelationRepository(store)
    first = repo.add(result, policy)
    repeated = repo.add(result, policy)
    other = repo.add(result, policy, engine_version="identity-v2")
    assert first == repeated and first != other
    loaded = repo.get(first)
    assert loaded.result == result
    assert loaded.policy == policy
    assert loaded.engine_version == IDENTITY_ENGINE_VERSION


def manual_result(a, b, observation_id, *, excluded=()):
    left, right = sorted((a.asset_id, b.asset_id), key=str)
    signal = CorrelationSignal(
        uuid4(), CorrelationSignalType.SAME_HOSTNAME,
        CorrelationSignalFamily.HOSTNAME, SignalDirection.SUPPORTING,
        SignalStrength.WEAK, left, right, Confidence.HIGH,
        (observation_id,), (observation_id,), NOW, "test",
    )
    return CorrelationResult(left, right, CorrelationDecision.INCONCLUSIVE,
        Confidence.LOW, (signal,), (), tuple(excluded), "test", NOW)


@pytest.mark.parametrize("kind", ["generic", "service"])
def test_non_identifier_cannot_be_direct_signal_provenance(store, kind):
    a, s = setup_asset_session(store)
    b = asset("b"); AssetRepository(store).add(b)
    item = generic(s) if kind == "generic" else service(s)
    repo = ObservationRepository(store)
    (repo.add(item, asset_id=a.asset_id) if kind == "generic" else repo.add_service(item, asset_id=a.asset_id))
    with pytest.raises(sqlite3.IntegrityError):
        CorrelationRepository(store).add(manual_result(a, b, item.observation_id), CorrelationPolicy(None, None, None))


def test_excluded_evidence_must_be_materialized_identifier(store):
    a, s = setup_asset_session(store)
    b = asset("b"); AssetRepository(store).add(b)
    item = generic(s); ObservationRepository(store).add(item, asset_id=a.asset_id)
    result = CorrelationResult(*sorted((a.asset_id, b.asset_id), key=str), CorrelationDecision.INCONCLUSIVE, Confidence.LOW, (), (), (item.observation_id,), "test", NOW)
    with pytest.raises(sqlite3.IntegrityError):
        CorrelationRepository(store).add(result, CorrelationPolicy(None, None, None))


def test_identifier_direct_provenance_and_unresolved_root_are_supported(store):
    a, b, left, right, result, policy = persisted_correlation(store)
    unknown = uuid4()
    signal = replace(result.supporting_signals[0], root_observation_ids=(unknown,))
    result = replace(result, supporting_signals=(signal,))
    cid = CorrelationRepository(store).add(result, policy)
    assert CorrelationRepository(store).get(cid).result == result
    with store.connect() as c:
        assert c.execute("SELECT materialized FROM observation_ids WHERE observation_id=?", (str(unknown),)).fetchone()[0] == 0


def test_minimum_repository_list_apis_return_persisted_history(store):
    a, s = setup_asset_session(store)
    generic_item, service_item = generic(s), service(s)
    identifier_item = ident(a, s)
    ObservationRepository(store).add(generic_item, asset_id=a.asset_id)
    ObservationRepository(store).add_service(service_item, asset_id=a.asset_id)
    IdentityRepository(store).add_identifier(identifier_item)
    assert SessionRepository(store).list_scan_sessions() == [s]
    assert ObservationRepository(store).list_for_asset(a.asset_id) == [generic_item]
    assert ObservationRepository(store).list_for_session(s.session_id) == [generic_item]
    assert ObservationRepository(store).list_service_for_asset(a.asset_id) == [service_item]
    assert IdentityRepository(store).list_identifiers_for_asset(a.asset_id) == [identifier_item]


def test_future_migration_is_applied_recorded_and_idempotent(tmp_path, monkeypatch):
    import nethound_persistence.database as database_module

    db = V4Database(tmp_path / "future.db")
    db.initialize()
    migration_003 = Migration(3, "fake_003", ("CREATE TABLE fake_v3(value TEXT)",))
    monkeypatch.setattr(database_module, "MIGRATIONS", (MIGRATION_001, MIGRATION_002, migration_003))
    db.initialize()
    db.initialize()
    assert db.schema_version() == 3
    with db.connect() as c:
        assert c.execute("SELECT COUNT(*) FROM schema_migrations WHERE migration_version=3").fetchone()[0] == 1
        assert c.execute("SELECT name FROM sqlite_master WHERE name='fake_v3'").fetchone()[0] == "fake_v3"


def test_failing_future_migration_preserves_previous_version(tmp_path, monkeypatch):
    import nethound_persistence.database as database_module

    db = V4Database(tmp_path / "failed-future.db")
    db.initialize()
    bad = Migration(3, "bad_003", (
        "CREATE TABLE must_roll_back(value TEXT)",
        "INSERT INTO table_that_does_not_exist VALUES(1)",
    ))
    monkeypatch.setattr(database_module, "MIGRATIONS", (MIGRATION_001, MIGRATION_002, bad))
    with pytest.raises(sqlite3.OperationalError):
        db.initialize()
    assert db.schema_version() == 2
    with db.connect() as c:
        assert c.execute("SELECT name FROM sqlite_master WHERE name='must_roll_back'").fetchone() is None
        assert c.execute("SELECT COUNT(*) FROM schema_migrations WHERE migration_version=3").fetchone()[0] == 0


def test_standalone_repository_reads_do_not_begin_immediate(store, monkeypatch):
    a, s = setup_asset_session(store)
    statements = []
    original_connect = store.connect

    def traced_connect():
        connection = original_connect()
        connection.set_trace_callback(statements.append)
        return connection

    monkeypatch.setattr(store, "connect", traced_connect)
    assert AssetRepository(store).get(a.asset_id) == a
    assert SessionRepository(store).list_scan_sessions() == [s]
    assert not any("BEGIN IMMEDIATE" in statement.upper() for statement in statements)


def test_wal_allows_read_while_caller_write_transaction_is_open(store):
    a = asset()
    with store.transaction() as writer:
        AssetRepository(store).add(a, connection=writer)
        # The uncommitted row is invisible, but the standalone reader is not blocked.
        assert AssetRepository(store).get(a.asset_id) is None
    assert AssetRepository(store).get(a.asset_id) == a


@pytest.mark.parametrize("invalid", [
    {1: "x"},
    {"outer": {2: "x"}},
    ("tuple",),
    {"set"},
    uuid4(),
    object(),
    float("nan"),
    float("inf"),
    float("-inf"),
])
def test_json_rejects_values_outside_exact_safe_contract(invalid):
    with pytest.raises(ValueError):
        json_to_db(invalid)


def test_json_accepts_valid_nested_contract():
    value = {"a": [None, True, 1, 1.25, "x", {"nested": [False]}]}
    assert json_to_db(value) == '{"a":[null,true,1,1.25,"x",{"nested":[false]}]}'


@pytest.mark.parametrize("field,value", [
    ("strength", SignalStrength.MEDIUM),
    ("reliability", Confidence.LOW),
])
def test_existing_signal_rejects_conflicting_deterministic_content(store, field, value):
    _, _, _, _, result, policy = persisted_correlation(store)
    repo = CorrelationRepository(store)
    repo.add(result, policy)
    changed_signal = replace(result.supporting_signals[0], **{field: value})
    changed_result = replace(result, supporting_signals=(changed_signal,))
    with pytest.raises(PersistenceIntegrityError):
        repo.add(changed_result, policy)


def test_correlation_id_distinguishes_signal_roles(store):
    _, _, _, _, result, policy = persisted_correlation(store)
    repo = CorrelationRepository(store)
    supporting_id = repo.add(result, policy)
    role_swapped = replace(
        result,
        supporting_signals=(),
        contradictory_signals=result.supporting_signals,
    )
    contradictory_id = repo.add(role_swapped, policy)
    assert supporting_id != contradictory_id
    assert repo.add(result, policy) == supporting_id
    assert repo.add(result, policy, engine_version="identity-v2") != supporting_id
