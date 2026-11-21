import sqlite3
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from nethound_identity import Asset, AssetStatus, InterfaceScope
from nethound_models import AssetRef, Confidence, ScanStatus
from nethound_names import NameObservation, NameProtocolContext, NameType
from nethound_observations import Observation, ScanSession
from nethound_persistence import (
    AssetRepository, NameRepository, ObservationRepository, SessionRepository,
    V4Database,
)
from nethound_persistence.migrations import MIGRATION_001, MIGRATION_002
from nethound_persistence.serialization import datetime_to_db


NOW = datetime(2026, 9, 4, 8, 30, 1, 123456, tzinfo=timezone.utc)


def database(path):
    db = V4Database(path)
    db.initialize()
    return db


def setup(db):
    asset = Asset(uuid4(), NOW, AssetStatus.ACTIVE, "named")
    session = ScanSession(
        uuid4(), NOW, NOW + timedelta(minutes=1), ScanStatus.COMPLETED,
        "192.0.2.0/24", "eth0", "offline_fixture", {}, None,
    )
    AssetRepository(db).add(asset)
    SessionRepository(db).add_scan_session(session)
    return asset, session


def observed(asset, session, **changes):
    context = NameProtocolContext(
        query_name="8.2.0.192.in-addr.arpa.", answer_owner="Host.Example.",
        responder_ip="192.0.2.53", record_type="PTR", ttl_seconds=300,
    )
    values = dict(
        session_id=session.session_id, asset_id=asset.asset_id,
        asset=AssetRef(asset_id="legacy-key", mac_address="00:11:22:33:44:55",
                       ip_address="192.0.2.8", hostname="Host.Example."),
        name_type=NameType.PTR_NAME, name="Host.Example.",
        normalized_name="host.example", source="offline-fixture",
        interface="eth0", interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        observed_at=NOW, reliability=Confidence.HIGH, success=True,
        expires_at=NOW + timedelta(seconds=300), protocol_context=context,
        raw_reference="fixture:packet:7",
        derived_from_observation_ids=(uuid4(), uuid4()),
    )
    values.update(changes)
    return NameObservation(**values)


def create_001_database(path):
    connection = sqlite3.connect(path)
    try:
        for statement in MIGRATION_001.statements:
            connection.execute(statement)
        timestamp = datetime_to_db(NOW)
        connection.execute("INSERT INTO schema_metadata VALUES(1,1,?,?)", (timestamp, "4.0"))
        connection.execute("INSERT INTO schema_migrations VALUES(?,?,?,?)", (
            1, MIGRATION_001.name, MIGRATION_001.checksum, timestamp,
        ))
        connection.commit()
    finally:
        connection.close()


def test_upgrade_from_001_to_002_is_atomic_and_idempotent(tmp_path):
    path = tmp_path / "upgrade.db"
    create_001_database(path)
    db = V4Database(path)
    db.initialize(); db.initialize()
    assert db.schema_version() == 2
    with db.connect() as connection:
        row = connection.execute(
            "SELECT migration_name,migration_hash FROM schema_migrations WHERE migration_version=2"
        ).fetchone()
        assert tuple(row) == (MIGRATION_002.name, MIGRATION_002.checksum)
        assert connection.execute(
            "SELECT COUNT(*) FROM schema_migrations WHERE migration_version=2"
        ).fetchone()[0] == 1


def test_exact_name_write_read_round_trip_preserves_context_ttl_and_lineage(tmp_path):
    db = database(tmp_path / "roundtrip.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    assert repository.get(item.observation_id) == item
    assert repository.list_for_asset(asset.asset_id) == [item]


def test_none_and_present_all_null_protocol_context_round_trip_distinctly(tmp_path):
    db = database(tmp_path / "optional-context.db")
    asset, session = setup(db)
    base = dict(name_type=NameType.HOSTNAME, name="Host",
                normalized_name="host", expires_at=None)
    absent = observed(asset, session, protocol_context=None, **base)
    present = observed(asset, session, observation_id=uuid4(),
                       protocol_context=NameProtocolContext(), **base)
    repository = NameRepository(db)
    repository.add(absent); repository.add(present)
    assert repository.get(absent.observation_id).protocol_context is None
    assert repository.get(present.observation_id).protocol_context == NameProtocolContext()


def test_identical_and_conflicting_duplicate_ids_are_strictly_rejected(tmp_path):
    db = database(tmp_path / "duplicate.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    with pytest.raises(sqlite3.IntegrityError, match="already exists"):
        repository.add(item)
    with pytest.raises(sqlite3.IntegrityError, match="already exists"):
        repository.add(replace(item, raw_reference="fixture:packet:8"))
    assert repository.get(item.observation_id) == item
    with db.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM name_observations").fetchone()[0] == 1


def test_id_materialized_by_another_observation_kind_is_rejected(tmp_path):
    db = database(tmp_path / "global-id.db")
    asset, session = setup(db)
    item = observed(asset, session)
    generic = Observation(
        session.session_id, NOW, "offline-fixture", "presence",
        AssetRef(ip_address="192.0.2.8"), None, {"seen": True},
        Confidence.HIGH, True, observation_id=item.observation_id,
    )
    ObservationRepository(db).add(generic, asset_id=asset.asset_id)
    with pytest.raises(sqlite3.IntegrityError, match="already exists"):
        NameRepository(db).add(item)


def test_failed_observation_round_trips_exactly(tmp_path):
    db = database(tmp_path / "failed.db")
    asset, session = setup(db)
    item = observed(
        asset, session, name_type=NameType.HOSTNAME, name=None,
        normalized_name=None, success=False, error_type="decode_error",
        error_message="malformed label", expires_at=None, protocol_context=None,
    )
    repository = NameRepository(db)
    repository.add(item)
    assert repository.get(item.observation_id) == item


@pytest.mark.parametrize("column,value", [
    ("observed_at", "not-a-timestamp"),
    ("interface_scope", "unknown"),
    ("reliability", "unknown"),
])
def test_malformed_persisted_name_data_is_rejected(tmp_path, column, value):
    db = database(tmp_path / f"malformed-{column}.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    with db.transaction() as connection:
        connection.execute(
            f"UPDATE name_observations SET {column}=? WHERE observation_id=?",
            (value, str(item.observation_id)),
        )
    with pytest.raises((ValueError, TypeError)):
        repository.get(item.observation_id)


def test_schema_rejects_unknown_persisted_name_type(tmp_path):
    db = database(tmp_path / "invalid-name-type.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as connection:
            connection.execute(
                "UPDATE name_observations SET name_type=? WHERE observation_id=?",
                ("unknown", str(item.observation_id)),
            )


def test_name_schema_foreign_keys_and_lineage_constraints(tmp_path):
    db = database(tmp_path / "constraints.db")
    asset, session = setup(db)
    repository = NameRepository(db)

    missing_asset = observed(asset, session, asset_id=uuid4())
    with pytest.raises(sqlite3.IntegrityError):
        repository.add(missing_asset)
    missing_session = observed(asset, session, session_id=uuid4())
    with pytest.raises(sqlite3.IntegrityError):
        repository.add(missing_session)

    item = observed(asset, session)
    repository.add(item)
    first, second = item.derived_from_observation_ids
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as connection:
            connection.execute(
                "INSERT INTO name_observation_lineage VALUES(?,?,?)",
                (str(item.observation_id), str(first), 99),
            )
    new_parent = uuid4()
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as connection:
            connection.execute(
                "INSERT INTO observation_ids VALUES(?,0)", (str(new_parent),),
            )
            connection.execute(
                "INSERT INTO name_observation_lineage VALUES(?,?,?)",
                (str(item.observation_id), str(new_parent), 0),
            )
    negative_parent = uuid4()
    with pytest.raises(sqlite3.IntegrityError):
        with db.transaction() as connection:
            connection.execute(
                "INSERT INTO observation_ids VALUES(?,0)",
                (str(negative_parent),),
            )
            connection.execute(
                "INSERT INTO name_observation_lineage VALUES(?,?,?)",
                (str(item.observation_id), str(negative_parent), -1),
            )


def test_unresolved_lineage_parent_can_later_materialize(tmp_path):
    db = database(tmp_path / "lineage-materialization.db")
    asset, session = setup(db)
    parent = uuid4()
    item = observed(asset, session, derived_from_observation_ids=(parent,))
    NameRepository(db).add(item)
    with db.connect() as connection:
        assert connection.execute(
            "SELECT materialized FROM observation_ids WHERE observation_id=?",
            (str(parent),),
        ).fetchone()[0] == 0

    generic = Observation(
        session.session_id, NOW, "offline-fixture", "presence",
        AssetRef(ip_address="192.0.2.8"), None, {"seen": True},
        Confidence.HIGH, True, observation_id=parent,
    )
    ObservationRepository(db).add(generic, asset_id=asset.asset_id)
    with db.connect() as connection:
        assert connection.execute(
            "SELECT materialized FROM observation_ids WHERE observation_id=?",
            (str(parent),),
        ).fetchone()[0] == 1


def test_failure_after_name_insert_rolls_back_everything(tmp_path):
    db = database(tmp_path / "rollback.db")
    asset, session = setup(db)
    item = observed(asset, session)
    with db.connect() as connection:
        connection.execute(
            """CREATE TEMP TRIGGER fail_name_lineage
               BEFORE INSERT ON name_observation_lineage
               BEGIN SELECT RAISE(ABORT, 'induced lineage failure'); END"""
        )
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(sqlite3.IntegrityError, match="induced lineage failure"):
            NameRepository(db).add(item, connection=connection)
        connection.rollback()
        for table, column in (
            ("observation_ids", "observation_id"),
            ("name_observations", "observation_id"),
            ("name_protocol_contexts", "observation_id"),
            ("name_observation_lineage", "name_observation_id"),
        ):
            assert connection.execute(
                f"SELECT COUNT(*) FROM {table} WHERE {column}=?",
                (str(item.observation_id),),
            ).fetchone()[0] == 0
        for parent in item.derived_from_observation_ids:
            assert connection.execute(
                "SELECT 1 FROM observation_ids WHERE observation_id=?", (str(parent),),
            ).fetchone() is None


def test_history_cardinality_and_deterministic_ordering(tmp_path):
    db = database(tmp_path / "history.db")
    first_asset, session = setup(db)
    second_asset = Asset(uuid4(), NOW, AssetStatus.ACTIVE, "second")
    AssetRepository(db).add(second_asset)
    repository = NameRepository(db)
    low_id, high_id = sorted((uuid4(), uuid4()), key=str)
    first = observed(
        first_asset, session, observation_id=high_id, name_type=NameType.HOSTNAME,
        name="Host", normalized_name="host", protocol_context=None,
        expires_at=None, derived_from_observation_ids=(),
    )
    repeated = replace(first, observation_id=low_id)
    other_type = replace(
        first, observation_id=uuid4(), name_type=NameType.LLMNR_NAME,
    )
    other_name = replace(
        first, observation_id=uuid4(), name="Other", normalized_name="other",
    )
    other_asset = replace(
        first, observation_id=uuid4(), asset_id=second_asset.asset_id,
    )
    for entry in (first, repeated, other_type, other_name, other_asset):
        repository.add(entry)

    history = repository.list_for_asset(first_asset.asset_id)
    assert set(history) == {first, repeated, other_type, other_name}
    same = repository.find_by_normalized_name(NameType.HOSTNAME, "HOST")
    assert same == sorted(
        (repeated, first, other_asset), key=lambda item: str(item.observation_id)
    )
    assert repository.find_by_normalized_name(
        NameType.HOSTNAME, "host", asset_id=first_asset.asset_id,
    ) == [repeated, first]
    assert repository.find_by_normalized_name(NameType.LLMNR_NAME, "host") == [other_type]


def test_unicode_idna_and_unicode_label_round_trip(tmp_path):
    db = database(tmp_path / "unicode.db")
    asset, session = setup(db)
    repository = NameRepository(db)
    idna = observed(
        asset, session, name_type=NameType.HOSTNAME, name="bücher.example",
        normalized_name="xn--bcher-kva.example", protocol_context=None,
        expires_at=None, derived_from_observation_ids=(),
    )
    label = observed(
        asset, session, observation_id=uuid4(), name_type=NameType.USER_LABEL,
        name="Cafe\u0301", normalized_name="café", protocol_context=None,
        expires_at=None, derived_from_observation_ids=(),
    )
    repository.add(idna); repository.add(label)
    assert repository.get(idna.observation_id) == idna
    assert repository.get(idna.observation_id).name == "bücher.example"
    assert repository.get(idna.observation_id).normalized_name == "xn--bcher-kva.example"
    assert repository.get(label.observation_id) == label


def test_protocol_context_variants_round_trip(tmp_path):
    db = database(tmp_path / "contexts.db")
    asset, session = setup(db)
    repository = NameRepository(db)
    zero = observed(
        asset, session, observation_id=uuid4(), expires_at=NOW,
        protocol_context=NameProtocolContext(
            query_name="8.2.0.192.in-addr.arpa.",
            answer_owner="Host.Example.", responder_ip="192.0.2.53",
            record_type="PTR", ttl_seconds=0,
        ),
    )
    absent_ttl = observed(
        asset, session, observation_id=uuid4(), expires_at=None,
        protocol_context=NameProtocolContext(
            query_name="8.2.0.192.in-addr.arpa.",
            answer_owner="Host.Example.", responder_ip="192.0.2.53",
            record_type="PTR",
        ),
    )
    netbios = observed(
        asset, session, observation_id=uuid4(), name_type=NameType.NETBIOS_NAME,
        name="WORKSTATION", normalized_name="workstation", expires_at=None,
        protocol_context=NameProtocolContext(netbios_suffix=32),
    )
    for entry in (zero, absent_ttl, netbios):
        repository.add(entry)
        assert repository.get(entry.observation_id) == entry


def test_list_queries_filter_and_order(tmp_path):
    db = database(tmp_path / "queries.db")
    asset, session = setup(db)
    other_session = ScanSession(
        uuid4(), NOW, NOW + timedelta(minutes=1), ScanStatus.COMPLETED,
        "198.51.100.0/24", "eth1", "offline_fixture", {}, None,
    )
    SessionRepository(db).add_scan_session(other_session)
    repository = NameRepository(db)
    earlier = observed(
        asset, session, name_type=NameType.HOSTNAME, name="Alpha",
        normalized_name="alpha", protocol_context=None, expires_at=None,
        derived_from_observation_ids=(),
    )
    later = replace(
        earlier, observation_id=uuid4(), name="Beta", normalized_name="beta",
        observed_at=NOW + timedelta(seconds=1),
    )
    other_type = replace(
        later, observation_id=uuid4(), name_type=NameType.LLMNR_NAME,
        name="Host", normalized_name="host",
    )
    other_session_item = replace(
        later, observation_id=uuid4(), session_id=other_session.session_id,
    )
    for entry in (later, other_type, earlier, other_session_item):
        repository.add(entry)
    assert repository.list_for_asset(
        asset.asset_id, name_type=NameType.HOSTNAME,
        since=NOW + timedelta(seconds=1),
    ) == sorted((later, other_session_item), key=lambda item: str(item.observation_id))
    assert repository.list_for_session(session.session_id) == [earlier] + sorted(
        (later, other_type), key=lambda item: str(item.observation_id)
    )
    assert repository.list_for_session(
        session.session_id, name_type=NameType.LLMNR_NAME,
        since=NOW + timedelta(seconds=1),
    ) == [other_type]


@pytest.mark.parametrize(
    "table,column,value",
    [
        ("name_observations", "session_id", "not-a-uuid"),
        ("name_observations", "name_type", "unknown"),
        ("name_observations", "interface_scope", "unknown"),
        ("name_observations", "reliability", "unknown"),
        ("name_observations", "observed_at", "bad-time"),
        ("name_observations", "normalized_name", "wrong"),
        ("name_protocol_contexts", "responder_ip", "invalid"),
        ("name_protocol_contexts", "ttl_seconds", -1),
        ("name_protocol_contexts", "netbios_suffix", 256),
    ],
)
def test_reconstruction_rejects_malformed_persisted_values(
    tmp_path, table, column, value,
):
    db = database(tmp_path / f"malformed-{table}-{column}.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    with db.connect() as connection:
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("PRAGMA ignore_check_constraints = ON")
        key = "observation_id"
        connection.execute(
            f"UPDATE {table} SET {column}=? WHERE {key}=?",
            (value, str(item.observation_id)),
        )
        connection.commit()
    with pytest.raises((TypeError, ValueError)):
        repository.get(item.observation_id)


def test_reconstruction_rejects_inconsistent_expiry_and_protocol_context(tmp_path):
    db = database(tmp_path / "semantic-corruption.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    with db.transaction() as connection:
        connection.execute(
            "UPDATE name_observations SET expires_at=? WHERE observation_id=?",
            (datetime_to_db(NOW + timedelta(seconds=301)), str(item.observation_id)),
        )
    with pytest.raises(ValueError, match="ttl_seconds"):
        repository.get(item.observation_id)


def test_reconstruction_rejects_invalid_protocol_specific_context(tmp_path):
    db = database(tmp_path / "protocol-corruption.db")
    asset, session = setup(db)
    item = observed(asset, session)
    repository = NameRepository(db)
    repository.add(item)
    with db.transaction() as connection:
        connection.execute(
            "UPDATE name_protocol_contexts SET record_type='A' WHERE observation_id=?",
            (str(item.observation_id),),
        )
    with pytest.raises(ValueError, match="PTR"):
        repository.get(item.observation_id)


def test_repository_has_no_update_or_delete_api(tmp_path):
    repository = NameRepository(V4Database(tmp_path / "unused.db"))
    assert not hasattr(repository, "update")
    assert not hasattr(repository, "delete")
