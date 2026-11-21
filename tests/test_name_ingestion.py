from __future__ import annotations

from dataclasses import fields, replace
from datetime import datetime, timedelta, timezone
import inspect
from pathlib import Path
import sqlite3
from uuid import UUID, uuid4

import pytest

from nethound_identity import Asset, AssetStatus, InterfaceScope
from nethound_models import AssetRef, Confidence, ScanStatus
from nethound_names import (
    NameProtocolContext, NameType, derive_current_names, derive_name_identifier,
)
from nethound_name_ingestion import (
    OfflineNameEvidence, OfflineNameIngestionBatch, OfflineNameIngestionError,
    OfflineNamePersistenceError, ingest_offline_name, ingest_offline_names,
    persist_offline_names,
)
from nethound_observations import ScanSession
from nethound_persistence import (
    AssetRepository, NameRepository, SessionRepository, V4Database,
)


NOW = datetime(2026, 9, 5, 4, 30, 1, 123456, tzinfo=timezone.utc)


def evidence(**changes):
    values = dict(
        session_id=uuid4(), asset_id=uuid4(),
        asset=AssetRef(
            asset_id="historical-key", mac_address="00:11:22:33:44:55",
            ip_address="192.0.2.8", hostname="Host.Example.",
        ),
        name_type=NameType.HOSTNAME, name="Host.Example.",
        source="offline.fixture", observed_at=NOW, reliability=Confidence.HIGH,
        success=True, interface="Ethernet",
        interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        raw_reference="fixture:record:7",
        derived_from_observation_ids=(uuid4(),), observation_id=uuid4(),
    )
    values.update(changes)
    return OfflineNameEvidence(**values)


def setup_database(tmp_path, items):
    database = V4Database(tmp_path / f"offline-{uuid4()}.db")
    database.initialize()
    for asset_id in {item.asset_id for item in items}:
        AssetRepository(database).add(
            Asset(asset_id, NOW, AssetStatus.PROVISIONAL, None)
        )
    for session_id in {item.session_id for item in items}:
        SessionRepository(database).add_scan_session(ScanSession(
            session_id, NOW, NOW, ScanStatus.COMPLETED, "offline",
            None, "offline_name_evidence", {}, None,
        ))
    return database, NameRepository(database)


def persist_items(tmp_path, *items):
    database, repository = setup_database(tmp_path, items)
    batch = ingest_offline_names(items)
    persist_offline_names(batch, database=database, repository=repository)
    return database, repository, batch


def test_successful_translation_preserves_all_metadata_and_explicit_id():
    parent = uuid4()
    item = evidence(derived_from_observation_ids=(parent,))
    result = ingest_offline_name(item)
    assert result.observation_id == item.observation_id
    assert result.session_id == item.session_id
    assert result.asset_id == item.asset_id
    assert result.asset == item.asset
    assert result.name_type is NameType.HOSTNAME
    assert result.name == "Host.Example."
    assert result.normalized_name == "host.example"
    assert result.source == item.source
    assert result.interface == item.interface
    assert result.interface_scope is item.interface_scope
    assert result.observed_at == item.observed_at
    assert result.reliability is item.reliability
    assert result.raw_reference == item.raw_reference
    assert result.derived_from_observation_ids == (parent,)


def test_generated_id_calls_factory_exactly_once_and_must_be_uuid():
    generated, calls = uuid4(), []

    def factory():
        calls.append(True)
        return generated

    result = ingest_offline_name(evidence(observation_id=None), uuid_factory=factory)
    assert result.observation_id == generated
    assert calls == [True]
    with pytest.raises(TypeError, match="UUID"):
        ingest_offline_name(evidence(observation_id=None), uuid_factory=lambda: "bad")
    with pytest.raises(TypeError, match="UUID"):
        ingest_offline_name(evidence(observation_id="bad"))


@pytest.mark.parametrize("value", [None, {}, object()])
def test_non_evidence_and_raw_protocol_shapes_are_rejected(value):
    with pytest.raises(TypeError, match="OfflineNameEvidence"):
        ingest_offline_name(value)


def test_caller_cannot_supply_normalized_name():
    assert "normalized_name" not in {field.name for field in fields(OfflineNameEvidence)}
    with pytest.raises(TypeError):
        OfflineNameEvidence(normalized_name="caller-controlled", **{
            field.name: getattr(evidence(), field.name)
            for field in fields(OfflineNameEvidence)
        })


def test_explicit_failed_evidence_translates_without_inventing_a_name():
    item = evidence(
        name=None, success=False, error_type="decode_error",
        error_message="malformed offline label",
    )
    result = ingest_offline_name(item)
    assert result.name is result.normalized_name is None
    assert not result.success
    assert result.error_type == "decode_error"


@pytest.mark.parametrize("changes", [
    {"name": None},
    {"success": False, "error_type": "timeout", "error_message": "missing"},
    {"name": None, "success": False, "error_type": "timeout", "error_message": None},
])
def test_malformed_success_or_failure_evidence_fails_closed(changes):
    with pytest.raises((TypeError, ValueError)):
        ingest_offline_name(evidence(**changes))


@pytest.mark.parametrize(("name_type", "name", "normalized"), [
    (NameType.FQDN, "Host.Example.", "host.example"),
    (NameType.HOSTNAME, "bücher.example", "xn--bcher-kva.example"),
    (NameType.USER_LABEL, "Cafe\u0301", "café"),
])
def test_normalization_uses_frozen_name_rules(name_type, name, normalized):
    item = evidence(name_type=name_type, name=name)
    result = ingest_offline_name(item)
    assert result.name == name
    assert result.normalized_name == normalized


def test_invalid_name_or_name_type_is_rejected():
    with pytest.raises(ValueError):
        ingest_offline_name(evidence(name="bad_name"))
    with pytest.raises(TypeError):
        ingest_offline_name(evidence(name_type="hostname"))


def test_context_absence_and_explicit_all_null_context_are_distinct():
    absent = ingest_offline_name(evidence(protocol_context=None))
    present = ingest_offline_name(
        evidence(protocol_context=NameProtocolContext(), observation_id=uuid4())
    )
    assert absent.protocol_context is None
    assert present.protocol_context == NameProtocolContext()


def test_ttl_derivation_zero_absence_and_explicit_expiry():
    normal_context = NameProtocolContext(ttl_seconds=300)
    normal = ingest_offline_name(evidence(protocol_context=normal_context))
    assert normal.expires_at == NOW + timedelta(seconds=300)
    zero = ingest_offline_name(evidence(
        protocol_context=NameProtocolContext(ttl_seconds=0), observation_id=uuid4(),
    ))
    assert zero.expires_at == NOW
    absent = ingest_offline_name(evidence(
        protocol_context=NameProtocolContext(), observation_id=uuid4(),
    ))
    assert absent.expires_at is None
    explicit = NOW + timedelta(hours=1)
    assert ingest_offline_name(evidence(
        protocol_context=None, expires_at=explicit, observation_id=uuid4(),
    )).expires_at == explicit
    with pytest.raises(ValueError, match="ttl_seconds"):
        ingest_offline_name(evidence(
            protocol_context=normal_context,
            expires_at=NOW + timedelta(seconds=301), observation_id=uuid4(),
        ))


def test_protocol_context_fields_are_preserved():
    context = NameProtocolContext(
        query_name="host.local", answer_owner="host.local",
        responder_ip="192.0.2.53", record_type="A", ttl_seconds=30,
        netbios_suffix=32,
    )
    assert ingest_offline_name(evidence(protocol_context=context)).protocol_context == context


def test_lineage_is_preserved_and_uses_frozen_deduplication_and_validation():
    left, right = uuid4(), uuid4()
    result = ingest_offline_name(evidence(
        derived_from_observation_ids=(right, left, right),
    ))
    assert result.derived_from_observation_ids == tuple(sorted((left, right), key=str))
    with pytest.raises(TypeError):
        ingest_offline_name(evidence(derived_from_observation_ids=("bad",)))


def test_batch_preserves_order_repetitions_and_deterministic_uuid_sequence():
    first = evidence(observation_id=None)
    second = replace(first, observation_id=None)
    ids = (uuid4(), uuid4())

    def translate():
        sequence = iter(ids)
        return ingest_offline_names((first, second), uuid_factory=lambda: next(sequence))

    one, two = translate(), translate()
    assert one == two
    assert tuple(item.observation_id for item in one.observations) == ids
    assert [item.name for item in one.observations] == [first.name, second.name]
    assert first.observation_id is second.observation_id is None


def test_batch_translation_errors_report_index_before_persistence():
    with pytest.raises(OfflineNameIngestionError, match="index 1") as caught:
        ingest_offline_names((evidence(), {"raw": "packet"}))
    assert isinstance(caught.value.__cause__, TypeError)
    assert ingest_offline_names(()).observations == ()


def test_valid_batch_persists_and_unresolved_parent_is_registered(tmp_path):
    first = evidence()
    second = replace(first, observation_id=uuid4(), name="Other", raw_reference="fixture:8")
    database, repository, batch = persist_items(tmp_path, first, second)
    assert [repository.get(item.observation_id) for item in batch.observations] == list(
        batch.observations
    )
    assert len(repository.list_for_asset(first.asset_id)) == 2
    parent = batch.observations[0].derived_from_observation_ids[0]
    with database.connect() as connection:
        assert connection.execute(
            "SELECT materialized FROM observation_ids WHERE observation_id=?",
            (str(parent),),
        ).fetchone()[0] == 0


@pytest.mark.parametrize("missing", ["asset", "session"])
def test_missing_canonical_reference_rolls_back_entire_batch(tmp_path, missing):
    valid = evidence()
    invalid = replace(
        valid, observation_id=uuid4(),
        asset_id=uuid4() if missing == "asset" else valid.asset_id,
        session_id=uuid4() if missing == "session" else valid.session_id,
    )
    database, repository = setup_database(tmp_path, (valid,))
    batch = ingest_offline_names((valid, invalid))
    with pytest.raises(OfflineNamePersistenceError) as caught:
        persist_offline_names(batch, database=database, repository=repository)
    assert isinstance(caught.value.__cause__, sqlite3.IntegrityError)
    assert repository.list_for_asset(valid.asset_id) == []
    assert invalid.asset != AssetRef(asset_id=str(invalid.asset_id))


def test_duplicate_id_inside_batch_rolls_back_everything(tmp_path):
    first = evidence()
    duplicate = replace(first, name="Other")
    database, repository = setup_database(tmp_path, (first,))
    with pytest.raises(OfflineNamePersistenceError):
        persist_offline_names(
            ingest_offline_names((first, duplicate)),
            database=database, repository=repository,
        )
    assert repository.list_for_asset(first.asset_id) == []


def test_existing_global_id_collision_rolls_back_new_batch(tmp_path):
    existing = evidence()
    database, repository, _ = persist_items(tmp_path, existing)
    new = replace(existing, observation_id=uuid4(), name="New")
    collision = replace(existing, name="Collision")
    with pytest.raises(OfflineNamePersistenceError):
        persist_offline_names(
            ingest_offline_names((new, collision)),
            database=database, repository=repository,
        )
    assert repository.get(new.observation_id) is None
    assert repository.get(existing.observation_id).name == existing.name


class FailingNameRepository(NameRepository):
    def __init__(self, database):
        super().__init__(database)
        self.calls = 0

    def add(self, observation, *, connection=None):
        self.calls += 1
        super().add(observation, connection=connection)
        if self.calls == 2:
            raise RuntimeError("controlled later failure")


def test_later_repository_failure_rolls_back_earlier_writes(tmp_path):
    first = evidence()
    second = replace(first, observation_id=uuid4(), name="Other")
    database, _ = setup_database(tmp_path, (first, second))
    repository = FailingNameRepository(database)
    with pytest.raises(OfflineNamePersistenceError, match="persistence failed") as caught:
        persist_offline_names(
            ingest_offline_names((first, second)),
            database=database, repository=repository,
        )
    assert isinstance(caught.value.__cause__, RuntimeError)
    assert NameRepository(database).list_for_asset(first.asset_id) == []


def test_empty_batch_performs_no_writes(tmp_path):
    database = V4Database(tmp_path / "empty.db")
    database.initialize()
    persist_offline_names(
        OfflineNameIngestionBatch(()), database=database,
        repository=NameRepository(database),
    )
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM name_observations").fetchone()[0] == 0


def test_caller_supplied_connection_retains_commit_and_rollback_ownership(tmp_path):
    item = evidence()
    database, repository = setup_database(tmp_path, (item,))
    batch = ingest_offline_names((item,))
    connection = database.connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        persist_offline_names(
            batch, database=database, repository=repository, connection=connection,
        )
        connection.rollback()
    finally:
        connection.close()
    assert repository.get(item.observation_id) is None

    unrelated = Asset(uuid4(), NOW, AssetStatus.PROVISIONAL, None)
    existing_batch = ingest_offline_names((item, replace(item, name="Conflict")))
    connection = database.connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        AssetRepository(database).add(unrelated, connection=connection)
        with pytest.raises(OfflineNamePersistenceError):
            persist_offline_names(
                existing_batch, database=database, repository=repository,
                connection=connection,
            )
        assert AssetRepository(database).get(unrelated.asset_id, connection=connection) == unrelated
        connection.rollback()
    finally:
        connection.close()
    assert AssetRepository(database).get(unrelated.asset_id) is None


def test_persistence_requires_matching_typed_database_and_repository(tmp_path):
    database = V4Database(tmp_path / "one.db")
    other = V4Database(tmp_path / "two.db")
    batch = OfflineNameIngestionBatch(())
    with pytest.raises(TypeError):
        persist_offline_names(batch, database=object(), repository=NameRepository(database))
    with pytest.raises(TypeError):
        persist_offline_names(batch, database=database, repository=object())
    with pytest.raises(ValueError, match="belong"):
        persist_offline_names(batch, database=database, repository=NameRepository(other))


def test_package_has_no_live_network_collection_dependencies():
    import nethound_name_ingestion.ingestion as ingestion_module
    import nethound_name_ingestion.models as models_module

    source = inspect.getsource(ingestion_module) + inspect.getsource(models_module)
    forbidden = (
        "socket", "requests", "urllib", "scapy", "arp_collector",
        "arp_transport", "authorization", "http://", "https://",
    )
    assert not any(term in source.casefold() for term in forbidden)
    package = Path(ingestion_module.__file__).parent
    assert {path.name for path in package.glob("*.py")} == {
        "__init__.py", "ingestion.py", "models.py",
    }


def test_derivation_and_freshness_are_explicit_downstream_operations():
    observation = ingest_offline_name(evidence())
    identifier = derive_name_identifier(observation)
    assert identifier.derived_from_observation_ids == (observation.observation_id,)
    current = derive_current_names(
        (observation,), evaluated_at=NOW,
        ttl_by_name_type={NameType.HOSTNAME: None},
    )
    assert current[0].observation is observation
