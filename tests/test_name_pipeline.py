from dataclasses import replace
from datetime import datetime, timezone
import inspect
from pathlib import Path
import sqlite3
from uuid import uuid4

import pytest

from nethound_identity import Asset, AssetStatus
from nethound_models import AssetRef, Confidence, ScanStatus
from nethound_name_adapters import (
    DhcpClientNameRecord, DhcpNameOption, DnsNameRecord, LlmnrNameRecord,
    MdnsHostRecord, MdnsInstanceRecord, NetbiosNameRecord,
    OfflineNameAdapterError, OfflineNameAttribution, PtrNameRecord,
    UnsupportedNameRecordError,
)
from nethound_name_ingestion import OfflineNamePersistenceError
from nethound_name_pipeline import (
    OfflineNamePipelineError, adapt_offline_name_records,
    prepare_offline_name_pipeline, run_offline_name_pipeline,
)
from nethound_names import NameType
from nethound_observations import ScanSession
from nethound_persistence import (
    AssetRepository, NameRepository, SessionRepository, V4Database,
)


NOW = datetime(2026, 9, 6, 8, 0, tzinfo=timezone.utc)


def attribution(**changes):
    values = dict(
        session_id=uuid4(), asset_id=uuid4(),
        asset=AssetRef(asset_id="historical", ip_address="192.0.2.8"),
        source="offline.pipeline", observed_at=NOW, reliability=Confidence.HIGH,
        raw_reference="fixture:pipeline:1",
        derived_from_observation_ids=(uuid4(),), observation_id=uuid4(),
    )
    values.update(changes)
    return OfflineNameAttribution(**values)


def records(metadata=None):
    metadata = metadata or attribution()
    attributed = (metadata,) + tuple(
        replace(metadata, observation_id=uuid4()) for _ in range(6)
    )
    return (
        DnsNameRecord(attributed[0], NameType.HOSTNAME, "dns.example", "dns.example",
                      "dns.example", "A", "192.0.2.53", 60, True),
        PtrNameRecord(attributed[1], "ptr.example", "8.2.0.192.in-addr.arpa",
                      "8.2.0.192.in-addr.arpa", "192.0.2.53", 60, True),
        MdnsHostRecord(attributed[2], "printer.local", "printer.local",
                       "printer.local", "AAAA", "2001:db8::2", 120, True),
        MdnsInstanceRecord(attributed[3], r"Printer._ipp._tcp.local", "_ipp._tcp.local",
                           "_ipp._tcp.local", "192.0.2.20", 4500, True),
        LlmnrNameRecord(attributed[4], "WORKSTATION", "WORKSTATION", "WORKSTATION",
                        "A", "192.0.2.8", 30, True),
        NetbiosNameRecord(attributed[5], "WORKSTATION", 0, "192.0.2.8", True),
        DhcpClientNameRecord(attributed[6], "client.example",
                             DhcpNameOption.OPTION_12, True),
    )


def setup_database(tmp_path, metadata):
    database = V4Database(tmp_path / f"pipeline-{uuid4()}.db")
    database.initialize()
    AssetRepository(database).add(
        Asset(metadata.asset_id, NOW, AssetStatus.PROVISIONAL, None)
    )
    SessionRepository(database).add_scan_session(ScanSession(
        metadata.session_id, NOW, NOW, ScanStatus.COMPLETED, "offline",
        None, "offline_name_pipeline", {}, None,
    ))
    return database, NameRepository(database)


def test_heterogeneous_adaptation_and_preparation_preserve_exact_order():
    items = records()
    evidence = adapt_offline_name_records(items)
    batch = prepare_offline_name_pipeline(items)
    expected = (
        NameType.HOSTNAME, NameType.PTR_NAME, NameType.MDNS_HOST,
        NameType.MDNS_INSTANCE, NameType.LLMNR_NAME, NameType.NETBIOS_NAME,
        NameType.DHCP_CLIENT_NAME,
    )
    assert tuple(item.name_type for item in evidence) == expected
    assert tuple(item.name_type for item in batch.observations) == expected
    assert tuple(item.name for item in batch.observations) == tuple(
        item.name for item in evidence
    )


def test_repeated_records_are_not_sorted_or_deduplicated():
    first = records()[0]
    second = replace(
        first,
        name="alpha.example",
        attribution=replace(first.attribution, observation_id=uuid4()),
    )
    output = prepare_offline_name_pipeline((first, second, first))
    assert [item.name for item in output.observations] == [
        "dns.example", "alpha.example", "dns.example",
    ]
    assert len(output.observations) == 3


@pytest.mark.parametrize("bad", [{}, b"packet", object()])
def test_raw_and_arbitrary_inputs_fail_exact_dispatch(bad):
    with pytest.raises(OfflineNamePipelineError) as caught:
        adapt_offline_name_records((records()[0], bad))
    error = caught.value
    assert error.stage == "dispatch" and error.record_index == 1
    assert error.input_category == type(bad).__name__
    assert isinstance(error.__cause__, TypeError)


def test_packet_like_and_duck_typed_objects_are_rejected():
    class PacketLike:
        payload = b"offline"

    class Duck:
        attribution = attribution()
        name = "host"

    for item in (PacketLike(), Duck()):
        with pytest.raises(OfflineNamePipelineError) as caught:
            adapt_offline_name_records((item,))
        assert caught.value.stage == "dispatch"


def test_supported_record_subclass_is_rejected():
    class DnsSubclass(DnsNameRecord):
        pass

    base = records()[0]
    item = DnsSubclass(*(
        getattr(base, name) for name in base.__dataclass_fields__
    ))
    with pytest.raises(OfflineNamePipelineError) as caught:
        adapt_offline_name_records((item,))
    assert caught.value.stage == "dispatch"
    assert caught.value.input_category == "DnsSubclass"


def test_generator_is_consumed_once():
    yielded = []

    def source():
        for index, item in enumerate(records()[:3]):
            yielded.append(index)
            yield item

    assert len(adapt_offline_name_records(source())) == 3
    assert yielded == [0, 1, 2]


def test_iter_failure_is_chained_at_dispatch_index_zero():
    class BrokenIterable:
        def __iter__(self):
            raise RuntimeError("controlled iter failure")

    with pytest.raises(OfflineNamePipelineError) as caught:
        adapt_offline_name_records(BrokenIterable())
    assert caught.value.stage == "dispatch"
    assert caught.value.record_index == 0
    assert isinstance(caught.value.__cause__, RuntimeError)


def test_next_failure_reports_next_expected_index():
    class BrokenIterator:
        def __init__(self):
            self.calls = 0

        def __iter__(self):
            return self

        def __next__(self):
            if self.calls == 1:
                raise RuntimeError("controlled next failure")
            self.calls += 1
            return records()[0]

    with pytest.raises(OfflineNamePipelineError) as caught:
        adapt_offline_name_records(BrokenIterator())
    assert caught.value.stage == "dispatch"
    assert caught.value.record_index == 1
    assert isinstance(caught.value.__cause__, RuntimeError)


@pytest.mark.parametrize("bad_record, cause_type", [
    (lambda: replace(records()[0], record_type="MX"), UnsupportedNameRecordError),
    (lambda: replace(records()[5], suffix=True), OfflineNameAdapterError),
    (lambda: replace(records()[6], option=15), UnsupportedNameRecordError),
    (lambda: replace(records()[0], name=None), OfflineNameAdapterError),
])
def test_adapter_failure_is_indexed_and_chained(bad_record, cause_type):
    items = (records()[0], bad_record())
    with pytest.raises(OfflineNamePipelineError) as caught:
        prepare_offline_name_pipeline(items)
    assert caught.value.stage == "adapter"
    assert caught.value.record_index == 1
    assert caught.value.input_category == type(items[1]).__name__
    assert isinstance(caught.value.__cause__, cause_type)


@pytest.mark.parametrize("invalid", [
    lambda item: replace(item, name="bad_name"),
    lambda item: MdnsHostRecord(
        item.attribution, "printer.example", None, "printer.example", "A",
        None, None, True,
    ),
    lambda item: MdnsInstanceRecord(
        item.attribution, "Printer.local", None, "_ipp._tcp.local",
        None, None, True,
    ),
])
def test_downstream_ingestion_failure_is_indexed_and_chained(invalid):
    first = records()[0]
    bad = invalid(first)
    with pytest.raises(OfflineNamePipelineError) as caught:
        prepare_offline_name_pipeline((first, bad))
    assert caught.value.stage == "ingestion"
    assert caught.value.record_index == 1
    assert caught.value.input_category == type(bad).__name__
    assert isinstance(caught.value.__cause__, (TypeError, ValueError))


def test_preparation_failure_never_reaches_persistence():
    with pytest.raises(OfflineNamePipelineError) as caught:
        run_offline_name_pipeline(
            (replace(records()[0], record_type="MX"),),
            database=object(), repository=object(),
        )
    assert caught.value.stage == "adapter"


def test_ingestion_failure_never_reaches_persistence():
    invalid = replace(records()[0], name="bad name.example")
    with pytest.raises(OfflineNamePipelineError) as caught:
        run_offline_name_pipeline(
            (invalid,), database=object(), repository=object(),
        )
    assert caught.value.stage == "ingestion"
    assert caught.value.record_index == 0


def test_uuid_factory_is_called_only_for_missing_ids_in_input_order():
    items = records()[:4]
    explicit = uuid4()
    items = (
        replace(items[0], attribution=replace(items[0].attribution, observation_id=None)),
        replace(items[1], attribution=replace(items[1].attribution, observation_id=explicit)),
        replace(items[2], attribution=replace(items[2].attribution, observation_id=None)),
        items[3],
    )
    generated = [uuid4(), uuid4()]
    calls = []

    def factory():
        value = generated[len(calls)]
        calls.append(value)
        return value

    batch = prepare_offline_name_pipeline(items, uuid_factory=factory)
    assert calls == generated
    assert [item.observation_id for item in batch.observations[:3]] == [
        generated[0], explicit, generated[1],
    ]


def test_bad_uuid_factory_is_indexed_ingestion_error():
    item = records()[0]
    item = replace(item, attribution=replace(item.attribution, observation_id=None))
    with pytest.raises(OfflineNamePipelineError) as caught:
        prepare_offline_name_pipeline((records()[1], item), uuid_factory=lambda: "bad")
    assert caught.value.stage == "ingestion"
    assert caught.value.record_index == 1


def test_duplicate_explicit_and_generated_ids_prepare_without_deduplication():
    first, second = records()[:2]
    duplicate = uuid4()
    explicit = prepare_offline_name_pipeline((
        replace(first, attribution=replace(first.attribution, observation_id=duplicate)),
        replace(second, attribution=replace(second.attribution, observation_id=duplicate)),
    ))
    assert [item.observation_id for item in explicit.observations] == [duplicate, duplicate]
    missing = tuple(
        replace(item, attribution=replace(item.attribution, observation_id=None))
        for item in (first, second)
    )
    generated = prepare_offline_name_pipeline(missing, uuid_factory=lambda: duplicate)
    assert [item.observation_id for item in generated.observations] == [duplicate, duplicate]


def test_valid_heterogeneous_batch_commits_atomically(tmp_path):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    batch = run_offline_name_pipeline(
        records(metadata), database=database, repository=repository,
    )
    assert [repository.get(item.observation_id) for item in batch.observations] == list(
        batch.observations
    )


@pytest.mark.parametrize("missing", ["asset", "session"])
def test_missing_reference_rolls_back_complete_internal_batch(tmp_path, missing):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    bad_metadata = replace(
        metadata, asset_id=uuid4() if missing == "asset" else metadata.asset_id,
        session_id=uuid4() if missing == "session" else metadata.session_id,
        observation_id=uuid4(),
    )
    items = (records(metadata)[0], records(bad_metadata)[1])
    with pytest.raises(OfflineNamePipelineError) as caught:
        run_offline_name_pipeline(items, database=database, repository=repository)
    assert caught.value.stage == "persistence"
    assert caught.value.record_index is None
    assert isinstance(caught.value.__cause__, OfflineNamePersistenceError)
    assert repository.list_for_asset(metadata.asset_id) == []


def test_duplicate_id_rolls_back_context_lineage_and_placeholders(tmp_path):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    first, second = records(metadata)[:2]
    items = (first, replace(second, attribution=metadata))
    batch = prepare_offline_name_pipeline(items)
    with pytest.raises(OfflineNamePipelineError):
        run_offline_name_pipeline(items, database=database, repository=repository)
    with database.connect() as connection:
        for table in ("name_observations", "name_protocol_contexts", "name_observation_lineage"):
            assert connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        for observation in batch.observations:
            assert connection.execute(
                "SELECT 1 FROM observation_ids WHERE observation_id=?",
                (str(observation.observation_id),),
            ).fetchone() is None
        for parent in metadata.derived_from_observation_ids:
            assert connection.execute(
                "SELECT 1 FROM observation_ids WHERE observation_id=?", (str(parent),),
            ).fetchone() is None


def test_existing_id_collision_rolls_back_only_new_internal_batch(tmp_path):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    run_offline_name_pipeline(
        (records(metadata)[0],), database=database, repository=repository,
    )
    new_metadata = replace(metadata, observation_id=uuid4())
    items = (records(new_metadata)[0], records(metadata)[0])
    with pytest.raises(OfflineNamePipelineError):
        run_offline_name_pipeline(items, database=database, repository=repository)
    assert repository.get(new_metadata.observation_id) is None
    assert repository.get(metadata.observation_id) is not None


class FailingNameRepository(NameRepository):
    def __init__(self, database):
        super().__init__(database)
        self.calls = 0

    def add(self, observation, *, connection=None):
        self.calls += 1
        super().add(observation, connection=connection)
        if self.calls == 2:
            raise RuntimeError("controlled later failure")


def test_later_repository_failure_rolls_back_internal_batch(tmp_path):
    metadata = attribution()
    database, _ = setup_database(tmp_path, metadata)
    repository = FailingNameRepository(database)
    with pytest.raises(OfflineNamePipelineError) as caught:
        run_offline_name_pipeline(
            records(metadata)[:2], database=database, repository=repository,
        )
    assert caught.value.stage == "persistence"
    assert isinstance(caught.value.__cause__, OfflineNamePersistenceError)
    assert NameRepository(database).list_for_asset(metadata.asset_id) == []


def test_caller_connection_retains_successful_transaction_ownership(tmp_path):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    connection = database.connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        batch = run_offline_name_pipeline(
            records(metadata)[:2], database=database, repository=repository,
            connection=connection,
        )
        assert connection.in_transaction
        assert repository.get(batch.observations[0].observation_id) is None
        assert repository.get(
            batch.observations[0].observation_id, connection=connection,
        ) == batch.observations[0]
        connection.rollback()
        assert not connection.in_transaction
        connection.execute("SELECT 1")
    finally:
        connection.close()
    assert repository.list_for_asset(metadata.asset_id) == []


def test_caller_commit_makes_successful_pipeline_writes_visible(tmp_path):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    connection = database.connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        batch = run_offline_name_pipeline(
            (records(metadata)[0],), database=database, repository=repository,
            connection=connection,
        )
        assert repository.get(batch.observations[0].observation_id) is None
        connection.commit()
    finally:
        connection.close()
    assert repository.get(batch.observations[0].observation_id) == batch.observations[0]


def test_caller_must_rollback_after_failure_for_batch_atomicity(tmp_path):
    metadata = attribution()
    database, repository = setup_database(tmp_path, metadata)
    first, second = records(metadata)[:2]
    unrelated = Asset(uuid4(), NOW, AssetStatus.PROVISIONAL, None)
    connection = database.connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        AssetRepository(database).add(unrelated, connection=connection)
        with pytest.raises(OfflineNamePipelineError) as caught:
            run_offline_name_pipeline(
                (first, replace(second, attribution=metadata)),
                database=database, repository=repository, connection=connection,
            )
        assert caught.value.stage == "persistence"
        assert connection.in_transaction
        assert repository.get(metadata.observation_id, connection=connection) is not None
        assert AssetRepository(database).get(
            unrelated.asset_id, connection=connection,
        ) == unrelated
        connection.rollback()
        assert not connection.in_transaction
        connection.execute("SELECT 1")
    finally:
        connection.close()
    assert repository.get(metadata.observation_id) is None
    assert AssetRepository(database).get(unrelated.asset_id) is None


def test_empty_pipeline_is_valid_and_writes_nothing(tmp_path):
    assert adapt_offline_name_records(()) == ()
    assert prepare_offline_name_pipeline(()).observations == ()
    database = V4Database(tmp_path / "empty-pipeline.db")
    database.initialize()
    batch = run_offline_name_pipeline(
        (), database=database, repository=NameRepository(database),
    )
    assert batch.observations == ()
    with database.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM name_observations").fetchone()[0] == 0


def test_explicit_failed_protocol_record_is_factual_evidence(tmp_path):
    metadata = attribution()
    failed = PtrNameRecord(
        metadata, None, None, None, None, None, False,
        "timeout", "offline evidence recorded no answer",
    )
    database, repository = setup_database(tmp_path, metadata)
    batch = run_offline_name_pipeline(
        (failed,), database=database, repository=repository,
    )
    assert not batch.observations[0].success
    assert repository.get(metadata.observation_id) == batch.observations[0]


def test_pipeline_has_no_live_or_expanded_scope_dependencies():
    import nethound_name_pipeline.pipeline as pipeline_module

    source = inspect.getsource(pipeline_module).casefold()
    forbidden = (
        "socket", "requests", "urllib", "scapy", "pcap", "collector",
        "transport", "nethound_discovery", "external api", "correlation",
        "assetrepository", "sessionrepository", "derive_name_identifier",
        "derive_current_names", "savepoint", ".execute(", ".commit(",
        ".rollback(", "migration",
    )
    assert not any(term in source for term in forbidden)
    package = Path(pipeline_module.__file__).parent
    assert {path.name for path in package.glob("*.py")} == {
        "__init__.py", "pipeline.py",
    }
