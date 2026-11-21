import hashlib
import inspect
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from nethound_enrichment import (
    CsvOuiRegistry,
    OuiEnricher,
    OuiEnrichmentBatch,
    OuiLookupResult,
    OuiLookupStatus,
    OuiPersistenceError,
    OuiRegistryError,
    OuiRegistryMetadata,
    persist_oui_enrichment,
)
from nethound_identity import (
    Asset,
    AssetStatus,
    IdentifierObservation,
    IdentifierType,
    InterfaceScope,
)
from nethound_models import Confidence, ScanStatus
from nethound_observations import ScanSession
from nethound_persistence import (
    AssetRepository,
    IdentityRepository,
    SessionRepository,
    V4Database,
)


NOW = datetime(2026, 9, 3, 4, 0, tzinfo=timezone.utc)
FIXTURE = Path(__file__).parent / "fixtures" / "oui_registry_sample.csv"


def sha256(path=FIXTURE):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def registry(path=FIXTURE, *, version="2026.09-test", checksum=None):
    return CsvOuiRegistry(
        path,
        provider="synthetic-ieee",
        dataset_version=version,
        expected_sha256=checksum or sha256(path),
    )


def mac_observation(mac="00:11:22:33:4a:bc", **changes):
    values = dict(
        asset_id=uuid4(),
        identifier_type=IdentifierType.MAC_ADDRESS,
        value=mac,
        source="discovery.arp",
        timestamp=NOW,
        session_id=uuid4(),
        reliability=Confidence.HIGH,
        interface="Ethernet",
        interface_scope=InterfaceScope.COLLECTION_INTERFACE,
        derived_from_observation_ids=(uuid4(),),
    )
    values.update(changes)
    return IdentifierObservation(**values)


def write_registry(tmp_path, rows, header="prefix,prefix_length,registrant\n"):
    path = tmp_path / "registry.csv"
    path.write_text(header + "".join(f"{row}\n" for row in rows), encoding="utf-8")
    return path


def test_fixture_metadata_is_explicit_and_checksum_is_calculated_from_content():
    value = registry()
    assert value.metadata == OuiRegistryMetadata(
        "synthetic-ieee", "2026.09-test", f"sha256:{sha256()}"
    )
    assert value.metadata.source == "oui.registry:synthetic-ieee:2026.09-test"


@pytest.mark.parametrize("field", ["provider", "dataset_version"])
def test_metadata_rejects_blank_or_unstable_tokens(field):
    values = dict(provider="provider", dataset_version="v1", dataset_checksum="sha256:" + "0" * 64)
    values[field] = "bad value"
    with pytest.raises(ValueError):
        OuiRegistryMetadata(**values)


@pytest.mark.parametrize("checksum", ["", "0" * 64, "sha256:ABC", "md5:" + "0" * 32])
def test_metadata_rejects_noncanonical_checksum(checksum):
    with pytest.raises((TypeError, ValueError)):
        OuiRegistryMetadata("provider", "v1", checksum)


def test_local_provider_requires_path_object():
    with pytest.raises(TypeError):
        CsvOuiRegistry(str(FIXTURE), provider="p", dataset_version="v1", expected_sha256=sha256())


def test_missing_registry_file_is_explicit_registry_error(tmp_path):
    with pytest.raises(OuiRegistryError, match="could not read"):
        registry(tmp_path / "missing.csv", checksum="0" * 64)


def test_checksum_mismatch_is_rejected():
    with pytest.raises(OuiRegistryError, match="checksum mismatch"):
        registry(checksum="0" * 64)


def test_registry_loading_is_deterministic():
    left, right = registry(), registry()
    assert left.metadata == right.metadata
    assert left.records == right.records


def test_registry_records_are_sorted_longest_prefix_first():
    assert [record.prefix_length for record in registry().records] == [36, 28, 24, 24]


@pytest.mark.parametrize(
    ("mac", "length", "registrant"),
    [
        ("00:11:22:aa:bb:cc", 24, "Example Networks"),
        ("00:11:22:3f:aa:bb", 28, "Example Specialized"),
        ("00:11:22:33:4a:bb", 36, "Example Embedded"),
    ],
)
def test_variable_length_longest_prefix_matching(mac, length, registrant):
    result = registry().lookup(mac)
    assert result.status is OuiLookupStatus.MATCHED
    assert result.prefix_length == length
    assert result.registrant == registrant


def test_overlapping_prefix_uses_longest_match():
    result = registry().lookup("00:11:22:33:4f:ff")
    assert (result.matched_prefix, result.registrant) == (
        "001122334/36", "Example Embedded"
    )


def test_mac_normalization_is_deterministic():
    first = registry().lookup("00-11-22-3A-BB-CC")
    second = registry().lookup("00:11:22:3a:bb:cc")
    assert first == second
    assert first.queried_mac == "00:11:22:3a:bb:cc"


def test_unmatched_mac_has_no_fake_registrant():
    result = registry().lookup("10:20:30:40:50:60")
    assert result.status is OuiLookupStatus.UNMATCHED
    assert result.registrant is result.matched_prefix is result.prefix_length is None


@pytest.mark.parametrize(
    "mac",
    [
        "02:11:22:33:44:55",
        "01:00:5e:00:00:01",
        "ff:ff:ff:ff:ff:ff",
        "00:00:00:00:00:00",
        "not-a-mac",
    ],
)
def test_ineligible_mac_classes_never_receive_oui_attribution(mac):
    result = registry().lookup(mac)
    assert result.status is OuiLookupStatus.INELIGIBLE
    assert result.registrant is None


@pytest.mark.parametrize(
    "row",
    [
        "ZZ:11:22,24,Bad Hex",
        "00:11,24,Too Short",
        "00:11:22:3,49,Too Long",
        "00:11:22:3,0,Zero Length",
        "00:11:22:3,not-int,Bad Length",
        "00:11:22:3f,25,Nonzero Unused Bits",
    ],
)
def test_malformed_prefixes_fail_loading_deterministically(tmp_path, row):
    path = write_registry(tmp_path, [row])
    with pytest.raises(OuiRegistryError):
        registry(path)


@pytest.mark.parametrize(
    ("header", "rows"),
    [
        ("wrong,header,columns\n", ["00:11:22,24,Registrant"]),
        ("prefix,prefix_length,registrant\n", ["00:11:22,24,"]),
        ("prefix,prefix_length,registrant\n", ["00:11:22,24, Registrant"]),
        ("prefix,prefix_length,registrant\n", []),
        ("prefix,prefix_length,registrant\n", ["00:11:22,24,Registrant,extra"]),
    ],
)
def test_malformed_registry_rows_are_rejected(tmp_path, header, rows):
    path = write_registry(tmp_path, rows, header=header)
    with pytest.raises(OuiRegistryError):
        registry(path)


def test_identical_duplicate_prefix_is_collapsed(tmp_path):
    path = write_registry(tmp_path, [
        "00:11:22,24,Registrant", "00:11:22,24,Registrant",
    ])
    assert len(registry(path).records) == 1


def test_conflicting_duplicate_prefix_is_rejected(tmp_path):
    path = write_registry(tmp_path, [
        "00:11:22,24,Registrant A", "00:11:22,24,Registrant B",
    ])
    with pytest.raises(OuiRegistryError, match="conflicting duplicate"):
        registry(path)


def test_matched_lookup_result_requires_complete_match_data():
    with pytest.raises(ValueError):
        OuiLookupResult(OuiLookupStatus.MATCHED, "00:11:22:33:44:55", registry().metadata)


def test_nonmatched_lookup_result_rejects_match_data():
    with pytest.raises(ValueError):
        OuiLookupResult(
            OuiLookupStatus.UNMATCHED, "00:11:22:33:44:55", registry().metadata,
            "001122/24", 24, "Registrant",
        )


def test_registry_error_result_requires_error_information():
    with pytest.raises((TypeError, ValueError)):
        OuiLookupResult(OuiLookupStatus.REGISTRY_ERROR, None, registry().metadata)


def test_enricher_constructs_high_reliability_vendor_identifier_with_provenance():
    source = mac_observation()
    batch = OuiEnricher(registry()).enrich_batch([source], enriched_at=NOW)
    identifier = batch.identifiers[0]
    assert identifier.identifier_type is IdentifierType.VENDOR_OUI
    assert identifier.value == "Example Embedded"
    assert identifier.source == "oui.registry:synthetic-ieee:2026.09-test"
    assert identifier.reliability is Confidence.HIGH
    assert identifier.asset_id == source.asset_id
    assert identifier.session_id == source.session_id
    assert identifier.interface == source.interface
    assert identifier.derived_from_observation_ids == (source.observation_id,)


def test_enrichment_preserves_shared_arp_to_mac_to_oui_lineage():
    arp_id = uuid4()
    source = mac_observation(derived_from_observation_ids=(arp_id,))
    vendor = OuiEnricher(registry()).enrich_batch([source], enriched_at=NOW).identifiers[0]
    assert source.derived_from_observation_ids == (arp_id,)
    assert vendor.derived_from_observation_ids == (source.observation_id,)


@pytest.mark.parametrize("mac", ["02:11:22:33:44:55", "10:20:30:40:50:60"])
def test_ineligible_or_unmatched_enrichment_creates_no_identifier(mac):
    batch = OuiEnricher(registry()).enrich_batch([mac_observation(mac)], enriched_at=NOW)
    assert batch.identifiers == ()
    assert batch.outcomes[0].identifier is None


def test_batch_duplicate_source_is_reported_and_not_created_twice():
    source = mac_observation()
    batch = OuiEnricher(registry()).enrich_batch([source, source], enriched_at=NOW)
    assert len(batch.outcomes) == 2
    assert len(batch.identifiers) == 1
    assert not batch.outcomes[0].duplicate_in_batch
    assert batch.outcomes[1].duplicate_in_batch
    assert batch.outcomes[0].identifier is batch.outcomes[1].identifier


def test_distinct_sessions_and_source_observations_preserve_separate_history():
    first, second = mac_observation(), mac_observation()
    batch = OuiEnricher(registry()).enrich_batch([first, second], enriched_at=NOW)
    assert len(batch.identifiers) == 2
    assert {item.session_id for item in batch.identifiers} == {first.session_id, second.session_id}


def test_changed_registry_version_produces_distinct_historical_derivation():
    source = mac_observation()
    first = OuiEnricher(registry(version="v1")).enrich_batch([source], enriched_at=NOW)
    second = OuiEnricher(registry(version="v2")).enrich_batch(
        [source], enriched_at=NOW + timedelta(days=1)
    )
    assert first.identifiers[0].source.endswith(":v1")
    assert second.identifiers[0].source.endswith(":v2")
    assert first.identifiers[0].observation_id != second.identifiers[0].observation_id


def test_non_mac_identifier_input_is_rejected():
    source = replace(mac_observation(), identifier_type=IdentifierType.HOSTNAME, value="host")
    with pytest.raises(ValueError, match="MAC_ADDRESS"):
        OuiEnricher(registry()).enrich_batch([source], enriched_at=NOW)


@pytest.mark.parametrize("when", [datetime(2026, 9, 3), datetime(2026, 9, 3, tzinfo=timezone(timedelta(hours=1)))])
def test_enrichment_requires_strict_utc(when):
    with pytest.raises(ValueError):
        OuiEnricher(registry()).enrich_batch([], enriched_at=when)


class BrokenRegistry:
    metadata = OuiRegistryMetadata("broken", "v1", "sha256:" + "0" * 64)

    def lookup(self, mac_address):
        raise OuiRegistryError("controlled local registry failure")


def test_registry_query_failure_is_a_typed_outcome_not_unknown_vendor():
    batch = OuiEnricher(BrokenRegistry()).enrich_batch([mac_observation()], enriched_at=NOW)
    outcome = batch.outcomes[0]
    assert outcome.lookup.status is OuiLookupStatus.REGISTRY_ERROR
    assert outcome.lookup.error_type == "OuiRegistryError"
    assert outcome.identifier is None


def setup_persistence(tmp_path, sources):
    database = V4Database(tmp_path / "phase6a-v4.db")
    database.initialize()
    assets = {source.asset_id for source in sources}
    sessions = {source.session_id for source in sources}
    for asset_id in assets:
        AssetRepository(database).add(Asset(asset_id, NOW, AssetStatus.PROVISIONAL))
    for session_id in sessions:
        SessionRepository(database).add_scan_session(ScanSession(
            session_id=session_id,
            started_at=NOW,
            completed_at=NOW,
            status=ScanStatus.COMPLETED,
            target="192.0.2.1/32",
            interface="Ethernet",
            scan_type="arp_discovery",
            configuration={},
            error_summary=None,
        ))
    repository = IdentityRepository(database)
    for source in sources:
        repository.add_identifier(source)
    return database, repository


def test_existing_schema_round_trips_vendor_identifier_and_lineage(tmp_path):
    source = mac_observation()
    database, repository = setup_persistence(tmp_path, [source])
    batch = OuiEnricher(registry()).enrich_batch([source], enriched_at=NOW)
    persist_oui_enrichment(batch, database=database, repository=repository)
    loaded = repository.get_identifier(batch.identifiers[0].observation_id)
    assert loaded == batch.identifiers[0]
    assert loaded.derived_from_observation_ids == (source.observation_id,)
    assert database.schema_version() == 2


def test_registry_versions_coexist_append_only_in_existing_schema(tmp_path):
    source = mac_observation()
    database, repository = setup_persistence(tmp_path, [source])
    batches = [
        OuiEnricher(registry(version=version)).enrich_batch(
            [source], enriched_at=NOW + timedelta(days=index)
        )
        for index, version in enumerate(("v1", "v2"))
    ]
    for batch in batches:
        persist_oui_enrichment(batch, database=database, repository=repository)
    vendors = repository.list_identifiers_for_asset(
        source.asset_id, identifier_type=IdentifierType.VENDOR_OUI
    )
    assert [item.source for item in vendors] == [
        "oui.registry:synthetic-ieee:v1", "oui.registry:synthetic-ieee:v2"
    ]


class FailingIdentityRepository(IdentityRepository):
    def __init__(self, database):
        super().__init__(database)
        self.calls = 0

    def add_identifier(self, observation, *, connection=None):
        self.calls += 1
        super().add_identifier(observation, connection=connection)
        if self.calls == 2:
            raise RuntimeError("controlled persistence failure")


def test_persistence_failure_rolls_back_entire_derived_batch(tmp_path):
    first, second = mac_observation(), mac_observation(mac="08:00:27:12:34:56")
    database, repository = setup_persistence(tmp_path, [first, second])
    batch = OuiEnricher(registry()).enrich_batch([first, second], enriched_at=NOW)
    with pytest.raises(OuiPersistenceError):
        persist_oui_enrichment(
            batch, database=database,
            repository=FailingIdentityRepository(database),
        )
    assert repository.list_identifiers_for_asset(
        first.asset_id, identifier_type=IdentifierType.VENDOR_OUI
    ) == []
    assert repository.list_identifiers_for_asset(
        second.asset_id, identifier_type=IdentifierType.VENDOR_OUI
    ) == []


def test_enrichment_api_contains_no_manufacturer_device_or_os_claim_fields():
    fields = set(OuiLookupResult.__dataclass_fields__)
    assert not fields.intersection({"manufacturer", "device_type", "owner", "os"})


def test_provider_and_enricher_have_no_network_dependency_imports():
    import nethound_enrichment.oui_enricher as enricher_module
    import nethound_enrichment.oui_registry as registry_module

    source = inspect.getsource(registry_module) + inspect.getsource(enricher_module)
    assert "requests" not in source
    assert "urllib" not in source
    assert "socket" not in source
    assert "http://" not in source and "https://" not in source


def test_enrichment_does_not_invoke_phase3_correlation(monkeypatch):
    import nethound_identity

    monkeypatch.setattr(
        nethound_identity, "propose_asset_correlation",
        lambda *args, **kwargs: pytest.fail("correlation must not run"),
    )
    assert len(OuiEnricher(registry()).enrich_batch(
        [mac_observation()], enriched_at=NOW
    ).identifiers) == 1
