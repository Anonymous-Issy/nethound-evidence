"""Explicit ordered SQLite migrations for the isolated v4 database."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]

    @property
    def checksum(self) -> str:
        return hashlib.sha256("\n".join(self.statements).encode()).hexdigest()


TABLES = (
    "schema_metadata", "schema_migrations", "assets", "sessions",
    "scan_sessions", "observation_ids", "observation_entities",
    "observation_asset_refs", "generic_observations", "service_observations",
    "identifier_observations", "identifier_service_fingerprints",
    "identifier_observation_lineage", "correlation_results",
    "correlation_signals", "correlation_result_signals",
    "correlation_signal_observations", "correlation_signal_roots",
    "correlation_excluded_observations",
    "name_observations", "name_protocol_contexts",
    "name_observation_lineage",
)


S = (
"""CREATE TABLE schema_metadata (metadata_id INTEGER PRIMARY KEY CHECK(metadata_id=1), schema_version INTEGER NOT NULL, created_at TEXT NOT NULL, application_version TEXT NOT NULL)""",
"""CREATE TABLE schema_migrations (migration_version INTEGER PRIMARY KEY, migration_name TEXT NOT NULL UNIQUE, migration_hash TEXT NOT NULL, applied_at TEXT NOT NULL)""",
"""CREATE TABLE assets (asset_id TEXT PRIMARY KEY, created_at TEXT NOT NULL, status TEXT NOT NULL, primary_label TEXT)""",
"""CREATE TABLE sessions (session_id TEXT PRIMARY KEY, session_kind TEXT NOT NULL)""",
"""CREATE TABLE scan_sessions (session_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, completed_at TEXT, status TEXT NOT NULL, target TEXT NOT NULL, interface TEXT, scan_type TEXT NOT NULL, configuration_json TEXT NOT NULL, error_summary TEXT, FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE RESTRICT)""",
"""CREATE TABLE observation_ids (observation_id TEXT PRIMARY KEY, materialized INTEGER NOT NULL CHECK(materialized IN(0,1)))""",
"""CREATE TABLE observation_entities (observation_id TEXT PRIMARY KEY, observation_kind TEXT NOT NULL CHECK(observation_kind IN('generic','service','identifier')), session_id TEXT NOT NULL, asset_id TEXT NOT NULL, timestamp TEXT NOT NULL, source TEXT NOT NULL, reliability TEXT NOT NULL, success INTEGER, error_type TEXT, error_message TEXT, FOREIGN KEY(observation_id) REFERENCES observation_ids(observation_id) ON DELETE RESTRICT, FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE RESTRICT, FOREIGN KEY(asset_id) REFERENCES assets(asset_id) ON DELETE RESTRICT, CHECK(((observation_kind IN('generic','service')) AND success IN(0,1) AND ((success=1 AND error_type IS NULL AND error_message IS NULL) OR (success=0 AND (error_type IS NOT NULL OR error_message IS NOT NULL)))) OR (observation_kind='identifier' AND success IS NULL AND error_type IS NULL AND error_message IS NULL)))""",
"""CREATE TABLE observation_asset_refs (observation_id TEXT PRIMARY KEY, observed_asset_id TEXT, observed_mac_address TEXT, observed_ip_address TEXT, observed_hostname TEXT, FOREIGN KEY(observation_id) REFERENCES observation_entities(observation_id) ON DELETE RESTRICT, CHECK(observed_asset_id IS NOT NULL OR observed_mac_address IS NOT NULL OR observed_ip_address IS NOT NULL OR observed_hostname IS NOT NULL))""",
"""CREATE TABLE generic_observations (observation_id TEXT PRIMARY KEY, observation_type TEXT NOT NULL, value_json TEXT NOT NULL, service_address TEXT, service_protocol TEXT, service_port INTEGER, service_name TEXT, FOREIGN KEY(observation_id) REFERENCES observation_entities(observation_id) ON DELETE RESTRICT, CHECK(service_port IS NULL OR service_port BETWEEN 1 AND 65535), CHECK((service_protocol IS NULL AND service_port IS NULL AND service_address IS NULL AND service_name IS NULL) OR (service_protocol IS NOT NULL AND service_port IS NOT NULL)))""",
"""CREATE TABLE service_observations (observation_id TEXT PRIMARY KEY, address TEXT, protocol TEXT NOT NULL, port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535), service_name TEXT, state TEXT NOT NULL, banner TEXT, product TEXT, version TEXT, FOREIGN KEY(observation_id) REFERENCES observation_entities(observation_id) ON DELETE RESTRICT)""",
"""CREATE TABLE identifier_observations (observation_id TEXT PRIMARY KEY, identifier_type TEXT NOT NULL, interface TEXT, interface_scope TEXT NOT NULL, value_kind TEXT NOT NULL CHECK(value_kind IN('text','service_fingerprint')), value_text TEXT, normalized_value TEXT, FOREIGN KEY(observation_id) REFERENCES observation_entities(observation_id) ON DELETE RESTRICT, CHECK((value_kind='text' AND value_text IS NOT NULL AND normalized_value IS NOT NULL) OR (value_kind='service_fingerprint' AND value_text IS NULL AND normalized_value IS NULL)))""",
"""CREATE TABLE identifier_service_fingerprints (observation_id TEXT PRIMARY KEY, protocol TEXT NOT NULL, port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535), service_name TEXT, product TEXT, version TEXT, fingerprint TEXT, FOREIGN KEY(observation_id) REFERENCES identifier_observations(observation_id) ON DELETE RESTRICT)""",
"""CREATE TABLE identifier_observation_lineage (identifier_observation_id TEXT NOT NULL, parent_observation_id TEXT NOT NULL, ordinal INTEGER NOT NULL, PRIMARY KEY(identifier_observation_id,parent_observation_id), UNIQUE(identifier_observation_id,ordinal), FOREIGN KEY(identifier_observation_id) REFERENCES identifier_observations(observation_id) ON DELETE RESTRICT, FOREIGN KEY(parent_observation_id) REFERENCES observation_ids(observation_id) ON DELETE RESTRICT)""",
"""CREATE TABLE correlation_results (correlation_id TEXT PRIMARY KEY, left_asset_id TEXT NOT NULL, right_asset_id TEXT NOT NULL, decision TEXT NOT NULL, confidence TEXT NOT NULL, rationale TEXT NOT NULL, evaluated_at TEXT NOT NULL, correlation_engine_version TEXT NOT NULL, max_evidence_age_us INTEGER, max_cross_observation_gap_us INTEGER, stable_identity_max_gap_us INTEGER, minimum_vendor_reliability TEXT NOT NULL, FOREIGN KEY(left_asset_id) REFERENCES assets(asset_id) ON DELETE RESTRICT, FOREIGN KEY(right_asset_id) REFERENCES assets(asset_id) ON DELETE RESTRICT, CHECK(left_asset_id < right_asset_id))""",
"""CREATE TABLE correlation_signals (signal_id TEXT PRIMARY KEY, signal_type TEXT NOT NULL, signal_family TEXT NOT NULL, direction TEXT NOT NULL, strength TEXT NOT NULL, left_asset_id TEXT NOT NULL, right_asset_id TEXT NOT NULL, reliability TEXT NOT NULL, timestamp TEXT NOT NULL, rationale TEXT NOT NULL, FOREIGN KEY(left_asset_id) REFERENCES assets(asset_id) ON DELETE RESTRICT, FOREIGN KEY(right_asset_id) REFERENCES assets(asset_id) ON DELETE RESTRICT, CHECK(left_asset_id < right_asset_id))""",
"""CREATE TABLE correlation_result_signals (correlation_id TEXT NOT NULL, signal_id TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN('supporting','contradictory')), ordinal INTEGER NOT NULL, PRIMARY KEY(correlation_id,signal_id), UNIQUE(correlation_id,role,ordinal), FOREIGN KEY(correlation_id) REFERENCES correlation_results(correlation_id) ON DELETE RESTRICT, FOREIGN KEY(signal_id) REFERENCES correlation_signals(signal_id) ON DELETE RESTRICT)""",
"""CREATE TABLE correlation_signal_observations (signal_id TEXT NOT NULL, observation_id TEXT NOT NULL, ordinal INTEGER NOT NULL, PRIMARY KEY(signal_id,observation_id), UNIQUE(signal_id,ordinal), FOREIGN KEY(signal_id) REFERENCES correlation_signals(signal_id) ON DELETE RESTRICT, FOREIGN KEY(observation_id) REFERENCES identifier_observations(observation_id) ON DELETE RESTRICT)""",
"""CREATE TABLE correlation_signal_roots (signal_id TEXT NOT NULL, root_observation_id TEXT NOT NULL, ordinal INTEGER NOT NULL, PRIMARY KEY(signal_id,root_observation_id), UNIQUE(signal_id,ordinal), FOREIGN KEY(signal_id) REFERENCES correlation_signals(signal_id) ON DELETE RESTRICT, FOREIGN KEY(root_observation_id) REFERENCES observation_ids(observation_id) ON DELETE RESTRICT)""",
"""CREATE TABLE correlation_excluded_observations (correlation_id TEXT NOT NULL, observation_id TEXT NOT NULL, ordinal INTEGER NOT NULL, PRIMARY KEY(correlation_id,observation_id), UNIQUE(correlation_id,ordinal), FOREIGN KEY(correlation_id) REFERENCES correlation_results(correlation_id) ON DELETE RESTRICT, FOREIGN KEY(observation_id) REFERENCES identifier_observations(observation_id) ON DELETE RESTRICT)""",
"CREATE INDEX idx_observation_asset_time ON observation_entities(asset_id,timestamp DESC)",
"CREATE INDEX idx_observation_session_time ON observation_entities(session_id,timestamp)",
"CREATE INDEX idx_observation_time ON observation_entities(timestamp)",
"CREATE INDEX idx_service_endpoint ON service_observations(protocol,port,address)",
"CREATE INDEX idx_identifier_type_normalized ON identifier_observations(identifier_type,normalized_value)",
"CREATE INDEX idx_scan_started ON scan_sessions(started_at DESC)",
"CREATE INDEX idx_scan_status_started ON scan_sessions(status,started_at DESC)",
"CREATE INDEX idx_correlation_pair_time ON correlation_results(left_asset_id,right_asset_id,evaluated_at DESC)",
"CREATE INDEX idx_result_signals_role ON correlation_result_signals(correlation_id,role,ordinal)",
)

MIGRATION_001 = Migration(1, "create_v4_schema", S)

N = (
"""CREATE TABLE name_observations (observation_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, asset_id TEXT NOT NULL, observed_asset_id TEXT, observed_mac_address TEXT, observed_ip_address TEXT, observed_hostname TEXT, name_type TEXT NOT NULL CHECK(name_type IN('hostname','fqdn','mdns_host','mdns_instance','llmnr_name','netbios_name','dhcp_client_name','ptr_name','user_label')), name TEXT, normalized_name TEXT, source TEXT NOT NULL, interface TEXT, interface_scope TEXT NOT NULL, observed_at TEXT NOT NULL, reliability TEXT NOT NULL, success INTEGER NOT NULL CHECK(success IN(0,1)), error_type TEXT, error_message TEXT, expires_at TEXT, raw_reference TEXT, FOREIGN KEY(observation_id) REFERENCES observation_ids(observation_id) ON DELETE RESTRICT, FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE RESTRICT, FOREIGN KEY(asset_id) REFERENCES assets(asset_id) ON DELETE RESTRICT, CHECK(observed_asset_id IS NOT NULL OR observed_mac_address IS NOT NULL OR observed_ip_address IS NOT NULL OR observed_hostname IS NOT NULL), CHECK((success=1 AND name IS NOT NULL AND normalized_name IS NOT NULL AND error_type IS NULL AND error_message IS NULL) OR (success=0 AND name IS NULL AND normalized_name IS NULL AND error_type IS NOT NULL AND error_message IS NOT NULL)))""",
"""CREATE TABLE name_protocol_contexts (observation_id TEXT PRIMARY KEY, query_name TEXT, answer_owner TEXT, responder_ip TEXT, record_type TEXT, ttl_seconds INTEGER, netbios_suffix INTEGER, FOREIGN KEY(observation_id) REFERENCES name_observations(observation_id) ON DELETE RESTRICT, CHECK(ttl_seconds IS NULL OR ttl_seconds BETWEEN 0 AND 4294967295), CHECK(netbios_suffix IS NULL OR netbios_suffix BETWEEN 0 AND 255))""",
"""CREATE TABLE name_observation_lineage (name_observation_id TEXT NOT NULL, parent_observation_id TEXT NOT NULL, ordinal INTEGER NOT NULL CHECK(ordinal >= 0), PRIMARY KEY(name_observation_id,parent_observation_id), UNIQUE(name_observation_id,ordinal), FOREIGN KEY(name_observation_id) REFERENCES name_observations(observation_id) ON DELETE RESTRICT, FOREIGN KEY(parent_observation_id) REFERENCES observation_ids(observation_id) ON DELETE RESTRICT)""",
"CREATE INDEX idx_name_asset_time ON name_observations(asset_id,observed_at,observation_id)",
"CREATE INDEX idx_name_type_normalized ON name_observations(name_type,normalized_name)",
"CREATE INDEX idx_name_session_time ON name_observations(session_id,observed_at,observation_id)",
)

MIGRATION_002 = Migration(2, "add_name_observation_persistence", N)
MIGRATIONS = (MIGRATION_001, MIGRATION_002)
