from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest

from nethound_models import (
    AssetRef,
    Confidence,
    Evidence,
    Finding,
    FindingStatus,
    ProbeResult,
    ProbeStatus,
    ScanStatus,
    ServiceRef,
    Severity,
)


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)
SESSION_ID = uuid4()
_UNSET = object()


def make_asset() -> AssetRef:
    return AssetRef(
        asset_id="asset-1",
        mac_address="aa:bb:cc:dd:ee:ff",
        ip_address="192.0.2.10",
    )


def make_service(port: int = 445) -> ServiceRef:
    return ServiceRef(
        protocol="tcp",
        port=port,
        address="192.0.2.10",
        service_name="smb",
    )


def make_evidence(
    observation_type: str = "probe_response", observed_value=_UNSET
) -> Evidence:
    if observed_value is _UNSET:
        observed_value = {"response": "accepted"}
    return Evidence(
        source="test.probe",
        observation_type=observation_type,
        observed_value=observed_value,
        timestamp=NOW,
        reliability=Confidence.HIGH,
        session_id=SESSION_ID,
    )


def make_finding(
    *,
    status: FindingStatus = FindingStatus.POSSIBLE,
    evidence: tuple[Evidence, ...] | None = None,
) -> Finding:
    if evidence is None:
        evidence = (make_evidence(),)
    return Finding(
        rule_id="NH-TEST-001",
        title="Test finding",
        status=status,
        severity=Severity.CRITICAL,
        confidence=Confidence.LOW,
        rationale="Test rationale",
        evidence=evidence,
        timestamp=NOW,
        remediation="Test remediation",
        asset=make_asset(),
        service=make_service(),
    )


def make_probe_result(
    *,
    status: ProbeStatus = ProbeStatus.DETECTED,
    evidence: tuple[Evidence, ...] | None = None,
    error_type: str | None = None,
    error_message: str | None = None,
) -> ProbeResult:
    if evidence is None:
        evidence = (make_evidence(),)
    return ProbeResult(
        probe_id="NH-PROBE-TEST",
        status=status,
        summary="Test probe result",
        evidence=evidence,
        timestamp=NOW,
        asset=make_asset(),
        service=make_service(),
        error_type=error_type,
        error_message=error_message,
        duration_ms=25,
    )


def test_enum_values_are_stable_strings():
    assert FindingStatus.POSSIBLE.value == "possible"
    assert ProbeStatus.DETECTED.value == "detected"
    assert ProbeStatus.NOT_DETECTED.value == "not_detected"
    assert ScanStatus.PARTIAL.value == "partial"
    assert Severity.CRITICAL.value == "critical"
    assert Confidence.LOW.value == "low"


def test_probe_status_does_not_contain_confirmed():
    assert "CONFIRMED" not in ProbeStatus.__members__


def test_finding_concepts_remain_independent():
    finding = make_finding()
    assert finding.severity is Severity.CRITICAL
    assert finding.status is FindingStatus.POSSIBLE
    assert finding.confidence is Confidence.LOW
    assert finding.evidence[0].reliability is Confidence.HIGH


def test_evidence_and_finding_generate_unique_uuids():
    evidence_one, evidence_two = make_evidence(), make_evidence()
    finding_one, finding_two = make_finding(), make_finding()
    assert isinstance(evidence_one.evidence_id, UUID)
    assert evidence_one.evidence_id != evidence_two.evidence_id
    assert isinstance(finding_one.finding_id, UUID)
    assert finding_one.finding_id != finding_two.finding_id


def test_models_are_structurally_immutable():
    evidence = make_evidence()
    with pytest.raises(FrozenInstanceError):
        evidence.source = "changed"


def test_evidence_defensively_copies_observed_value():
    original = {"port": 445, "nested": ["SMBv1"]}
    evidence = make_evidence(observed_value=original)
    original["port"] = 1234
    original["nested"].append("changed")
    assert evidence.observed_value == {"port": 445, "nested": ["SMBv1"]}


def test_utc_timestamp_is_accepted():
    assert make_evidence().timestamp == NOW


@pytest.mark.parametrize(
    "factory",
    [
        lambda timestamp: Evidence(
            source="test",
            observation_type="probe_response",
            observed_value=True,
            timestamp=timestamp,
            reliability=Confidence.HIGH,
            session_id=SESSION_ID,
        ),
        lambda timestamp: Finding(
            rule_id="NH-TEST",
            title="Test",
            status=FindingStatus.INFORMATIONAL,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            rationale="Test",
            evidence=(),
            timestamp=timestamp,
            remediation="Review",
            asset=make_asset(),
        ),
        lambda timestamp: ProbeResult(
            probe_id="NH-PROBE",
            status=ProbeStatus.NOT_RUN,
            summary="Not run",
            evidence=(),
            timestamp=timestamp,
            asset=make_asset(),
        ),
    ],
)
def test_naive_timestamp_is_rejected(factory):
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        factory(datetime(2026, 8, 29, 12, 0))


@pytest.mark.parametrize(
    "factory",
    [
        lambda timestamp: Evidence(
            source="test",
            observation_type="probe_response",
            observed_value=True,
            timestamp=timestamp,
            reliability=Confidence.HIGH,
            session_id=SESSION_ID,
        ),
        lambda timestamp: Finding(
            rule_id="NH-TEST",
            title="Test",
            status=FindingStatus.INFORMATIONAL,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            rationale="Test",
            evidence=(),
            timestamp=timestamp,
            remediation="Review",
            asset=make_asset(),
        ),
        lambda timestamp: ProbeResult(
            probe_id="NH-PROBE",
            status=ProbeStatus.NOT_RUN,
            summary="Not run",
            evidence=(),
            timestamp=timestamp,
            asset=make_asset(),
        ),
    ],
)
def test_non_utc_aware_timestamp_is_rejected(factory):
    non_utc = datetime(
        2026, 8, 29, 20, 0, tzinfo=timezone(timedelta(hours=8))
    )
    with pytest.raises(ValueError, match="zero offset"):
        factory(non_utc)


@pytest.mark.parametrize("port", [1, 22, 65535])
def test_service_accepts_valid_ports(port):
    assert ServiceRef(protocol="tcp", port=port).port == port


@pytest.mark.parametrize("port", [0, -1, 65536, 100000])
def test_service_rejects_out_of_range_ports(port):
    with pytest.raises(ValueError, match="between 1 and 65535"):
        ServiceRef(protocol="tcp", port=port)


@pytest.mark.parametrize("port", [True, 22.0, "22"])
def test_service_rejects_non_integer_ports(port):
    with pytest.raises(TypeError, match="integer"):
        ServiceRef(protocol="tcp", port=port)


def test_asset_requires_an_identifier():
    with pytest.raises(ValueError, match="asset identifier"):
        AssetRef()


@pytest.mark.parametrize(
    "asset",
    [
        AssetRef(asset_id="asset-1"),
        AssetRef(mac_address="aa:bb:cc:dd:ee:ff"),
        AssetRef(ip_address="192.0.2.10"),
        AssetRef(hostname="host.example"),
    ],
)
def test_asset_accepts_each_identifier_type(asset):
    assert asset is not None


def test_evidence_requires_uuid_identifiers():
    with pytest.raises(TypeError, match="session_id"):
        Evidence(
            source="test",
            observation_type="probe_response",
            observed_value=True,
            timestamp=NOW,
            reliability=Confidence.HIGH,
            session_id="session-1",
        )
    with pytest.raises(TypeError, match="evidence_id"):
        Evidence(
            source="test",
            observation_type="probe_response",
            observed_value=True,
            timestamp=NOW,
            reliability=Confidence.HIGH,
            session_id=SESSION_ID,
            evidence_id="evidence-1",
        )


@pytest.mark.parametrize("field_name", ["source", "observation_type"])
def test_evidence_rejects_blank_required_strings(field_name):
    arguments = {
        "source": "test",
        "observation_type": "probe_response",
        "observed_value": True,
        "timestamp": NOW,
        "reliability": Confidence.HIGH,
        "session_id": SESSION_ID,
    }
    arguments[field_name] = " "
    with pytest.raises(ValueError, match=field_name):
        Evidence(**arguments)


def test_evidence_accepts_nested_json_safe_values():
    values = [
        None,
        True,
        2,
        4.5,
        "response",
        ["SMBv1", {"port": 445}],
        {"accepted": True, "metadata": {"port": 445}},
    ]
    for value in values:
        assert make_evidence(observed_value=value).observed_value == value


@pytest.mark.parametrize(
    "value", [("tuple",), {"set"}, object(), NOW, b"bytes"]
)
def test_evidence_rejects_non_json_values(value):
    with pytest.raises(TypeError, match="JSON-safe"):
        make_evidence(observed_value=value)


def test_evidence_rejects_non_string_dictionary_keys():
    with pytest.raises(TypeError, match="keys must be strings"):
        make_evidence(observed_value={1: "invalid"})


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_evidence_rejects_non_finite_numbers(value):
    with pytest.raises(ValueError, match="NaN or infinity"):
        make_evidence(observed_value=value)


@pytest.mark.parametrize(
    "status",
    [FindingStatus.CONFIRMED, FindingStatus.LIKELY, FindingStatus.POSSIBLE],
)
def test_applicability_findings_require_evidence(status):
    with pytest.raises(ValueError, match="require evidence"):
        make_finding(status=status, evidence=())


@pytest.mark.parametrize(
    "observation_type",
    [
        "open_tcp_port",
        "open_udp_port",
        "service_banner",
        "service_version",
        "protocol_dialect_accepted",
        "unknown_future_observation",
    ],
)
def test_non_confirming_observations_cannot_confirm_finding(observation_type):
    with pytest.raises(ValueError, match="confirmation-capable"):
        make_finding(
            status=FindingStatus.CONFIRMED,
            evidence=(make_evidence(observation_type=observation_type),),
        )


def test_smbv1_acceptance_can_support_possible_but_not_confirmed():
    evidence = make_evidence(
        observation_type="protocol_dialect_accepted",
        observed_value={"protocol": "SMB", "dialect": "SMBv1"},
    )
    assert make_finding(
        status=FindingStatus.POSSIBLE, evidence=(evidence,)
    ).status is FindingStatus.POSSIBLE
    with pytest.raises(ValueError, match="confirmation-capable"):
        make_finding(status=FindingStatus.CONFIRMED, evidence=(evidence,))


def test_confirmation_capable_evidence_can_support_confirmed_finding():
    evidence = make_evidence(
        observation_type="vulnerable_behaviour_observed",
        observed_value={"operation": "unauthenticated_admin_action"},
    )
    assert make_finding(
        status=FindingStatus.CONFIRMED, evidence=(evidence,)
    ).status is FindingStatus.CONFIRMED


def test_error_probe_result_requires_error_information():
    with pytest.raises(ValueError, match="requires error"):
        make_probe_result(status=ProbeStatus.ERROR, evidence=())


@pytest.mark.parametrize(
    "status",
    [
        ProbeStatus.DETECTED,
        ProbeStatus.NOT_DETECTED,
        ProbeStatus.INCONCLUSIVE,
        ProbeStatus.NOT_RUN,
    ],
)
def test_non_error_probe_result_rejects_error_information(status):
    with pytest.raises(ValueError, match="non-error"):
        make_probe_result(
            status=status, evidence=(), error_type="TimeoutError"
        )


def test_error_probe_result_accepts_error_information():
    result = make_probe_result(
        status=ProbeStatus.ERROR,
        evidence=(),
        error_type="OSError",
        error_message="Interface unavailable",
    )
    assert result.status is ProbeStatus.ERROR


@pytest.mark.parametrize(
    "observation_type",
    [
        "probe_response",
        "probe_timeout",
        "open_tcp_port",
        "service_banner",
        "protocol_dialect_accepted",
    ],
)
def test_not_run_cannot_contain_behavioural_evidence(observation_type):
    with pytest.raises(ValueError, match="NOT_RUN"):
        make_probe_result(
            status=ProbeStatus.NOT_RUN,
            evidence=(make_evidence(observation_type=observation_type),),
        )


def test_not_run_can_have_no_evidence():
    assert make_probe_result(
        status=ProbeStatus.NOT_RUN, evidence=()
    ).status is ProbeStatus.NOT_RUN


def test_not_detected_is_not_patched():
    result = make_probe_result(
        status=ProbeStatus.NOT_DETECTED,
        evidence=(
            make_evidence(
                observation_type="probe_response",
                observed_value={"vulnerable_behaviour_seen": False},
            ),
        ),
    )
    assert result.status is ProbeStatus.NOT_DETECTED
    assert "PATCHED" not in ProbeStatus.__members__


def test_probe_detected_does_not_confirm_a_finding():
    result = make_probe_result(
        status=ProbeStatus.DETECTED,
        evidence=(
            make_evidence(
                observation_type="protocol_dialect_accepted",
                observed_value={"dialect": "SMBv1"},
            ),
        ),
    )
    assert result.status.value != FindingStatus.CONFIRMED.value


def test_inconclusive_probe_can_record_timeout_evidence():
    result = make_probe_result(
        status=ProbeStatus.INCONCLUSIVE,
        evidence=(
            make_evidence(
                observation_type="probe_timeout",
                observed_value={"timeout_seconds": 3, "bytes_received": 0},
            ),
        ),
    )
    assert result.status is ProbeStatus.INCONCLUSIVE


def test_negative_duration_is_rejected():
    with pytest.raises(ValueError, match="negative"):
        ProbeResult(
            probe_id="NH-PROBE-TEST",
            status=ProbeStatus.NOT_RUN,
            summary="Not run",
            evidence=(),
            timestamp=NOW,
            asset=make_asset(),
            duration_ms=-1,
        )
