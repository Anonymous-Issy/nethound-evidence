import ipaddress
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from nethound_discovery import DiscoveryRunResult
from nethound_discovery.lab_smoke import (
    LabSmokeConfigurationError,
    LabSmokePlan,
    MAX_SMOKE_TARGET_ADDRESSES,
    run_arp_lab_smoke,
)
from nethound_discovery.authorization import ActiveDiscoveryCapability
from nethound_models import ScanStatus


NOW = datetime(2026, 8, 29, 12, 0, tzinfo=timezone.utc)


def base_kwargs(tmp_path):
    return {
        "target": "192.168.50.0/24",
        "authorization_scope": "192.168.50.0/24",
        "database_path": tmp_path / "lab-v4.sqlite",
        "rationale": "Home lab ARP smoke test",
    }


class ForbiddenFactory:
    def __init__(self, name, calls):
        self.name, self.calls = name, calls

    def __call__(self, *args, **kwargs):
        self.calls.append((self.name, args, kwargs))
        raise AssertionError(f"{self.name} must not be called")


def test_dry_run_is_default_and_has_no_side_effects(tmp_path):
    calls = []
    kwargs = base_kwargs(tmp_path)
    plan = run_arp_lab_smoke(
        **kwargs,
        interface="  eth0  ", timeout=1.25, retry=2,
        clock=ForbiddenFactory("clock", calls),
        uuid_factory=ForbiddenFactory("uuid", calls),
        database_factory=ForbiddenFactory("database", calls),
        transport_factory=ForbiddenFactory("transport", calls),
        collector_factory=ForbiddenFactory("collector", calls),
        orchestrator_factory=ForbiddenFactory("orchestrator", calls),
    )
    assert calls == []
    assert isinstance(plan, LabSmokePlan)
    assert plan == LabSmokePlan(
        "192.168.50.0/24", "192.168.50.0/24", "eth0",
        kwargs["database_path"].resolve(strict=False), 1.25, 2,
        ActiveDiscoveryCapability.ARP, "Home lab ARP smoke test", False,
    )
    assert not kwargs["database_path"].exists()


def test_plan_cannot_claim_execution(tmp_path):
    with pytest.raises(ValueError, match="dry-run"):
        LabSmokePlan(
            "192.168.50.0/24", "192.168.50.0/24", None,
            tmp_path / "x.db", 3.0, 1, ActiveDiscoveryCapability.ARP,
            "reason", True,
        )


@pytest.mark.parametrize(
    ("target", "scope"),
    [
        ("192.168.50.0/24", "192.168.50.0/24"),
        ("192.168.50.20/32", "192.168.50.0/24"),
        ("10.10.20.0/24", "10.0.0.0/8"),
    ],
)
def test_smoke_target_size_boundaries_accepted(tmp_path, target, scope):
    plan = run_arp_lab_smoke(
        **{**base_kwargs(tmp_path), "target": target, "authorization_scope": scope}
    )
    assert ipaddress.ip_network(plan.target).num_addresses <= MAX_SMOKE_TARGET_ADDRESSES


@pytest.mark.parametrize(
    ("target", "scope"),
    [
        ("192.168.50.0/23", "192.168.48.0/20"),
        ("10.0.0.0/8", "10.0.0.0/8"),
        ("0.0.0.0/0", "0.0.0.0/0"),
    ],
)
def test_oversized_smoke_targets_rejected(tmp_path, target, scope):
    with pytest.raises(LabSmokeConfigurationError, match="exceeds 256"):
        run_arp_lab_smoke(
            **{**base_kwargs(tmp_path), "target": target, "authorization_scope": scope}
        )


@pytest.mark.parametrize("target", ["192.168.50.10/24", "bad", "2001:db8::/128"])
def test_invalid_strict_or_non_ipv4_target_rejected(tmp_path, target):
    with pytest.raises(LabSmokeConfigurationError):
        run_arp_lab_smoke(**{**base_kwargs(tmp_path), "target": target})


@pytest.mark.parametrize("target", [ipaddress.ip_network("192.168.50.0/24"), 123, b"x"])
def test_target_requires_nonblank_string(tmp_path, target):
    with pytest.raises(LabSmokeConfigurationError, match="nonblank string"):
        run_arp_lab_smoke(**{**base_kwargs(tmp_path), "target": target})


@pytest.mark.parametrize(
    "scope", [ipaddress.ip_network("192.168.50.0/24"), "bad", "2001:db8::/64"]
)
def test_authorization_scope_requires_strict_ipv4_string(tmp_path, scope):
    with pytest.raises(LabSmokeConfigurationError):
        run_arp_lab_smoke(**{**base_kwargs(tmp_path), "authorization_scope": scope})


def test_target_outside_scope_rejected(tmp_path):
    with pytest.raises(LabSmokeConfigurationError, match="outside"):
        run_arp_lab_smoke(**{
            **base_kwargs(tmp_path), "target": "192.168.51.0/24"
        })


@pytest.mark.parametrize("rationale", ["", "   ", None, 123])
def test_rationale_must_be_nonblank_string(tmp_path, rationale):
    with pytest.raises(LabSmokeConfigurationError, match="rationale"):
        run_arp_lab_smoke(**{**base_kwargs(tmp_path), "rationale": rationale})


@pytest.mark.parametrize("interface", ["", "   ", 123])
def test_invalid_interface_rejected(tmp_path, interface):
    with pytest.raises(LabSmokeConfigurationError, match="interface"):
        run_arp_lab_smoke(**base_kwargs(tmp_path), interface=interface)


def test_database_path_requires_path_and_rejects_directory(tmp_path):
    with pytest.raises(LabSmokeConfigurationError, match="pathlib.Path"):
        run_arp_lab_smoke(**{**base_kwargs(tmp_path), "database_path": "lab.db"})
    with pytest.raises(LabSmokeConfigurationError, match="directory"):
        run_arp_lab_smoke(**{**base_kwargs(tmp_path), "database_path": tmp_path})


@pytest.mark.parametrize("name", ["nethound.db", "NETHOUND.DB", "NetHound.Db"])
def test_v3_database_basename_is_prohibited(tmp_path, name):
    with pytest.raises(LabSmokeConfigurationError, match="prohibited"):
        run_arp_lab_smoke(**{
            **base_kwargs(tmp_path), "database_path": tmp_path / name
        })


@pytest.mark.parametrize("timeout", [0, -1, math.nan, math.inf, True, "3"])
def test_invalid_timeout_rejected(tmp_path, timeout):
    with pytest.raises(LabSmokeConfigurationError, match="timeout"):
        run_arp_lab_smoke(**base_kwargs(tmp_path), timeout=timeout)


@pytest.mark.parametrize("retry", [-1, True, 1.5, "1"])
def test_invalid_retry_rejected(tmp_path, retry):
    with pytest.raises(LabSmokeConfigurationError, match="retry"):
        run_arp_lab_smoke(**base_kwargs(tmp_path), retry=retry)


@pytest.mark.parametrize("execute", [1, "true"])
def test_execute_requires_exact_boolean(tmp_path, execute):
    with pytest.raises(LabSmokeConfigurationError, match="exactly bool"):
        run_arp_lab_smoke(**base_kwargs(tmp_path), execute=execute)


class FakeDatabase:
    def __init__(self, path, events):
        self.path, self.events = path, events

    def initialize(self):
        self.events.append(("initialize", self.path))


def execution_fakes(tmp_path, *, result=None):
    events = []
    expected = result or DiscoveryRunResult(uuid4(), ScanStatus.RUNNING, (), (), (), ())

    def database_factory(path):
        events.append(("database", path))
        return FakeDatabase(path, events)

    def transport_factory(**kwargs):
        transport = object()
        events.append(("transport", kwargs, transport))
        return transport

    def collector_factory(transport):
        collector = object()
        events.append(("collector", transport, collector))
        return collector

    class FakeOrchestrator:
        def run(self, target, interface, authorization):
            events.append(("run", target, interface, authorization))
            return expected

    def orchestrator_factory(database, collector):
        events.append(("orchestrator", database, collector))
        return FakeOrchestrator()

    return events, expected, {
        "database_factory": database_factory,
        "transport_factory": transport_factory,
        "collector_factory": collector_factory,
        "orchestrator_factory": orchestrator_factory,
    }


def test_execution_composition_order_and_authorization(tmp_path):
    events, expected, factories = execution_fakes(tmp_path)
    auth_id, clock_calls, uuid_calls = uuid4(), [], []

    def clock():
        clock_calls.append(True)
        return NOW

    def uuid_factory():
        uuid_calls.append(True)
        return auth_id

    result = run_arp_lab_smoke(
        **base_kwargs(tmp_path), interface=" eth0 ", timeout=1.5, retry=2,
        execute=True, clock=clock, uuid_factory=uuid_factory, **factories,
    )
    assert result is expected
    assert clock_calls == uuid_calls == [True]
    assert [event[0] for event in events] == [
        "database", "initialize", "transport", "collector", "orchestrator", "run"
    ]
    assert events[0][1] == base_kwargs(tmp_path)["database_path"].resolve(strict=False)
    assert events[2][1] == {"timeout": 1.5, "retry": 2}
    authorization = events[-1][3]
    assert events[-1][1:3] == ("192.168.50.0/24", "eth0")
    assert authorization.authorization_id == auth_id
    assert authorization.granted_at == NOW
    assert authorization.capabilities == frozenset({ActiveDiscoveryCapability.ARP})
    assert authorization.allowed_ipv4_networks == (
        ipaddress.ip_network("192.168.50.0/24"),
    )
    assert authorization.rationale == "Home lab ARP smoke test"


@pytest.mark.parametrize(
    ("clock_result", "uuid_result", "message"),
    [
        ("not-time", uuid4(), "clock"),
        (NOW.replace(tzinfo=None), uuid4(), "UTC"),
        (NOW.astimezone(timezone(timedelta(hours=1))), uuid4(), "UTC"),
        (NOW, "not-uuid", "uuid_factory"),
    ],
)
def test_invalid_clock_or_uuid_prevents_database_factory(
    tmp_path, clock_result, uuid_result, message
):
    database_calls = []
    with pytest.raises(LabSmokeConfigurationError, match=message):
        run_arp_lab_smoke(
            **base_kwargs(tmp_path), execute=True,
            clock=lambda: clock_result, uuid_factory=lambda: uuid_result,
            database_factory=ForbiddenFactory("database", database_calls),
        )
    assert database_calls == []


def test_database_initialization_failure_prevents_transport(tmp_path):
    calls = []

    class FailingDatabase:
        def initialize(self):
            calls.append("initialize")
            raise RuntimeError("migration failed")

    with pytest.raises(RuntimeError, match="migration failed"):
        run_arp_lab_smoke(
            **base_kwargs(tmp_path), execute=True, clock=lambda: NOW,
            uuid_factory=uuid4, database_factory=lambda path: FailingDatabase(),
            transport_factory=ForbiddenFactory("transport", calls),
        )
    assert calls == ["initialize"]


def test_transport_construction_failure_prevents_orchestrator(tmp_path):
    events = []

    class Database:
        def initialize(self):
            events.append("initialize")

    def fail_transport(**kwargs):
        events.append("transport")
        raise RuntimeError("transport construction failed")

    with pytest.raises(RuntimeError, match="transport construction failed"):
        run_arp_lab_smoke(
            **base_kwargs(tmp_path), execute=True, clock=lambda: NOW,
            uuid_factory=uuid4, database_factory=lambda path: Database(),
            transport_factory=fail_transport,
            orchestrator_factory=ForbiddenFactory("orchestrator", events),
        )
    assert events == ["initialize", "transport"]


def test_orchestrator_exception_propagates(tmp_path):
    events, _, factories = execution_fakes(tmp_path)

    class RaisingOrchestrator:
        def run(self, *args):
            raise RuntimeError("orchestration failed")

    factories["orchestrator_factory"] = lambda database, collector: RaisingOrchestrator()
    with pytest.raises(RuntimeError, match="orchestration failed"):
        run_arp_lab_smoke(
            **base_kwargs(tmp_path), execute=True, clock=lambda: NOW,
            uuid_factory=uuid4, **factories,
        )
