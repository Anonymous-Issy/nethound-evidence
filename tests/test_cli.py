import json
import socket
import sqlite3
from importlib import metadata

import pytest

from nethound_cli import main


@pytest.fixture(autouse=True)
def offline(monkeypatch, tmp_path):
    def deny(*args, **kwargs):
        pytest.fail("unexpected I/O")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(socket, "socket", deny)
    monkeypatch.setattr(socket, "getaddrinfo", deny)
    monkeypatch.setattr(sqlite3, "connect", deny)
    yield
    assert not list(tmp_path.iterdir())


def test_help_and_version(monkeypatch, capsys):
    assert main([]) == 0
    assert "compare" in capsys.readouterr().out
    monkeypatch.setattr(metadata, "version", {"nethound-evidence": "0.2.0rc1"}.__getitem__)
    assert main(["--version"]) == 0
    assert capsys.readouterr().out == "NetHound 0.2.0rc1\n"


def test_demo(capsys):
    assert main(["demo"]) == 0
    assert "inconclusive" in capsys.readouterr().out


@pytest.mark.parametrize("kind,value,decision", [
    ("ip", "192.0.2.10", "inconclusive"),
    ("ip", "2001:db8::1", "inconclusive"),
    ("mac", "00:11:22:33:44:55", "probably_same"),
])
def test_report(kind, value, decision, capsys):
    assert main(["compare", kind, value, value, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["decision"] == decision
    assert report["supporting"] and report["rationale"]


@pytest.mark.parametrize("args", [
    "scan", "compare ip example.org 192.0.2.1", "compare mac bad bad",
    "compare ip 192.0.2.1", "compare mac ff:ff:ff:ff:ff:ff bad",
    "compare ip fe80::1%eth0 ::1", "--version demo", "--ver",
])
def test_reject_invalid_args(args):
    with pytest.raises(SystemExit) as error:
        main(args.split())
    assert error.value.code == 2
