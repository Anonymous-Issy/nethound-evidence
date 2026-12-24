"""Compare two current inventory observations offline. No probes or writes."""

import argparse
from datetime import datetime, timedelta, timezone
from importlib import metadata
from ipaddress import ip_address
import json
import re


def compare(kind, first, second):
    from uuid import uuid4
    from nethound_identity import (
        Asset, AssetStatus, Confidence, CorrelationPolicy, IdentifierObservation,
        IdentifierType, MacAddressClass, classify_mac, propose_asset_correlation,
    )

    now = datetime.now(timezone.utc)
    field = {"ip": IdentifierType.IP_ADDRESS, "mac": IdentifierType.MAC_ADDRESS}[kind]

    def candidate(label, value):
        if kind == "ip":
            if "%" in value:
                raise ValueError("use an unscoped IP address")
            value = str(ip_address(value))
        else:
            if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
                raise ValueError("expected a colon-separated MAC address")
            value = value.lower()
            if classify_mac(value).classification not in (
                MacAddressClass.GLOBALLY_ADMINISTERED_UNICAST,
                MacAddressClass.LOCALLY_ADMINISTERED_RANDOMIZED,
            ):
                raise ValueError("expected a nonzero unicast MAC address")
        asset = Asset(uuid4(), now, AssetStatus.ACTIVE, label)
        item = IdentifierObservation(
            asset.asset_id, field, value, "manual", now, uuid4(), Confidence.HIGH
        )
        return asset, [item]

    left, a = candidate("left", first)
    right, b = candidate("right", second)
    result = propose_asset_correlation(
        left, right, a, b, evaluated_at=now,
        policy=CorrelationPolicy(timedelta(days=30), timedelta(days=1), timedelta(days=365)),
    )
    return {
        "decision": result.decision.value,
        "confidence": result.confidence.value,
        "rationale": result.rationale,
        "supporting": [s.rationale for s in result.supporting_signals],
        "contradictory": [s.rationale for s in result.contradictory_signals],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="nethound-evidence", description=__doc__, allow_abbrev=False
    )
    parser.add_argument("--version", action="store_true")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="review a synthetic IP reuse example")
    check = sub.add_parser("compare", help="compare IP or MAC values", allow_abbrev=False)
    check.add_argument("kind", choices=("ip", "mac"))
    check.add_argument("left")
    check.add_argument("right")
    check.add_argument("--json", action="store_true", help="print a JSON report")
    args = parser.parse_args(argv)
    if args.version:
        if args.command:
            parser.error("--version must be used alone")
        print("NetHound", metadata.version("nethound-evidence"))
        return 0
    if not args.command:
        parser.print_help()
        return 0
    if args.command == "demo":
        print("Two inventory records list 192.0.2.10. Is it the same device?")
        report = compare("ip", "192.0.2.10", "192.0.2.10")
    else:
        try:
            report = compare(args.kind, args.left, args.right)
        except ValueError as exc:
            parser.error(str(exc))
        if args.json:
            print(json.dumps(report, sort_keys=True))
            return 0
    print(f"Proposal: {report['decision']} (confidence: {report['confidence']})")
    print(report["rationale"])
    for key in ("supporting", "contradictory"):
        for reason in report[key]:
            print(f"{key.title()}: {reason}")
    if args.command == "demo":
        print("Check DHCP lease times and device identifiers before linking records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
