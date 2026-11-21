# NetHound 0.1.0 public entry-point design

Status: **design only**. No console entry point or CLI implementation is shipped.
The current public surface is the documented Python library API. Do not add a
`[project.scripts]` entry until its target module and behavior have been
separately reviewed.

## Minimal first CLI

- `nethound` and `nethound --help`: display help without importing active
  backends, opening sockets/databases, inspecting networks, or writing state.
- `nethound --version`: print `NetHound 0.1.0` from installed distribution
  metadata; no network/database imports are needed.
- Unknown commands, repeated scalar options, missing arguments, and invalid
  values fail before any side effect.
- No implicit scan command, default targets, saved credentials, auto-discovered
  interfaces/resolvers, background services, update checks, or telemetry.
- Active commands remain unimplemented until separately authorized and reviewed.

## Proposed explicit DNS command

This is a proposed syntax, **not a working command**:

```text
nethound dns query --local-ip <LOCAL_IP> --resolver-ip <RESOLVER_IP> --interface-name <NAME> --query <QUERY_NAME> --type A --timeout 1.0 --authorize-live-dns
```

A future implementation must construct frozen `ResolverEndpoint`,
`SelectedCollectionInterface`, and `DnsPtrSemanticRequest` values, then call
`DnsUdpSemanticTransport.exchange` exactly once. Resolver port 53 is fixed in
this minimal design. Each input is explicit; the interface name is metadata,
and the local IP is the enforced bind boundary.

Reject lists/ranges/CIDRs, multiple queries, resolver hostnames, unspecified or
multicast endpoints, limited broadcast, IPv6 scope/link-local, mapped IPv6,
and family mismatch. Apply the frozen ASCII name/timeout rules without silent
normalization or substitutions. Require operator confirmation that endpoints
are unicast; subnet-directed broadcast status is not discovered automatically.

The authorization flag is an explicit operator attestation, not independent
proof of network ownership. No root/admin escalation, fallback resolver, retry
loop, TCP fallback, persistence, or address/route discovery is added. Print a
small sanitized outcome/error summary and exit. Stop on the first failure.

Proposed exit codes: 0 for the requested valid semantic result; 2 for usage or
preflight rejection; 3 for timeout; 4 for bounded transport/codec/correlation
failure. Unexpected failures use a fixed category without native exception text.

## Other commands

Offline commands and any ARP command need their own reviewed input/output and
authorization design. Do not expose an arbitrary subnet scanner merely because
the underlying authorized ARP library exists. Do not add live behavior as part
of release packaging.

## Future CLI acceptance checks

Before advertising a CLI, verify help/version/default/invalid-argument paths
with network, resolver, interface, subprocess, and database operations denied.
Verify installed entry-point targets, bounded errors, explicit authorization,
one-exchange enforcement, and no generated state. Add only release/CLI tests
that are justified separately; keep frozen implementation tests unchanged.
