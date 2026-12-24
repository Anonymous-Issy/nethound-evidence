# Offline CLI

Run `nethound-evidence` without arguments for help or use `--version`
for the installed distribution version. The command never collects live data,
opens a database or merges records.

## Investigate a possible duplicate

A help desk record and a device inventory both list 192.0.2.10. Run
`nethound-evidence demo` to see why the address alone is inconclusive.
Check the lease times in your existing records. If you also have two
current MAC observations, compare those separately.

```console
nethound-evidence compare ip 192.0.2.10 192.0.2.10
nethound-evidence compare mac 00:11:22:33:44:55 00:11:22:33:44:55 --json
```

The second comparison proposes `probably_same`. Review other identifiers
before linking records. Randomised addresses can change. Each command
evaluates just one pair and carries no state into the next comparison.

Inputs are literal IPv4 or unscoped IPv6 addresses, or colon-separated
unicast MAC addresses. Each value represents a separate, current, high
reliability manual observation. The comparison uses a 30-day maximum age,
a one-day cross-observation gap and a 365-day stable identity gap.
For historical records or uncertain sources, use the library and supply
actual timestamps and reliability instead.

JSON fields are decision, confidence, rationale, supporting and contradictory.
Exit status 0 includes inconclusive proposals. Invalid arguments return 2.
