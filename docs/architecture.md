# Architecture

- `cmd/deploydoctor` translates signals into cancellation and handles the process exit code.
- `internal/cli` parses flags and composes checks for the chosen command. `internal/config` validates a bounded YAML document.
- `internal/checks` implements the probes. Network lookups, dialing, and listening and system operations are injectable into the probes.
- `internal/platform` handles process visibility, system resources, trusted runtime discovery, and TCP ownership.
- `internal/security` reads project files through an OS-backed root and inspects Git indexes without running Git.
- `internal/engine` runs checks with per-probe deadlines and a bounded worker pool. Results retain the order in which checks were scheduled. The rules engine reads these results without changing any probe's severity.
- `internal/report` emits plain terminal text or versioned JSON from the same evidence.

## Correlation

`ROOT001` requires a loopback HTTP failure and an observed conflict on the same configured free TCP port. It rates the relationship as medium confidence because the application may be unavailable for a different reason.

`ROOT002` requires a loopback HTTP failure and an expected process that could not be found. A failed database, dotenv or runtime check can be a low-confidence startup cause. A skipped or inaccessible process check does not count as evidence of absence. No rule attributes a public endpoint outage to a local dependency.

## Resource controls

Project text and Git index reads are capped. Runtime subprocess output is bounded. HTTP does not retain body content, follow redirects or use persistent connections. Docker and SMTP cap response input. Platform process tables are best-effort snapshots and can be incomplete. The worker pool passes cancellation through context-aware operations and waits for those workers before emitting a report. Native filesystem and platform calls are subject to kernel behavior.
