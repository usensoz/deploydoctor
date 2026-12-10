# Investigation upgrade verification

The base commit is `e63265c`. Its original Linux test suite passed before changes. The implementation extends the v0.1 scanner and retains the MIT license, attribution, website and support link. The proposed development version is `0.2.0-dev`. A minor release is appropriate once the new commands have been exercised on deployment fixtures from all supported systems.

| Stage | Implemented behavior |
| --- | --- |
| A | Reuse the existing worker pool, category filters, trusted runtime lookup and network authorization. Existing scan, port, dns, tls, explain and version tests remain in the suite. |
| B | Bounded manifest inventory, source/confidence, root runtime inference, exclusive configuration generation and graph operations. |
| C | Deterministic hypotheses and bounded static audits. Diagnosis accepts a reference baseline or an explicitly selected log. |
| D | Foreground monitoring, cross-platform leases, rotated incident records, cooperative stopping, retention and offline replay. |
| E | Versioned snapshots, scope and graph fingerprints, historical comparisons and configurable resource tolerances. |
| F | Embedded local dashboard with ten views, shared SSE updates, accessible buttons and system light/dark theme. |
| G | Static security findings, quantified log indicators, resource measurements and advisory remediation. |
| H | SHA-256 evidence bundles, offline report formats, bounded local plugin protocol, example plugin and CI examples. |
| I | Tests, fuzz targets, benchmarks, release archives, SBOM generation, privacy documentation and release workflow changes. |

### Verification performed

- Ran the original and expanded test suites on Linux amd64. Go vet, race tests, coverage and govulncheck ran during development. The vulnerability database returned no known reachable vulnerabilities for the checked dependency graph.
- Ran separate timed fuzz sessions against discovery and archive validation. Tests cover malformed input, unsafe archive names, modified checksums, exclusive creation, scope limits, snapshot recovery, plugin version/digest rejection and loopback HTTP boundaries.
- Built Windows, Linux and macOS archives for AMD64 and ARM64 and verified all six release archive checksums. Native Windows and macOS execution is delegated to the repository CI matrix.
- Exercised all ten live dashboard views in Chromium, checked a 390-pixel viewport, observed no JavaScript page errors and tested graceful server shutdown. The README screenshot comes from the working application.
- The benchmark table lists actual workloads and allocations. Use the command in [benchmarks.md](benchmarks.md) to repeat them.
- One production dependency was added, BurntSushi/toml v1.5.0, for parsing structured Python and Rust manifests. Existing runtime and OS libraries remain in use. Source Go minimum and CI toolchain series are preserved.

### Boundaries of this version

- Runtime inference is conservative. Dynamic build logic, Gradle/Python execution, merged Compose models and private environment values are unavailable to the static analyzer. Some supported files provide ecosystem markers only.
- A candidate dependency or gateway failure requires verification against the effective deployment. Several probes can share a single diagnostic code and have no stable target identity in legacy JSON. Historical comparison aggregates these by severity. It cannot reconstruct an outage before recording began.
- Comparisons include scope and graph fingerprints, severity, readable runtime versions and capacity. Arbitrary same-severity text changes and versions that were never observed remain unknown.
- Performance measurements cover OS-visible counters, DeployDoctor's own RSS and selected Linux cgroup-v2 counters when readable. Full container limit visibility, effective hierarchical limits, service-level memory pressure and Windows ACL evaluation depend on platform and available evidence.
- The dashboard limits history and incident previews; the CLI exposes full retained records. Plugins require trust in the local executable and its directory. Bundle projections favor privacy and omit raw findings and names in graph topology.
- Cross-compilation does not exercise native platform probes. Remote GitLab execution, release signing/notarization and a published GitHub attestation require the corresponding runners and an explicitly authorized release. No tag or release was published.

The main changes live in `internal/{cli,discovery,history,dashboard,logs,bundle,plugin,report,rules}`, selected existing checks, examples, release scripts, workflow configuration and docs. See [investigation.md](investigation.md) for command behavior and schemas.
