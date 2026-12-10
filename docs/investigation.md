# Local investigations

Use flags before positional arguments. Each investigation targets the current working directory unless given `--path`. A live command may take `--only system,runtime,network,tls,env,database,smtp,docker` as a comma-separated subset. Only `--allow-network` authorizes configured remote probes. Discovery, graph rendering, audit and replay never run deployment scripts.

## Command reference

| Command | What it does |
| --- | --- |
| `inspect [--json]` | Show manifest declarations, relative sources, confidence and incomplete reads. |
| `scan --auto` | Apply compatible, unambiguous project-root runtime requirements to the existing scheduler. |
| `init` | Create a suggested runtime configuration exclusively. An existing file causes exit 2. |
| `graph --format json\|dot\|mermaid` | Export directed dependencies. `--affected ID` returns the transitive reverse lookup. |
| `diagnose [--json] [--log FILE] [--baseline NAME]` | Explain observations and optionally correlate an explicitly selected log or baseline. |
| `explain ROOT001` | Look up a stable diagnostic or hypothesis code. |
| `watch --interval 10s --only network,runtime [--json]` | Report initial states and subsequent transitions in order. `--samples N` bounds the run. |
| `metrics [--json]`, `audit performance` | Return OS-visible capacity, measured CPU utilization and available platform counters. |
| `audit config`, `audit security` | Inspect known declarations, references, repository metadata and permissions. |
| `logs analyze FILE` | Classify up to 8 MiB from a regular file, with a 64 KiB scanner token budget. Output includes counts and recognized timestamps. |
| `remediate` | Return evidence, impact, verification, privileges, risk and rollback advice for warnings and failures. |
| `incident record\|list\|show\|stop\|replay\|export\|delete` | Record in the foreground, inspect a session, request cancellation, replay or export JSONL. The last five commands require an ID. |
| `baseline create [NAME]`, `baseline list`, `baseline show NAME`, `baseline delete NAME` | Create an exclusive named snapshot, enumerate or inspect snapshots, or explicitly delete one. |
| `baseline compare NAME [OTHER]` | Compare to a current scan or a second historical snapshot. `--tolerance-mib N` controls reported capacity differences. |
| `diff A.json B.json` | Compare two schema-1 reports offline. |
| `dashboard [--listen 127.0.0.1:0]` | Print the local URL and serve embedded assets. `--interval` controls sampling. |
| `report --format terminal\|json\|markdown\|html\|sarif` | Export in-process results, evidence and completeness. SARIF includes applicable static findings only. |
| `ci --only env --fail-on warning --format sarif` | Apply a warning or error threshold. An incomplete scan exits 3 before threshold evaluation. |
| `bundle create REPORT.json NEW.zip`, `bundle inspect FILE`, `bundle verify FILE` | Export selected sanitized evidence, inspect the manifest or verify its contents locally. |
| `plugin list\|validate\|register\|remove\|run` | Manage a trusted local executable. See the [protocol guide](plugins.md). |

Existing exit codes remain 0 for success, 1 for findings above the command's threshold, 2 for usage/configuration/input errors, and 3 for incomplete work or output failures. Historical replay exits 3 when only an unfinished recording is available. Piped data can still contain complete samples up to the interruption.

## Discovery and graph

The walker reads at most 4,096 directory entries, 128 recognized files, eight levels below the root, 256 KiB per file and 4,096 emitted facts. It skips links, hidden directories, dependencies and build output. Configurations containing aliases, merge nodes or unsupported Compose includes produce an incomplete inventory. Discovery withholds all inferred runtime constraints when the inventory is incomplete. A lockfile identifies an ecosystem. It does not establish a particular process or installed dependency.

Supported sources include Node manifests, npm and pnpm markers, Python requirements and project TOML, Go modules, Maven POMs, literal Gradle Spring Boot plugin declarations, .NET projects, SDK selectors, Composer, Cargo, Rust toolchain declarations, Dockerfiles, Compose, dotenv examples and DeployDoctor configuration. Literal dependency names may appear in output. Credential values, package source URLs, commands and arbitrary scalar values are withheld. Windows/macOS interpreters, vendor-specific launchers, Maven profiles, Gradle execution, npm range unions, dynamic variables and Compose overlay merging are outside the parser. A health-check declaration records its presence. Probe target URLs remain private.

Graph edges run from a consumer to its dependency. Nodes and edges retain source, declaration status and evidence. An unresolved reference is visible even when the referenced service has no definition. Kahn's algorithm emits a dependency-first order for acyclic declarations. Reverse traversal deduplicates reachable dependents, including in cycles. Compose namespaces use the source filename, keeping separate manifests independent. Image-family classification describes a declared image name and cannot verify the running software.

## Hypotheses and audits

| Codes | Signals |
| --- | --- |
| ROOT001–002 | Joined loopback endpoint, listener, expected process and startup dependency evidence from the original scan. |
| ROOT003–007 | Occupied port, failed DNS, TLS or database authentication/connectivity. |
| ROOT008–011 | Missing variables, missing or incompatible runtimes, unhealthy or stopped containers. |
| ROOT012–015 | Low available memory, low disk capacity, file access or Compose validation failures. |
| ROOT016 | A worsening finding with a matching configuration fingerprint and a recorded baseline. |
| ROOT017 | HTTP 502/504 together with a failed configured TCP probe. The upstream identity needs verification. |

A hypothesis carries a stable ID, qualitative confidence, evidence, alternative explanations, components and verification/remediation steps. A pass on the same target and diagnostic code can count against a candidate. The correlation engine cannot establish causation from a timestamp. ROOT018 flags a possible restart loop only when Docker reports a restarting state and multiple cumulative restarts. A single failed container sample cannot establish a crash loop. Repeated samples or startup indicators provide additional context.

The security audit checks selected credential-like markers without printing matches, world-writable dotenv/config files on Unix, supported Git index filenames and known risky Compose declarations. Examples include privileged mode, Docker socket mounts, root user, broad capabilities, TLS verification disabled, explicitly insecure cookies, Flask debugging, Redis plaintext and unrestricted port publications. A finding establishes a static declaration. Effective container policy, Windows ACLs, custom secret formats and network exposure need independent verification.

## Incident and baseline storage

State defaults to an OS user configuration directory under `deploydoctor/history/<project-path-hash>`. To replay after moving or removing a project, use its explicit `--store DIR`. Use a private local filesystem with OS file locking and hard-link support. POSIX directories require owner-only permissions. On Windows, use a per-user directory with appropriate ACLs. A recorder and management commands coordinate with local files and OS locks. A stop request writes a marker and the recorder checks it every 250 ms.

A session stores a random ID, up to four 1 MiB numbered JSONL segments and a completion marker. Each record is capped at 256 KiB. Schema 2 records UTC completion time, monotonic elapsed milliseconds, a report, measurements and optional counts from an explicitly selected log. Schema 1 records are accepted with missing metadata treated as unknown. A durable write completes before the next sample starts. On interruption, replay reads complete newline-terminated records and identifies an unfinished tail. A stale process lock is released by the OS, so a crashed session can still be exported or deleted.

```sh
deploydoctor incident record --interval 5s --duration 15m --session-limit 4 --quota-mib 2 --retention 168h
deploydoctor incident record --only env --samples 2 --log ./logs/deploy.log
deploydoctor incident export --store ./private-state INCIDENT_ID > session.jsonl
```

Limits are 16 retained sessions per store, four segments per session, at most 24 hours per recording and 32 named baselines. Retention is opt-in and applies to finished recordings when starting a new one. Filling the selected byte quota stops the recording. A plain watch keeps one previous scan, waits after each cycle and suppresses repeated severity states. Slow consumers apply backpressure.

Baseline comparison cancels matching severity counts within code/target groups and calculates added, removed, recovered, regressed or changed observations. Incomplete scans make state changes unverified. A changed scope fingerprint prevents classification as a regression across configurations. Equal-severity resource variation is reported separately with a configurable tolerance, default 256 MiB. The baseline diff compares observed numeric runtime version sets, including older schema-1 report evidence. Missing observations stay unknown. The state diff excludes arbitrary text and volatile PIDs.

## Dashboard and exports

The Go server binds a numeric loopback address and checks the exact Host, supplied Origin, method and fetch-site metadata. It accepts GET requests on an explicit route allowlist and provides no shell, mutation or arbitrary file endpoints. A restrictive CSP, self-hosted assets, no-store responses, output escaping and DOM text nodes limit browser injection. Up to eight SSE clients can subscribe. They fetch a precomputed snapshot shared by all clients. Disconnecting a client does not start another scan. The ten views use real data and display empty states where there is no evidence. The resource view holds 120 measurements. The timeline holds 60 cycles. The replay view previews bounded samples from two recordings; the CLI can read every retained session.

The dashboard is accessible to other local processes with loopback access. The OS user account, plugin directory, local state and display environment are trusted. No internet publication, multi-user authentication or remote control protocol is provided. Views follow the system light/dark theme.

```sh
deploydoctor report --format json > report.json
deploydoctor bundle create --include graph,metadata,hypotheses,measurements report.json case.zip
deploydoctor bundle create --include timeline,differences --incident INCIDENT_ID --baseline before report.json history.zip
deploydoctor bundle verify case.zip
```

The archive always contains a code/severity projection of the selected report. Optional entries use numeric graph node IDs, manifest counts, known hypothesis IDs, memory/disk measurements, state-change counts and/or timestamped incident summaries. Graph and metadata are read from the selected project when creating the bundle. The report and timeline retain their separate observation times. No command extracts or uploads attachments. Only fixed filenames and uncompressed ZIP members are accepted, with schema checks, per-entry limits, duplicate rejection and a 1 MiB archive ceiling. SHA-256 detects changes relative to the included manifest. A party that rewrites the archive can also rewrite its manifest.
