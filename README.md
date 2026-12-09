# DeployDoctor

**Find out why your deployment is failing.**

DeployDoctor checks your machine and explicitly configured targets, then connects related failures into likely causes you can verify. It runs locally on Windows, Linux and macOS.

![DeployDoctor terminal capture of a real loopback health check and TCP port conflict](docs/assets/demo.png)

The scan above ran against a local fixture with an occupied port and an HTTP 503 health route. [Terminal recording](docs/assets/demo.cast) · [JSON from the same fixture](docs/assets/demo.json)

## Install

Extract the archive for your OS and architecture from [GitHub Releases](https://github.com/usensoz/deploydoctor/releases) once published, then place the binary on your PATH. Archives support x64 (`amd64`) and ARM64. Verify your archive against `SHA256SUMS` using `sha256sum -c SHA256SUMS` on Linux, `shasum -a 256 -c SHA256SUMS` on macOS, or `Get-FileHash -Algorithm SHA256 <archive>` on Windows. The manifest lists all six archives, so checking a single download may report the other five as missing.

From a source checkout with Go 1.26 or newer:

```sh
go build -trimpath -o deploydoctor ./cmd/deploydoctor
./deploydoctor version
```

On Windows, use `-o deploydoctor.exe` and run `./deploydoctor.exe version` in PowerShell. Building uses the Go module toolchain and dependency cache. The release executable runs without Go installed.

## Quick start

```sh
deploydoctor scan
deploydoctor scan --path ./project
deploydoctor scan --path ./project --only network,database --allow-network --timeout 5s
deploydoctor scan --json --no-color
deploydoctor port 3000
deploydoctor dns example.com
deploydoctor tls example.com
deploydoctor explain NET001
deploydoctor version
deploydoctor help
```

A default scan inspects the selected project and local system. To authorize DNS, TCP, HTTP, TLS, database or SMTP targets from `deploydoctor.yaml`, review the file and pass `--allow-network`. The standalone DNS and TLS commands accept one explicit target directly.

## Diagnostics

| Category | Checks |
| --- | --- |
| System | OS, architecture, logical CPUs, available RAM, free space on the project volume, directory access and configured process visibility |
| Runtime | Node.js, Python, Java, Go and .NET SDK versions with configured numeric constraints |
| Network | TCP port availability and best-effort owning PIDs, expected TCP listeners, IPv4 and IPv6 DNS, TCP target reachability and HTTP status |
| TLS and reverse proxy | TLS 1.2+, hostname, system trust and certificate expiration, configured HTTP-to-HTTPS redirects, visible Nginx, Caddy and Apache processes, and explicit upstream TCP targets |
| Environment | Missing, empty and duplicate dotenv declarations, malformed syntax hints and sensitive filename patterns in the Git index |
| Database | TCP or authenticated TLS for PostgreSQL, MySQL and Redis. SQLite project file header and read permission |
| Docker | Local Engine availability, static Compose checks, matching container state, health and exit code, published TCP port conflicts, and bounded log indicators |
| SMTP | TCP and SMTP greeting, implicit TLS or STARTTLS, and optional AUTH PLAIN over verified TLS |

## Configuration

Place `deploydoctor.yaml` in the scanned directory. For a first local deployment scan:

```yaml
runtime:
  node: ">=20 <25"
process: node
ports:
  - port: 3000
    expect: listening
endpoints:
  - url: http://127.0.0.1:3000/health
required_env: [APP_PORT]
timeout: 5s
```

Then run `deploydoctor scan --path ./project --allow-network`. Use `expect: free` for a preflight check before starting the process. With no config file, only system, runtime and dotenv/Git inspection run. A configured check can be restricted with `--only`, subject to the configuration's `enabled` and `disabled` lists. Use `docker: true` to enable local Docker inspection.

See the [complete example](examples/deploydoctor.yaml) and [configuration reference](docs/configuration.md).

## JSON and exit codes

`deploydoctor scan --json` emits schema version 1 and an ordered list of findings. Each finding includes a stable code, severity, explanation, evidence, cause, resolution and confidence. Root-cause hypotheses appear in `root_causes`, with their supporting evidence. An excerpt from the recorded fixture:

```json
{
  "code": "NET005",
  "severity": "fail",
  "target": "endpoint[2]",
  "title": "HTTP endpoint returned an unhealthy status",
  "evidence": ["HTTP status 503."],
  "probable_cause": "The endpoint may be unavailable or require a different URL or authentication.",
  "recommended_resolution": "Inspect application logs and the health endpoint configuration.",
  "confidence": "confirmed"
}
```

In observations, `confirmed` describes the evidence. A rule hypothesis is marked `suspected_low` or `suspected_medium`. Target labels are one-based references into configuration arrays.

| Exit | Meaning |
| --- | --- |
| `0` | Completed with no failed checks. Warnings and skips are allowed. |
| `1` | Completed with at least one failed check. |
| `2` | Invalid command, arguments, project directory or configuration. |
| `3` | Deadline, cancellation or output failure. A partial report has `complete: false` when it can be written. |

## Architecture

The CLI selects probes from the configuration and runs them through a bounded worker pool. The rules engine combines matching observations in a deterministic order. OS-specific process and socket ownership code stays behind the platform interface. See the [architecture notes](docs/architecture.md), [measured performance](docs/benchmarks.md) and [release procedure](docs/releasing.md).

## Security and privacy

DeployDoctor uses no AI APIs, telemetry or registration. It reads deployment state and does not install packages, restart services, terminate processes, or send email. It withholds dotenv values, full target URLs, raw server responses, credentials and raw container log text from both output formats. See [SECURITY.md](SECURITY.md) for the trust model and reporting.

## Known limitations

- Port availability is a point-in-time check. Owning PIDs are best-effort, and process visibility depends on host permissions and OS limits. RAM reports the host metric and may differ from a container's quota.
- Runtime constraints compare up to three numeric version components. Configure them explicitly. DeployDoctor does not infer constraints from project manifests or check OS support against vendor compatibility matrices.
- HTTP treats 2xx as healthy, 3xx as a warning outside redirect checks and 4xx/5xx as failures. It does not follow redirects, use proxy settings or evaluate response bodies. Standard CA trust is required.
- The dotenv check supports single-line declarations and does not expand or load them. Git inspection supports standard Git indexes with checksums. Linked worktrees, split and sparse indexes and oversized indexes may be skipped.
- Host-and-port database targets validate TCP only. SQLite inspects the file header without opening a SQL connection or checking integrity. Authenticated PostgreSQL, MySQL and Redis require verified TLS. SMTP only supports optional AUTH PLAIN.
- Docker validates a static subset of local Compose files. It does not merge profiles or override files, load nested env files, or contact remote Docker contexts. The log check reports only predefined indicators. Rootless sockets and nonstandard Docker endpoints may be unavailable.
- Correlation assumes one configured application process and considers loopback HTTP failures for application-startup rules. Verify the relationship with service logs.

## Roadmap

Add manifest-derived runtime requirements, application-scoped dependencies, finer address-specific port checks, deeper SQLite and Compose validation, and signed or notarized release artifacts.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) for local checks and contribution guidelines.

Created by [Umut Şensöz](https://zelrah.dev/). [MIT license](LICENSE).

## Support

If you find my work useful, you can support the continued development of this project on [Buy Me a Coffee](https://buymeacoffee.com/usensoz).
