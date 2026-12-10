# Configuration reference

DeployDoctor reads one optional `deploydoctor.yaml` in the scanned directory. Unsupported keys, aliases, duplicate keys, multiple documents and explicit YAML tags are rejected. The file is limited to 256 KiB. See the [complete example](../examples/deploydoctor.yaml).

| Field | Value |
| --- | --- |
| `timeout` | Go duration for each probe, 1 ms to 2 min. Defaults to 3 s. `--timeout` overrides it. |
| `scan_timeout` | Go duration for the whole scan, 1 ms to 2 min. Defaults to 30 s. |
| `workers` | A worker count from 1 to 16. Defaults to 6. |
| `runtime` | Requirements keyed by `node`, `python`, `java`, `go` or `dotnet`. Use up to four space-separated clauses, such as `">=20 <23"`. Operators are `=`, `>`, `>=`, `<` and `<=`. Omitted version components read as zero. |
| `process` | One expected executable name, without arguments. Matched case-insensitively after removing a Windows `.exe` suffix. |
| `ports` | Array of `{port, expect}` mappings. The expectation is `free` or `listening`. |
| `dns` | Hostnames to resolve over the configured OS resolver for IPv4 and IPv6. |
| `tcp`, `tls` | Arrays of explicit `host:port` targets. Use brackets around IPv6 addresses. |
| `endpoints` | Array of `{url, redirect_https}` mappings. Use HTTP or HTTPS URLs without credentials, queries or fragments. `redirect_https: true` requires HTTP and checks for an HTTPS Location on the same hostname. |
| `required_env` | Additional names to check in `.env`. All names in `.env.example` are required by default. |
| `databases` | Array of `{kind, target_env}` mappings. Values are read from exported process environment variables. |
| `smtp` | Array of `{address, mode, username_env, password_env}` mappings. Use `tls` or `starttls`. Supply both credential references for optional SMTP AUTH PLAIN. |
| `docker` | Enables local Engine and static Compose checks. Defaults to false. |
| `enabled`, `disabled` | Category allowlist and denylist. Empty allowlist enables all applicable categories. Lists must be disjoint. |

Network targets in this file require `--allow-network`. The CLI caps the total configured targets at 64. It short-circuits probes when the outer deadline is reached.

## Database target values

Use an explicit `host:port` to verify TCP connectivity for PostgreSQL, MySQL or Redis without authentication. To verify a database response and credentials, set the reference to a URL with a hostname covered by the server certificate. Percent-encode reserved characters in usernames or passwords. URLs require explicit ports and support no connection options, queries or fragments.

| Kind | Authenticated or local form |
| --- | --- |
| `postgres` | `postgresql://USER:PASSWORD@HOST:5432/DB` |
| `mysql` | `mysql://USER:PASSWORD@HOST:3306/DB` |
| `redis` | `rediss://USER:PASSWORD@HOST:6379`, with `default` for the default ACL user |
| `sqlite` | Project-relative file path, such as `data/app.sqlite` |

Keep credential values outside this YAML. DeployDoctor never loads the dotenv files into the process environment.

## Docker

Static inspection checks the first recognized Compose filename in the project root. It checks the service mapping, simple dependency references, unresolved plain or required interpolation forms, and basic wildcard host TCP port declarations. Its results apply to that file in isolation.

Engine inspection is limited to 16 containers with an exact Compose working-directory label. It samples up to 20 lines from unhealthy or stopped containers if the Engine exposes logs, with a 32 KiB response cap. Only predefined text matches are shown. See the [Docker Engine reference](https://docs.docker.com/reference/api/engine/version/v1.44/).

Use `inspect --json` to review evidence before enabling `scan --auto`. Explicit entries in the `runtime` map take precedence. Manifest-derived constraints outside the project root are displayed separately. An unsupported or incomplete inventory contributes no inferred constraints. `init` creates a suggested file with an exclusive create operation. Sampling, storage and dashboard options are CLI flags, documented in the [investigation reference](investigation.md).
