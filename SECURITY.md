# Security policy

## Reporting

Use [private vulnerability reporting](https://github.com/usensoz/deploydoctor/security/advisories/new) when enabled. If the advisory form is unavailable, use the contact information at [zelrah.dev](https://zelrah.dev/). Include the version, operating system, impact and a minimal reproduction with synthetic data. Public issues are appropriate for ordinary bugs that contain no vulnerability details or secrets.

Security fixes target the latest released minor line.

## Operating model

DeployDoctor makes no telemetry calls. Configured network probes require `--allow-network`. The single-target DNS and TLS commands take their authorization from the explicit command target. Review the configured hosts and current process environment before authorizing a scan. A verified server can still be operated by someone other than the intended service.

Diagnostics read project files beneath an OS-backed root, limit input sizes and decline special files and leaf symlinks. Review the path to avoid scanning the wrong project. Local runtime discovery executes fixed version commands using trusted executables from absolute PATH entries outside the project and a reduced environment. Your PATH and installed toolchain are part of the trust boundary.

HTTP requests use GET, ignore proxy environment variables and do not follow redirects. Use a health route designed for reads. Port checks briefly bind local TCP sockets or attempt a loopback connection to a configured listening port. The program uses no elevated access. Docker inspection uses read-only Engine requests over the local socket or pipe. SMTP never sends mail. Passwords and tokens stay out of reports. Raw network errors, file contents, URLs and container logs are withheld, while numeric PIDs, ports and status codes can appear. Review reports before sharing operational metadata.

Further restrictions are described in the [README](README.md).

## Local investigation data

Trust the current OS account, plugin source and per-user state directory. Keep exported files private according to your own retention policy. Only explicit recording/baseline/registration/export commands persist investigations. Selected bundle projections omit unstructured text. Plugins execute on explicit request with the same privileges as DeployDoctor. A version handshake, output budget and binary digest reduce accidental misuse but cannot confine hostile code. See the [dashboard, data privacy and archive threat model](docs/investigation.md) and [plugin protocol](docs/plugins.md).
