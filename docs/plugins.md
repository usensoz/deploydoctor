# Plugin protocol 1

A plugin is a trusted local executable. The subprocess runs with the current OS user's permissions. Process separation and timeouts do not make it a sandbox. Review the program and keep its entire directory writable only by trusted principals. A digest check cannot protect a file concurrently replaced after verification.

The manifest names one executable beside the manifest, a lowercase registration name, protocol version 1 and the `local-observation` capability. Validation checks these fields and hashes at most 64 MiB. Registering saves a private descriptor with the path and SHA-256 digest. It never runs the program. Only `plugin run NAME` starts it. There is no downloader or automatic scan integration.

```sh
go build -o examples/plugin/example-clock ./examples/plugin
deploydoctor plugin validate examples/plugin/plugin.json
deploydoctor plugin register examples/plugin/plugin.json
deploydoctor plugin run clock
deploydoctor plugin remove clock
```

On Windows build `example-clock.exe` and set the manifest executable to that filename. The example checks whether the OS clock reports a year of 2020 or later. It cannot confirm that the time is synchronized.

The parent writes one JSON request to stdin, waits at most three seconds, accepts at most 64 KiB from stdout, discards stderr and validates up to 64 structured findings. The working directory is temporary. The environment carries only locale and the Windows system root when available. Protocol versions must match at manifest, request and response. An unsupported version or changed executable fails before results are accepted.

```json
{"protocol":1,"operation":"observe"}
```

```json
{"protocol":1,"findings":[{"code":"CLOCK001","severity":"pass"}]}
```

Codes contain 2–8 uppercase letters followed by three digits. Severity is pass, warn, fail or skip. Findings carry no raw strings from plugin logs. Registration uses exclusive creation. Remove and register again to authorize a changed binary. A malicious trusted plugin can still access the filesystem, network or child processes using the user's privileges.
