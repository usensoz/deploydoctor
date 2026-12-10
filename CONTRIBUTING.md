# Contributing

Open an issue for a new diagnostic or send a focused pull request for fixes. Describe what the check observes, how it classifies failure and how users can act on the result.

Install the Go version described in the README. From the checkout, run:

```sh
gofmt -w cmd internal
go mod verify
go vet ./...
go test -race ./...
go test -run '^$' -bench BenchmarkLocalScan -benchmem ./internal/cli
```

Keep fixtures local or inject the relevant system and network functions. For every new diagnostic, document a stable code, avoid emitting raw external data and test the verdict and remediation evidence. Update the example when adding settings and preserve compatibility with existing JSON consumers.

Follow the [Code of Conduct](CODE_OF_CONDUCT.md). Use the [security policy](SECURITY.md) for vulnerability reports.

Run investigation fixtures with `go test -race ./...`. The default suite uses temporary directories, local binaries and loopback services. Use `go test -fuzz FuzzManifest ./internal/discovery` or `go test -fuzz FuzzVerify ./internal/bundle` for dedicated fuzz sessions. Include schema/version handling and privacy assertions when adding a persisted field. Collect benchmark results on a named workload before making performance claims.
