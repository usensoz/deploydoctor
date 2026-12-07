# Measured performance

Five runs of `BenchmarkLocalScan` on Linux x64 with Go 1.27.4, an AMD EPYC 9V45, and nine logical CPUs visible to the test process.

| Run | Scans | ms/scan | Bytes allocated/scan | Allocations/scan |
| --- | ---: | ---: | ---: | ---: |
| 1 | 2,904 | 0.401 | 125,035 | 1,112 |
| 2 | 2,718 | 0.460 | 125,792 | 1,112 |
| 3 | 3,249 | 0.402 | 125,560 | 1,112 |
| 4 | 3,694 | 0.368 | 125,802 | 1,112 |
| 5 | 3,261 | 0.404 | 125,708 | 1,112 |

Median elapsed time was 0.402 ms per scan. The benchmark keeps a loopback fixture running and invokes the CLI in-process. It covers configuration loading, system and project checks, expected TCP listener detection, a TCP connection, an HTTP request and JSON encoding. It excludes process launch overhead, runtime version subprocesses, remote latency, and Docker, database and SMTP targets. Heap bytes per operation describe allocations during a scan.

Run the same benchmark:

```sh
go test -run '^$' -bench '^BenchmarkLocalScan$' -benchmem -count=5 ./internal/cli
```
