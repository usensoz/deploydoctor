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

## Investigation workloads

Measurements below used Debian 13, linux/amd64, an AMD EPYC 9V45 host and Go 1.27.5. Each benchmark ran in-process three times with four Go scheduler threads, a 350 ms target and packages measured sequentially. Values are medians by column. The record lifecycle includes sync and removal on temporary storage. Disk latency and cache behavior on a production volume can differ substantially.

| Workload | Input | Time/op | B/op | Allocations/op |
| --- | --- | ---: | ---: | ---: |
| Discovery | Two manifests in the shop fixture | 38.80 µs | 24,020 | 237 |
| Graph construction | Preparsed shop inventory | 8.21 µs | 11,824 | 75 |
| Hypotheses | Two local diagnostic findings | 0.456 µs | 1,088 | 16 |
| Scheduler | 16 no-op probes, four workers | 12.38 µs | 5,472 | 75 |
| Record lifecycle | Create, sync one sample, close, delete | 27.32 µs | 3,657 | 80 |
| Replay | 16 saved samples | 39.42 µs | 33,750 | 109 |
| Log analysis | 256 timestamped error lines | 84.92 µs | 17,880 | 266 |
| HTML report | One failed port check | 8.32 µs | 3,104 | 95 |
| Local scan | Existing loopback fixture | 312.23 µs | 105,376 | 1,086 |

The log workload originally allocated 1,029 objects/op. Reusing the ASCII fold buffer and formatting timestamps once per indicator reduced this to 266 in a repeat run. Other entries are from the initial investigation benchmark series. Allocated bytes measure cumulative heap allocations, not peak RSS. No production traffic was used.

```sh
GOMAXPROCS=4 go test -p 1 -run '^$' -bench . -benchmem -benchtime=350ms -count=3 ./internal/...
```
