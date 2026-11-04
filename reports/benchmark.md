# UniShield — Pipeline Benchmark

Generated 2026-11-04T08:08:28+00:00 by `scripts/benchmark_pipeline.py`.

- Machine: Windows-10-10.0.19045-SP0, AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD, 12 logical CPUs, 7.4 GB RAM
- Python 3.12.10
- Workload: synthetic: dense benign (~100 flows/s traffic time) + SYN/UDP flood, port scan, DGA, DNS tunnel, exfiltration, 30 s beacon; default rules detectors; alerts stored in in-memory SQLite
- 5 measured runs of ~20,000 records each (after one warm-up run)

## Results across runs

| Measure | Mean | Median | SD | Min | Max |
|---|---|---|---|---|---|
| Throughput (records/s) | 24408.78 | 24411.4 | 203.163 | 24140.4 | 24611.2 |
| Window processing P95 (ms) | 14.118 | 13.915 | 0.321 | 13.849 | 14.52 |
| Alert latency after window close, P95 (ms) | 53.111 | 51.011 | 4.814 | 49.511 | 61.512 |
| Peak resident memory (MB) | 145.14 | 146.8 | 4.66 | 138.4 | 149.6 |
| CPU (% of one core) | 99.96 | 100.0 | 0.498 | 99.2 | 100.6 |

## Targets

- Met: >= 1000 records/s in every run (worst run: 24140.4)
- Met: P95 alert latency after window close < 2000 ms in every run (worst run: 61.512)

## Per run

| Seed | Records | Windows | Alerts | Wall (s) | Records/s | Window P95 (ms) | Alert latency P95 (ms) | Peak RSS (MB) |
|---|---|---|---|---|---|---|---|---|
| 1000 | 19,610 | 453 | 12 | 0.7972 | 24,598.7 | 13.849 | 49.511 | 138.4 |
| 1001 | 19,610 | 464 | 12 | 0.7968 | 24,611.2 | 13.915 | 51.011 | 142.4 |
| 1002 | 19,610 | 446 | 12 | 0.8123 | 24,140.4 | 14.52 | 61.512 | 146.8 |
| 1003 | 19,610 | 468 | 13 | 0.8076 | 24,282.2 | 13.894 | 51.011 | 148.5 |
| 1004 | 19,610 | 456 | 12 | 0.8033 | 24,411.4 | 14.412 | 52.511 | 149.6 |

## PCAP path

Offline parsing of a written 10,000-packet SYN-flood capture with scapy, sessionization and detection (3 runs): mean 3,920.44 packets/s (median 3,992.217, min 3,761.918, max 4,007.185). Packet parsing in Python is the slowest stage; for high-rate captures, convert to Zeek logs first and replay those.

## Notes

- Throughput covers the whole pipeline run over records already in memory (generating the workload is excluded): normalisation, windowing, feature extraction, detection, deduplication and storage. File parsing costs extra; the PCAP section measures the slowest input path.
- Alert latency after window close is measured per alert from the wall-clock moment its window was closed to the moment it was stored. It does not include the wait for the window to end in traffic time (up to the window length) — see the real-time replay report for that.
- The workload is synthetic and replayed as fast as possible; live traffic would arrive at its own rate.
