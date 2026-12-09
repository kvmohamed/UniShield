# UniShield

A self-hosted network threat monitoring application for a college final-year
project and portfolio. Reads mirrored traffic, flow exports and capture files,
detects suspicious activity, stores evidence, and serves an authenticated dashboard.

The four MVP goals are **DDoS, scanning, beaconing, and exfiltration**. Alerts are
indicators for analyst review, not proof of compromise.

## Start here

- [Linux / Docker Compose installation](docs/installation.md)
- [User and administrator guide](docs/administration.md)
- [Release readiness and verification](docs/release-readiness.md)
- [Architecture](docs/architecture.md)
- [Evaluation and limitations](docs/evaluation.md)

Python 3.12+ is required for source installation; the container uses Python 3.12.
There are no default credentials.

    docker compose build
    docker compose run --rm api unishield-admin user create admin --role admin
    docker compose up -d --wait

Open http://127.0.0.1:8000/dashboard and sign in. Input/config mounts are read-only;
database, exports and logs use separate persistent volumes.

## Supported input paths

| Input | Behavior |
|---|---|
| PCAP / PCAPNG | Offline parsing and sessionization |
| Zeek | JSON/TSV replay, joined DNS/TLS metadata, live directory following |
| CSV / JSON / JSONL | Flow replay |
| NetFlow v5/v9 / IPFIX | Receive-only UDP collector and exporter allow-list |
| Linux mirror/TAP interface | Opt-in AF_PACKET reception on a dedicated NIC without IP addresses |

Interface capture is disabled by default. Follow the Linux installation guide
before enabling it. Windows supports replay, flow-export reception and Zeek
following; direct interface capture requires Linux.

## Security boundary

No probing, active scanning, decryption, blocking or automated remediation.
**Outbound email, webhooks, syslog and transport DNS are permanently rejected**,
including direct calls to legacy delivery functions. Export to local JSONL, CEF
or STIX files instead. Old configurations enabling outbound outputs fail startup.

The API replies to analyst requests. Flow collectors receive without acknowledgements.
A dedicated interface, mirror/TAP/data diode and host configuration provide network
isolation; application code cannot create a physical one-way link.

The default deployment uses local SQLite. Optional remote PostgreSQL necessarily
makes database connections and is outside the zero-outbound transport verifier.

## Verification

    python -m pytest -q
    python -m pytest tests/performance -q -m performance
    python scripts/verify_passive_mode.py
    python scripts/benchmark_pipeline.py

The default test run excludes performance tests. Direct Linux capture has an
additional opt-in isolated-veth integration test. See the release-readiness document
for executed checks and pending checks: workflow files do not prove CI has run.

Metrics separate record processing from window-close-to-storage latency. Browser
timing samples new alerts while the page is visible, includes polling and a paint
opportunity, excludes historical alerts and requires synchronized clocks.

## Detection limitations

Missing reverse traffic can make successful connections appear unanswered.
Beaconing requires repeated observations; exfiltration needs direction and baseline
evidence. Metadata from encrypted sessions is not proof of malware. Rule confidence
is a score, not a calibrated probability. Public-dataset performance can be much
worse than synthetic results. Validate on your authorized traffic before deployment.

## Licensing and extensions

The core retains its existing [MIT licence](LICENSE); no licence conversion has
been made. Readers, feature extractors, detectors, storage and API layers remain
separate. Future optional commercial components can be planned at these boundaries;
the passive-operation contract remains mandatory for core components.

Release candidates use the version in pyproject.toml. Matching version tags or
manual workflow runs build wheel/source/container artifacts with checksums.
The workflow does not automatically publish a public package or commercial service.
No release has been published by the current development session.
