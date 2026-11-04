# UniShield: AI Security for One-Way Networks

> Passive, metadata-only threat detection for unidirectional IP traffic.

[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![tests](https://github.com/kvmohamed/UniShield/actions/workflows/tests.yml/badge.svg)](https://github.com/kvmohamed/UniShield/actions/workflows/tests.yml)

> **This system is a passive defensive research prototype. It does not probe, block, decrypt, or send commands to monitored systems.**

UniShield reads capture files, Zeek logs and flow exports (or a replayed
stream), analyses them in 10-second sliding windows of traffic time, and
reports DDoS, scanning, C2 beaconing, data exfiltration, DGA, DNS tunnelling,
suspicious encrypted-session behaviour and contact with known-bad
infrastructure (offline threat-intel lists) through a REST API and a
dashboard. It has no packet-sending, capture, decryption or response path
towards the monitored network; `scripts/verify_passive_mode.py` checks this
statically and at runtime.

It fits into a security team's workflow on the **analyst side** of the
one-way link: alerts and incidents can be exported as JSON lines, CEF and
STIX 2.1 files, forwarded to a SIEM over syslog, and announced by email or
webhook. All of that is off by default, and outbound traffic can only reach
destinations you allow-list on the analyst network — never the monitored
network ([docs/deployment.md](docs/deployment.md)).

The project went through a phased audit and repair; the audit and the repair
log are in [reports/realtime_readiness_report.md](reports/realtime_readiness_report.md).

---

## Quick start

```bash
git clone https://github.com/kvmohamed/UniShield.git
cd UniShield
python3.12 -m venv .venv            # Windows: py -3.12 -m venv .venv
source .venv/bin/activate           # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt # runtime + tests + charts
pip install --no-deps -e .
pip install -r requirements-ml.txt  # optional: XGBoost comparison model
```

### One-command offline demo

```bash
python scripts/run_demo.py           # about 5 minutes; --quick for about 1 minute
```

It writes sample inputs, runs every labelled scenario, trains and evaluates
the models, benchmarks throughput and latency, replays traffic at a fixed
pace with end-to-end timestamps, verifies passive operation and draws charts.
Everything it reports is measured in that run and written to `reports/`.
See [docs/demo_guide.md](docs/demo_guide.md).

### Dashboard and API

There are no default accounts. Create an administrator first (it asks for a
password of at least 12 characters), then start the server and sign in:

```bash
unishield-admin user create admin --role admin
python -m unishield.main             # http://127.0.0.1:8000/dashboard  (API docs: /docs)
```

Pick a scenario and press **Run demo**, or analyse a file under `data/`
(e.g. `data/samples/attack_portscan.pcap` after `python scripts/make_samples.py`).
Running it as a service — HTTPS, systemd or Windows, backups, monitoring —
is covered in [docs/deployment.md](docs/deployment.md).

---

## What it detects

| Class | Evidence (metadata only) | ATT&CK |
|---|---|---|
| SYN_FLOOD, UDP_FLOOD, DDOS_VOLUMETRIC | per-destination peak packet / half-open / UDP rates, number of sources | T1498, T1498.001, T1499.001 |
| PORT_SCAN, HOST_SCAN | per-source connection attempts across ports and hosts, failure ratio | T1046, T1595.001 |
| C2_BEACONING | regular inter-arrival times to one destination across windows | T1071 (+T1573 over TLS) |
| DATA_EXFILTRATION | upload volume and ratio, deviation from the source's own baseline, long upload sessions, rare destinations | T1041, T1048 (+T1573, T1571) |
| DGA_DETECTED | many generated-looking domains from one client, NXDOMAIN share | T1568.002 |
| DNS_TUNNELLING | many unique long / high-entropy subdomains of one base domain | T1071.004, T1572 |
| ENCRYPTED_SESSION_ANOMALY | outdated TLS versions, operator JA3 blocklist, long low-rate sessions on unusual ports — never decrypted | T1573 (+T1571) |
| STATISTICAL_ANOMALY | robust z-scores and Isolation Forest on windows no rule explained | — |
| BRUTE_FORCE | many short, small connections from one source to the same login port on one host within 60 s, most of them completing the handshake | T1110 |
| SPAM_ACTIVITY | direct SMTP delivery from an internal host to many external mail servers within 5 minutes | — |
| INTEL_MATCH | an address, network or domain from an imported threat-intel list in a flow or DNS query (other alerts involving one get the match as evidence and one level more severity) | techniques listed with the indicator |

Detection modes (`UNISHIELD_DETECTION_MODE` or `mode=` on a replay):
`rules` (default: rules + robust z + Isolation Forest), `hybrid` (adds the
calibrated random-forest window model for windows no rule explained) and
`ml` (the model alone, for evaluation). Rule confidences are scores; only the
ML detector reports calibrated probabilities.

Architecture, stage by stage: [docs/architecture.md](docs/architecture.md).

## Inputs

| Input | Notes |
|---|---|
| PCAP / PCAPNG | read offline with scapy; packets grouped into bidirectional flows; DNS question/rcode, TLS version/cipher and JA3 from plaintext handshakes |
| Zeek logs | JSON lines/array or TSV; a directory with `conn.log` (+`dns.log`, `ssl.log`) is joined on `uid` |
| Flow CSV / JSON | flexible column names; CIC-IDS2017 CSVs detected automatically |
| Synthetic | seeded, labelled scenarios (`build_scenario(name, seed)`) |
| Live: NetFlow v5/v9, IPFIX | receive-only UDP collector (`POST /live/netflow/start`); binds `live.netflow_bind:netflow_port`, never sends or replies; exporters limited by `live.allowed_exporters`; IPFIX biflows (RFC 5103) keep both directions |
| Live: Zeek follow | tails a Zeek log directory as Zeek writes it (`POST /live/zeek/start`), JSON or TSV, joins `dns.log`/`ssl.log` by `uid`, survives log rotation |

The format is detected from file content. The replay API reads only under
`paths.data_dir` / `ingest.allowed_dirs`. Live inputs run as the current
analysis (one at a time, stopped with `POST /replay/stop`); while idle they
close windows on the wall clock. Flow exporters report a flow only after it
ends (active/inactive timeouts), so live windows wait
`live.allowed_lateness_sec` (default 120 s) before closing: alerts from
live input arrive about that much later than the traffic.

Try it without a router or sensor (synthetic traffic, loopback only):

```bash
# dashboard: Overview > "Listen for NetFlow/IPFIX", then
python scripts/demo_live_feed.py netflow --scenario port_scan --speed 5
# or "Follow Zeek logs" on data/zeek_live, then
python scripts/demo_live_feed.py zeek data/zeek_live --scenario dns_tunnel
```

---

## Analyst workflow

Each alert in the dashboard explains itself: what the rule looks for, the
observed values against the configured thresholds, threat-intel and asset
context, common benign causes to rule out, and what metadata cannot show
(encrypted content is never decrypted). Analysts record a verdict — true
positive, benign true positive (real but authorised) or false positive —
with a note. The benchmark tab shows the reviewed precision per detector;
`GET /feedback/export` gives the labelled alerts for threshold tuning.

A false positive from a known host can be suppressed: a rule names the
threat class and a source and/or destination (address, CIDR or hash),
optionally one detector, a reason and an expiry (at most
`feedback.max_suppression_days`, 90). Matching alerts are still stored and
listed under "Only suppressed", but not sent to exports or notifications;
alerts with threat-intel matches are never suppressed. Every verdict and
rule change is in the audit log. For hosts that legitimately behave this
way permanently, asset roles (`configs/assets.yaml`) are the better tool.

Each alert also carries a **suggested response**: an advisory playbook for
its threat class (triage, containment advice for the monitored network's
owners, evidence to keep, when to escalate, when to close as benign) with
the alert's addresses filled in, plus your site's contacts and steps from
`configs/playbooks.yaml`. UniShield executes none of it; it cannot act on
the monitored network.

## Analyst-side integrations

Everything below is local files or traffic to the **analyst network**; none
of it touches the monitored network, and nothing is fetched from the internet.

| Feature | How | Details |
|---|---|---|
| Threat intelligence | `python scripts/import_intel.py --source feodo feodo.csv` or `POST /intel/import` | Known-bad IPs/CIDRs, domains and JA3 hashes from text, CSV or STIX 2.1 indicator files, with source and expiry; matches raise INTEL_MATCH, enrich other alerts and feed the JA3 blocklist |
| File exports | `python scripts/export_alerts.py`, `POST /export`, or `export.continuous: true` | Alerts and incidents as JSON lines, CEF and a STIX 2.1 bundle (indicators, sightings, observed data, incidents, ATT&CK attack-patterns); continuous files rotate |
| SIEM forwarding | `outbound.syslog` | RFC 5424 syslog over UDP, TCP or TLS with CEF or JSON payloads |
| Notifications | `outbound.email`, `outbound.webhook` | Alerts at or above a severity; rate limit and digests; only the configured fields; optional IP redaction |

Outbound rules: every destination must be listed in
`outbound.allowed_destinations` and lie outside `network.home_networks`.
This is checked when the configuration loads and again before every
connection (names are resolved and every address checked; the connection
goes to the checked address). Only `unishield/export/transport.py` can open
connections, which the passive-mode verification checks statically and at
runtime. With the default `home_networks` (all private ranges), private
analyst addresses are refused, so set it to the monitored network's real
ranges before enabling outputs. Placement, firewalling, TLS and secrets:
[docs/deployment.md](docs/deployment.md); threats and mitigations:
[docs/threat_model.md](docs/threat_model.md).

## Running at a site

Three things make the lab defaults fit a real network
([docs/deployment.md](docs/deployment.md)):

- **Asset inventory** (`configs/assets.yaml`): roles for scanners, backup
  targets, resolvers, update servers, proxies and monitoring hosts. Their
  expected behaviour is reported as INFO or suppressed, never silently:
  every change is in the alert's evidence or counted in `/system/assets`
  and `/metrics`.
- **Learning mode** (`python scripts/learn_baseline.py <days of logs>`):
  runs the pipeline over the site's traffic without alerting and writes a
  suggested `configs/thresholds.site.yaml` (percentile, observed value and
  default for every value) plus a report naming the hosts behind each
  raised value. `thresholds.yaml` is never written; select the overlay with
  `site.thresholds_file` or `UNISHIELD_THRESHOLDS_FILE`.
- **Restart-safe state** (`UNISHIELD_STATE_ENABLED=true`): beacon
  histories, upload baselines, the statistical baseline and the Isolation
  Forest survive restarts in a SHA-256-checked JSON snapshot, so a beacon
  that started before a restart is still detected after it.

`python scripts/soak_test.py` checks a long run on your hardware (memory,
latency, lag, alert rate).

---

## Measured results

From the reports produced by `scripts/run_demo.py` on the development machine
(Windows 10, 12 logical CPUs, Python 3.12.10). Rerun the scripts to measure
your own machine.

**Scenarios** — all 11 labelled scenarios raise their expected classes with
the default `rules` mode and no other rule class (`reports/demo_detection.json`;
`exfil_episodes` also raises STATISTICAL_ANOMALY inside the upload episodes).
`benign_hard`, built to trip naive rules, raises nothing.

**Throughput and latency** (`reports/benchmark.md`, 5 runs × 19,610 records):

| Measure | Mean | Min | Max |
|---|---|---|---|
| Throughput, records/s (target ≥ 1,000) | 24,409 | 24,140 | 24,611 |
| P95 alert latency after window close, ms (target < 2,000) | 53.1 | 49.5 | 61.5 |
| Window processing P95, ms | 14.1 | 13.8 | 14.5 |
| Peak resident memory, MB | 145 | 138 | 150 |
| PCAP path (scapy parsing + sessionizer), packets/s | 3,920 | 3,762 | 4,007 |

**Real-time replay** (`reports/realtime_verdict.md`, 5 paced replays at 20×,
API polled every 0.1 s): from the end of an alert's window in replayed time to
the alert being returned by the API took a median of 117.6 ms of wall time
(max 155 ms; per-run P95 mean 128 ms), of which window-close wait 41 ms,
detection + storage 40 ms and API polling 46 ms (medians; the API is polled
every 0.1 s). All 26 alerts reached the API. Classification: near-real-time event-time processing of
replayed traffic. The live inputs (NetFlow/IPFIX, Zeek follow) have been
exercised with synthetic loopback feeds only; their latency with real
exporters has not been measured.

**Detection approaches** (`reports/model_evaluation.md`, held-out runs, window level):

| Approach | Precision | Recall | F1 | Episodes detected |
|---|---|---|---|---|
| rules | 1.000 | 0.563 | 0.720 | 56/56 |
| rules + statistics (default) | 1.000 | 0.601 | 0.751 | 56/56 |
| random forest (calibrated, ≥ 0.9) | 0.985 | 0.867 | 0.922 | 56/56 |
| XGBoost | 0.997 | 0.843 | 0.914 | 56/56 |
| Isolation Forest | 0.000 | 0.000 | 0.000 | 0/56 |
| hybrid | 0.985 | 0.872 | 0.925 | 56/56 |

These use synthetic data from UniShield's own generator, so the supervised
scores are optimistic: trained without a class, the random forest misses
most unseen attack types (leave-one-attack-out table in the report). See
[docs/model_card.md](docs/model_card.md) and [docs/evaluation.md](docs/evaluation.md).

**Real traffic** (`reports/public_dataset_evaluation.md`): two public labelled
datasets, run with the default thresholds and then with thresholds learned by
learning mode (no asset inventory; attack-labelled flows removed from the
learning traffic). An "attack host" is an infected host (CTU-13) or either
end of an attack flow (CIC-IDS2017); host-level precision is the share of
alerts that name an attack host.

*CIC-IDS2017* (8 files, 2.83 M CICFlowMeter flows; thresholds learned once from
Monday, the attack-free day):

| Day (attacks) | Attack hosts flagged, default → tuned | Alerts, default → tuned | Host-level precision, default → tuned |
|---|---|---|---|
| Tuesday (FTP/SSH brute force) | 2/2 → 2/2 | 1,162 → 115 | 0.14 → 0.84 |
| Wednesday (DoS, Heartbleed) | 3/3 → 3/3 | 965 → 110 | 0.18 → 0.79 |
| Thursday morning (web attacks) | 1/2 → 0/2 | 514 → 13 | 0.07 → 0.00 |
| Thursday afternoon (infiltration) | 2/2 → 2/2 | 328 → 84 | 0.21 → 0.76 |
| Friday morning (botnet) | 7/10 → 2/10 | 481 → 29 | 0.34 → 0.52 |
| Friday afternoon (port scan) | 2/2 → 2/2 | 162 → 35 | 0.30 → 0.97 |
| Friday afternoon (DDoS) | 2/2 → 2/2 | 149 → 23 | 0.27 → 1.00 |

*CTU-13* (5 botnet scenarios, 1.24 M Argus flows from a university network;
thresholds learned from the other four scenarios):

| Scenario (botnet) | Infected hosts flagged, default → tuned | Alerts, default → tuned | Alerts naming an infected host (default) | First alert, default |
|---|---|---|---|---|
| 5 (Virut) | 1/1 → 0/1 | 55 → 28 | 1 | 719 s |
| 6 (Menti, spam) | 1/1 → 1/1 | 586 → 199 | 13 | 491 s |
| 7 (Sogou, 63 botnet flows) | 0/1 → 0/1 | 89 → 23 | 0 | – |
| 11 (Rbot) | 3/3 → 0/3 | 64 → 18 | 3 | 38–81 s |
| 12 (NSIS.ay, P2P) | 3/9 → 0/9 | 339 → 139 | 5 | 119–180 s |

What this shows:

- With default thresholds most attack hosts are flagged (19/23 on CIC-IDS2017,
  8/15 on CTU-13), but most alerts are false: precision 0.07–0.34 on the lab
  network and at most 0.05 on the university network, where beaconing,
  exfiltration and scan rules fire on polling, peer-to-peer and upload traffic.
- Site tuning works when the learning traffic is really benign: learning from
  CIC-IDS2017's attack-free Monday cut alerts 4–40 times and raised precision
  to 0.76–1.00 on five of seven days while keeping almost every attack host,
  at the cost of missing the botnet and web-attack days. Learning from CTU-13
  "background" traffic, which is unverified and contains scanning and heavy
  P2P, loosened the thresholds so far that 7 of 8 detected hosts were lost.
- The brute-force and spam rules, added after the first run and with thresholds
  chosen from how login tools and mail clients behave, raised 47 alerts across
  both datasets, 45 of them on attack hosts: Tuesday's FTP/SSH brute-force host
  is now found (1/2 → 2/2, first alert after 116 s), and CTU-13 scenario 6's spam
  bot is reported after 491 s instead of 6,266 s. None fired on the attack-free
  Monday.
- Adding an asset inventory (CIC-IDS2017's published DNS/domain controller and
  servers; CTU-13's resolver) changed no result: its roles only act on
  DNS-based alerts, and these flow records carry no DNS names. Inventories
  matter where scanners, backup, monitoring or mail servers exist.
- Remaining gaps: web attacks are invisible in flow metadata, bots with very
  few flows are missed, and the DDoS thresholds suit high-rate floods only.
- The window model trained on synthetic data does not transfer (ROC-AUC 0.53
  on CTU-13 and 0.55 on CIC-IDS2017 windows).
- Since the window-level detectors are no longer starved by regular traffic
  (2026-11-02), they raise a few STATISTICAL_ANOMALY alerts on CTU-13 (3–26
  per scenario, none of them naming a host); which hosts are flagged did not
  change on either dataset.

**Soak test** (`reports/soak_test.md`, 30 minutes of wall time at 1,000
records/s covering 4 h of synthetic site traffic, state snapshots every
60 s): 1,818,250 records with 0 errors; lag behind schedule stayed below
1.04 s (it follows the 0.7-0.86 s snapshot writes); detector state levelled
off after 2 h of traffic (about 42,000 beacon pairs, 19.6 MB snapshot);
window processing p95 127 ms. RSS went from 89 to 243 MB and was still
rising slowly at the end, so the run does not show that memory levels
off; no 24-hour run has been done.

**Passive operation** (`reports/passive_mode_verification.md`): the static
scan finds no network, capture, process or crypto capability outside the
analyst-side transport (whose allowed lines the report lists); under the
runtime tripwire readers, pipeline and detectors make no socket call at all
across every input format, the API makes only loopback calls, the outputs
reach only allow-listed loopback receivers, and a monitored-network
destination is refused at config load, at send time and at socket level.

---

## API

| Method | Endpoint | Role | Description |
|---|---|---|---|
| GET | `/dashboard` | public | dashboard (it asks for a login) |
| GET | `/health` | public | healthy / degraded (with components) / unhealthy (503), security flags |
| POST | `/auth/login`, `/auth/logout` | public | session cookie + CSRF token (JSON body) / end the session |
| GET | `/auth/me` | public | the caller's identity, role and CSRF token |
| POST | `/auth/password` | viewer (session) | change your own password |
| GET | `/metrics`, `/metrics/traffic` | viewer | pipeline and process metrics; per-window traffic, top alert entities |
| GET | `/alerts` | viewer | filters (class, severity, IPs, detector, run, time, confidence, `suppressed=exclude/include/only`), sort, pagination (`X-Total-Count`) |
| GET | `/alerts/summary`, `/alerts/timeline`, `/alerts/{id}` | viewer | summary, severity timeline, detail |
| GET | `/incidents`, `/threats/{class}` | viewer | alerts grouped by entity and time; alerts of one class |
| GET | `/replay/status`, `/replay/runs` | viewer | current run, recent runs |
| GET | `/live/status` | viewer | live input counters (datagrams, records, rejected exporters, malformed, rotations) |
| GET | `/alerts/{id}/explanation` | viewer | why the alert fired: rule, observed values against thresholds, context, benign causes to rule out, caveats |
| GET | `/alerts/{id}/verdict`, `/feedback/verdicts`, `/feedback/summary`, `/suppressions` | viewer | verdicts; reviewed precision per detector and class; suppression rules |
| PUT, DELETE | `/alerts/{id}/verdict` | analyst | record or clear a verdict (true positive / benign true positive / false positive, with a note) |
| GET | `/feedback/export` | analyst | labelled alerts as CSV or JSON lines |
| POST, PATCH | `/suppressions`, `/suppressions/{id}` | analyst | create an expiring suppression rule (class + source/destination) / switch it on or off |
| DELETE | `/suppressions/{id}` | admin | delete a suppression rule |
| GET | `/playbooks`, `/playbooks/{class}`, `/alerts/{id}/playbook` | viewer | advisory response playbooks (generic, or with the alert's addresses filled in) |
| GET | `/system/architecture`, `/benchmark/latest`, `/evaluation/latest` | viewer | stage, detector, model, output, intel and safety status; measured reports |
| GET | `/system/assets` | viewer | asset inventory, effective role policies, what they downgraded or suppressed |
| GET | `/learning/latest` | viewer | suggested site thresholds and report from the last learning run |
| GET | `/outputs/status`, `/intel/status` | viewer | export, syslog and notification status (no secrets); imported indicators per kind and source |
| POST | `/replay/start`, `/replay/demo`, `/replay/stop` | admin | analyse a file under the data directory (`state=` to continue from the state snapshot, `learning=true` for learning mode) / a synthetic scenario; stop |
| POST | `/live/netflow/start`, `/live/zeek/start` | admin | start the receive-only flow-export collector (address from config only) / follow a Zeek log directory under the data directory |
| DELETE | `/alerts` | admin | delete stored alerts |
| POST | `/export` | admin | write JSON lines / CEF / STIX files of stored alerts and incidents |
| POST | `/intel/import` | admin | import an indicator file (request body) |
| DELETE | `/intel/sources/{source}` | admin | remove a source's indicators |
| POST | `/intel/purge-expired` | admin | delete expired indicators |
| GET, POST, PATCH, DELETE | `/users`, `/users/{name}` | admin (session) | user management |
| GET | `/audit` | admin | audit log (filters, pagination) |

Roles: viewer < analyst < admin. Analysts record verdicts, create and switch
suppression rules and export labels; administrators also run analyses,
delete data and manage accounts.
Browsers authenticate with the session cookie and send `X-CSRF-Token` on
state-changing requests; automation sends a service token in `X-API-Key`
(`unishield-admin token create --name siem --role viewer`). Every route
declares its role (`x-unishield-role` in the OpenAPI schema) and the tests
call each one as anonymous, every role and service tokens. Read endpoints
have no side effects.

## Security and operations

- **Accounts**: no default credentials; Argon2id passwords; lockout after 5
  failures and per-address throttling; sessions in HttpOnly,
  SameSite=Strict (and, over HTTPS, Secure) cookies with idle and absolute
  expiry; CSRF tokens; `auth.mode: open` for labs only (refused in
  production).
- **HTTPS**: `UNISHIELD_TLS_CERTFILE`/`_KEYFILE`, or a reverse proxy
  (`deploy/nginx`, `deploy/caddy`); HSTS on HTTPS responses.
- **Audit log**: logins, denials, replays, deletions, account and token
  changes, service start/stop; append-only from the API and, by triggers,
  in SQLite and PostgreSQL.
- **Database**: Alembic migrations (`unishield-admin db upgrade`), alert
  retention (`UNISHIELD_ALERT_RETENTION_DAYS`), backup/restore procedures.
- **Service**: systemd unit, NSSM instructions for Windows, container;
  graceful shutdown stops and records a running replay.
- **Supply chain**: exact pins, pip-audit and CycloneDX SBOMs in CI,
  SHA-256-checked model artifacts (`unishield-admin models verify`).

Details: [docs/deployment.md](docs/deployment.md),
[docs/threat_model.md](docs/threat_model.md),
[docs/releasing.md](docs/releasing.md).

## Configuration

`configs/config.yaml` (general, including the `auth`, `tls`, `retention`,
`intel`, `export`, `outbound`, `site` and `state` sections), `configs/thresholds.yaml`
(default detection thresholds), `configs/assets.yaml` (asset inventory), an
optional site thresholds overlay and environment variables listed in `.env.example`
(`UNISHIELD_DB_URL`, `UNISHIELD_AUTH_MODE`, `UNISHIELD_TLS_CERTFILE`,
`UNISHIELD_DETECTION_MODE`, `UNISHIELD_EXPORT_DIR`, `UNISHIELD_SMTP_PASSWORD`,
`UNISHIELD_ASSETS_FILE`, `UNISHIELD_THRESHOLDS_FILE`, `UNISHIELD_STATE_ENABLED`,
...). Site files are validated at start-up. The four security flags cannot be disabled; secrets are read only
from the environment.

Alerts, accounts and the audit log are stored in SQLite
(`data/unishield.db`) by default; PostgreSQL works with
`UNISHIELD_DB_URL=postgresql+psycopg://...` after
`pip install -e ".[postgres]"`. The schema is migrated with
`unishield-admin db upgrade` (automatically at start by default).

## Models

```bash
python scripts/prepare_dataset.py --synthetic --seeds 1-20   # or --input <labelled files>
python scripts/train_models.py                               # window_rf, window_xgb, window_if
python scripts/evaluate_models.py                            # reports/model_evaluation.md
```

## Tests

```bash
pytest                    # unit, integration and security tests
pytest -m performance     # throughput / latency / memory targets on this machine
UNISHIELD_TEST_POSTGRES_URL=postgresql+psycopg://user:pw@host/empty_db pytest tests/integration/test_postgres.py
```

CI runs the default suite, ruff (pyflakes and syntax errors), the
passive-mode verification and model verification on Ubuntu and Windows
with Python 3.12; the migration and store tests on PostgreSQL 16;
`systemd-analyze verify` and `nginx -t` on the deployment files; and
pip-audit plus CycloneDX SBOM generation (uploaded as an artifact).

## Docker

```bash
docker compose up -d --build                                               # http://127.0.0.1:8000/dashboard
docker compose run --rm api unishield-admin user create admin --role admin
```

The container runs `python -m unishield.main` unprivileged with a read-only
root filesystem and no capabilities; configs, data, reports and models are
mounted read-only and the database lives in a named volume. The port is
published on the host's loopback only; put a TLS proxy in front for remote
access. The Docker files have not been built on the development machine
(Docker was not installed there).

## Updating dependencies

`pyproject.toml` holds the ranges; `requirements*.txt` pin exact versions.
After changing `pyproject.toml`, regenerate the pins in a fresh Python 3.12
venv (`pip install -e .` → `pip freeze --exclude-editable` for
`requirements.txt`; add `.[dev,reports]` for `requirements-dev.txt`), then
check them with `make audit-deps` (pip-audit), as CI does.

## Documentation

[deployment and tuning](docs/deployment.md) ·
[architecture](docs/architecture.md) ·
[deployment and operations](docs/deployment.md) ·
[releasing](docs/releasing.md) ·
[threat model](docs/threat_model.md) ·
[datasets](docs/dataset.md) ·
[model card](docs/model_card.md) ·
[evaluation](docs/evaluation.md) ·
[limitations](docs/limitations.md) ·
[demo guide](docs/demo_guide.md)

## Limitations

No packet capture from interfaces (live input is flow exports and Zeek
logs, tested with synthetic loopback feeds only, not with real routers or
sensors), not a SOC or IPS, no payload inspection; default thresholds tuned on synthetic data (learning
mode assumes an attack-free learning period and has only been exercised on
synthetic site traffic); asset roles are trust decisions; models trained on
synthetic data and weak on unseen attack types; on real traffic (CTU-13, CIC-IDS2017) the default rules flag most attack hosts with low precision, and site tuning helps only with a clean learning period (see results); single process; threat-intel
matching only as good as the imported lists; outputs tested against
UniShield's own loopback receivers, not specific SIEM products; local
accounts only (no SSO or MFA). Full list:
[docs/limitations.md](docs/limitations.md).

## License

MIT — see [LICENSE](LICENSE). Use only with authorised datasets or isolated
laboratory traffic.
