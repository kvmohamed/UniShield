# Release readiness — development work, 12 December 2026

The primary deliverable is a deployable college/portfolio application. Research
evaluation is supporting evidence, not the release objective. The existing MIT
licence is unchanged. No version tag, public release or remote deployment has
been created during this work.

## Implemented and exercised locally

- Authenticated HTTP API, replay, SQLite persistence and dashboard delivery.
- Browser sign-in, benign replay, beacon alert, scan-PCAP alert and evidence view.
- Separate storage and browser-display timing, bounded sample histories.
- Permanent rejection of email, webhook, syslog and transport DNS, including
  callers bypassing configuration validation. Local file exports still work.
- Linux interface-reader behavior with synthetic frames and a receive-only test
  socket; idle session release; failures for addressed/unconfigured interfaces.
- Detector/extractor/storage callback errors now fail a run instead of silently
  reporting successful clean analysis.
- Python wheel build and isolated installation; API, capture reader, dashboard
  and migration resources imported from the installed wheel.

## Evidence from this machine

The earlier unmodified-core audit had 971 main tests and six performance tests
pass. All 13 local labelled scenarios passed, and the benign scenario had no alerts.
The five-run synthetic benchmark measured 24,903 records/s mean and 53.5 ms mean
per-run P95 window-close-to-storage latency. This excludes parsing and browser
display. Offline PCAP parsing measured about 3,953 packets/s, a different unit.

After the approved legacy outbound-test migration, the complete local suite passed
without file exclusions: 986 passed, six skipped and six performance tests deselected
(169.46 seconds). The six performance tests passed separately (19.27 seconds).
Lint and diff checks passed. The strict verifier scanned 136 modules, found zero
forbidden capabilities, exercised 40 runtime paths, and recorded zero outbound
transport operations, eight expected refusals and no unexpected network attempts.

Fresh local evidence is under audit-output-20261209 (intentionally ignored by Git).
The two-minute synthetic site-profile soak processed 120,287 records with zero
pipeline errors and two successful state snapshots. RSS rose from 90.5 MB to
130.5 MB (132.6 MB peak); this short run cannot establish long-term memory stability.
It emitted 18 HOST_SCAN alerts despite no injected attacks. These are evidence of
noise requiring investigation, not successful attack detection. Do not confuse
this workload with the separate benign demo that produced no alerts.
Investigation found the no-failure wide-sweep rule firing on public service
sources that contacted about 60–66 of more than 150 destinations on one common
port. Requiring at least 80% of a source's contacted hosts to share the swept
port removed these alerts in an unpaced reproduction of 120,082 records (zero
alerts, zero errors). The labeled host-sweep scenarios still passed; the updated
full suite had 987 passes, six skips, and six performance tests passed separately.
This is synthetic evidence only. Real site false-positive and missed-detection
rates remain unmeasured.
The public CTU-13/CICIDS2017 rerun is in its public subdirectory; it does not prove
deployment accuracy or physical one-way isolation. Synthetic scores must not be
presented as performance on real traffic.

## Linux and CI evidence, 10 December 2026

On the user's Kali Linux VirtualBox VM, Docker Engine 28.5.2 and Compose 2.40.3
built and started commit `7ed35de`. The container reported healthy with connected
SQLite and account authentication. The administrator replayed the tracked synthetic
`data/samples/attack_portscan.pcap`; the dashboard showed a CRITICAL `PORT_SCAN`
alert (`US-01930E11`) with 200 attempted destination ports and related flow
evidence. After `docker compose restart api` and a healthy wait, the same alert ID
and details remained visible. This proves the first replay and persistence milestone
on that VM; it does not prove physical mirror capture or production traffic accuracy.

The same VM then switched to commit `565dafb` and started the capture Compose
override on an unaddressed `us-test0` virtual Ethernet interface. An initial
attempt failed because UID 0 lacked permission to reopen the normal user's log
file; `565dafb` corrected the volume permission boundary. The corrected override
reported healthy. The dashboard showed a new CRITICAL `PORT_SCAN` alert
(`US-B7ABB3B5`) from `live_capture` after 100 synthetic packets arrived from the
isolated peer. Its evidence recorded 100 attempts across 100 destination ports.
This is a virtual-interface end-to-end result, not physical mirror/TAP proof.
The user then switched back to the standard Compose mode; a dashboard screenshot
showed both the original PCAP alert and the live-capture alert still in the feed.
On commit `1f70c2f`, the normal Compose deployment rebuilt and reported healthy;
the temporary capture interfaces were removed. A live SQLite online backup passed
`PRAGMA integrity_check`, and an in-memory restore contained both alert IDs. The
database was then staged in the persistent state volume, copied to Kali at
`~/unishield-backups/unishield-test.db`, and the copied file passed its own
integrity check with the same two alerts. A first attempt to copy from `/tmp`
failed after the temporary file disappeared; the persistent-volume copy succeeded.
This verifies backup creation and content. On commit `f13c7e4`,
`scripts/verify_compose_restore.sh` started a separate Compose project from that
host backup. Its service became healthy and found both alerts; the original
`unishield-api` remained healthy. The temporary project was removed afterward.
This is a service-level restore check on Kali, not a disaster-recovery drill on
separate hardware.

[GitHub Actions run 48381605262](https://github.com/kvmohamed/UniShield/actions/runs/48381605262)
passed all six jobs on `7ed35de`: Linux and Windows tests, authenticated Compose
smoke with restart persistence, PostgreSQL checks, dependency audit/SBOM, and
systemd/nginx checks. The Linux job also passed the isolated-veth capture test and
strict passive verification. CI ran on GitHub's runner, not the Kali VM.
The follow-up [CI run 48389744553](https://github.com/kvmohamed/UniShield/actions/runs/48389744553)
passed all six jobs on `565dafb`; its Compose job switched existing volumes into
capture mode, opened the packet socket, and switched back to normal mode with
alert data intact.
[CI run 48392345798](https://github.com/kvmohamed/UniShield/actions/runs/48392345798)
reported success on `1f70c2f` after the host-scan refinement.
[CI run 48394702608](https://github.com/kvmohamed/UniShield/actions/runs/48394702608)
passed all six jobs on `f13c7e4`, including the isolated Compose restore check.
[CI run 48604924588](https://github.com/kvmohamed/UniShield/actions/runs/48604924588)
passed all six jobs on `0e0c673`, including Linux/Windows tests and the
authenticated Compose capture and restore checks.

## Kali synthetic soak and current development checks

The user's 30-minute Kali VM synthetic soak processed 1,802,704 records in
1,802 seconds (1,000.4 records/s) with zero pipeline errors and 362 closed
windows. Overall window P95 was 2,005 ms, worst interval P95 was 3,430 ms,
and maximum lag was 4.576 s. RSS rose from 127.1 to 406.3 MB; the reported
second-half slope was 355.66 MB/hour. State saved 28 times with no errors;
the final 33.5 MB snapshot took 2,584 ms. The app container remained healthy.
These results show throughput at this rate, but do not establish stable memory
over a longer deployment or on real traffic.

The run emitted 42 `C2_BEACONING` alerts, all downgraded to INFO by the asset
policy (40 monitoring, two update-server matches). No attacks were injected.
These are benign-alert volume evidence, not detections or an accuracy score.

In this change, a compact singleton pair-history representation
reduced RSS from 213.0 to 207.25 MB in a separate 150,000-record local profile.
That short run is not directly comparable with the Kali 30-minute soak.
The full local suite passed with 988 tests, six skipped and six performance
tests deselected. All six performance tests then passed separately. The passive
verifier scanned 136 modules and exercised 40 runtime paths with zero outbound
transport operations and eight expected refusals. The dashboard script passed
`node --check`; browser visual confirmation of the updated UI is still pending.

The repeat 30-minute Kali soak on `0e0c673` processed the same 1,802,704
records with zero errors and 42 benign INFO beacon alerts. RSS reached
405.5 MB (115.8 MB at the first sample), with a 338.72 MB/hour second-half
slope. Window P95 was 2,535 ms and maximum lag 5.641 s. The singleton-history
change was therefore insufficient. The roughly 90 MB RSS jump around minute
nine coincides with the online anomaly detector's 100-window fit; importing
scikit-learn in a fresh local process added about 99 MB. Continued growth after
that point still needs bounding.

Repeated beacon histories now use compact timestamp and flag arrays. In an
unpaced local 300,000-record run with the same seed and 228,877 retained
observations, final RSS fell from 147.6 to 111.4 MB. Both runs took roughly
60 seconds. This is a shorter diagnostic, not evidence that the 30-minute
Kali RSS curve has improved; repeat the Kali soak before closing that gate.
The packed-history local suite passed with 989 tests, six skipped and six
performance tests deselected; the six performance tests passed separately.
The passive verifier again recorded zero outbound transport operations.

On `273184f`, the third 30-minute Kali VM soak processed the same 1,802,704
records with zero errors. Final RSS was 290.7 MB, down 114.8 MB (28%) from
`0e0c673`. Second-half RSS slope fell from 338.72 to 160.51 MB/hour; memory
still rose 38.8 MB during that half, so long-run stability remains unproven.
Window P95 improved from 2,535 to 1,907 ms, maximum lag from 5.641 to
3.219 s, and final snapshot time from 2,596.5 to 1,296.3 ms. The run held
41,932 beacon pairs and 1,130,382 observations at the end. It emitted the
same 42 benign INFO beacon alerts and had no injected attacks. This is
repeatable synthetic performance evidence, not a real-traffic accuracy score.

On the Kali dashboard, the user ran `ddos_syn` after updating to the expanded
smoke-check version. The Overview screenshot showed a completed 6,060-record
run, one HIGH `SYN_FLOOD` alert, zero dropped records, and a healthy API.
The Alert details screenshot then showed 5,747 distinct sources, 6,000
incomplete requests in 10 seconds, 3,057 observed peak incomplete requests/s
against a 1,000/s threshold, a 100% incomplete share against an 80% threshold,
spoofed-source caveat, benign possibilities and analyst verdict controls.
This confirms the DDoS explanation is visible in the running UI; the remaining
scenarios still need a manual visual check.
The dashboard version used for that run inherited the API's former
`clear=true` default. Its one-alert total after previously showing two alerts
revealed that starting a demo had deleted earlier stored alerts. A screenshot
after the first backup merge showed both earlier PORT_SCAN alerts and the newer
SYN_FLOOD alert together. The user then deliberately used Clear alerts; the
three source alerts remained in two backups, but the second merge result was
not recorded here. The current live alert count therefore needs a fresh check.

Commit `af4057d` requires an interactive administrator session and that
administrator's password to clear alerts. It rejects admin service tokens and
legacy `clear=true` on replay and live-start endpoints. The user updated Kali
and reported that a wrong password did not remove alerts. Local in-memory API
checks covered role, token, CSRF, password, deletion and the old clear paths.

The current dashboard changes add an operations summary, four core detector
counts, visible service/analysis errors, idle data refresh, resettable alert
filters and selected-row cleanup. A local browser session confirmed the layout,
filter/reset flow, alert details and a synthetic scan demo. This is a local UI
check; the updated dashboard still needs a Kali visual review.
The current local regression suite passed with 989 tests, six skipped and six
performance tests deselected. Dashboard JavaScript syntax, security checks and
Ruff F/E9 checks passed. The `1b96c83` main-branch CI run passed, including
Windows/Linux tests, Compose smoke, virtual capture, PostgreSQL, and audit jobs.
The dashboard contrast refinement was also checked in a local browser session.

The release-candidate workflow now stages the Compose mounts and deployment
scripts alongside the image archive, then starts the staged bundle and runs its
smoke check. The first workflow-dispatch run on `844d024` passed and uploaded a
release-candidate artifact.

On `bbbfe41`, the [main CI run](https://github.com/kvmohamed/UniShield/actions/runs/48998488906)
passed all six jobs. The Ubuntu deploy-files job validated the downloadable
desktop entry, resolved its path from a directory containing spaces and checked
the launcher branches. The authenticated Compose job created a scheduled SQLite
backup, copied it to the runner and restored it in a separate Compose project.
The [release-candidate run](https://github.com/kvmohamed/UniShield/actions/runs/48998519764)
passed its staged deployment, backup restore and packaging checks. It uploaded
both `unishield-release-candidate` and the executable-permission-preserving
`unishield-kali-bundle` tar artifact. A local browser check displayed the new
Getting started guide and live service/storage/account/backup status in a
development open-mode preview. Neither the downloadable desktop click nor the
new scheduled backup has yet been exercised on the user's Kali VM.

## Release gates still open

1. Install the downloadable Kali bundle on a clean VM and check first-run
   package setup, administrator creation, shortcut launch, scheduled backup and
   isolated restore. Check the refreshed dashboard's four detector scenarios
   and key analyst/admin flows on Kali.
2. Test a real mirror/TAP on the intended host. Virtual capture and switching
   back to normal mode are proven on Kali; physical NIC behavior remains untested.
3. Run a longer soak on deployment hardware to find whether RSS levels off
   once beacon histories reach their two-hour horizon. Investigate the
   remaining RSS slope and INFO beacon-alert volume.
   Kali backup creation, copied-file verification and an isolated Compose
   service restore passed.
4. Verify operating thresholds and loss counters using authorized site traffic.
   The synthetic host-scan noise was reproduced and fixed locally, but real-traffic
   false positives and missed detections still need measurement.

## Reproducible commands

    python -m pytest -q
    python -m pytest tests/performance -q -m performance
    python scripts/verify_passive_mode.py
    python scripts/soak_test.py --duration 30m --rate 1000
    docker compose config --quiet
    docker compose up --build -d --wait
    python scripts/smoke_deployment.py --exercise-demo

Use the smoke script only with a loopback test deployment and an administrator
token in UNISHIELD_ADMIN_API_KEY. It adds synthetic runs without clearing alerts.
For direct capture use the override and prerequisites in installation.md.

## Versioned candidates

Keep pyproject.toml, unishield.__version__ and the default configuration version
consistent. Update the changelog for each candidate. The release-candidate workflow
checks a v-prefixed tag against package metadata, runs tests/passive verification,
builds wheel/source and container archives, and attaches checksums as workflow
artifacts. It does not publish a package or push a registry image automatically.
Only tag a release after all applicable gates above pass. Keep the previous image,
config and database backup for rollback; schema rollback is not implied by an image rollback.

## Extension boundary

The core remains MIT. Reader, extractor, detector and API/storage interfaces can
support future separately packaged components without placing optional business
features in the packet-processing loop. No commercial licence or ownership policy
has been introduced. Passive behavior remains a core invariant, not a paid switch.

## Platform references

- [Linux packet sockets and CAP_NET_RAW](https://man7.org/linux/man-pages/man7/packet.7.html)
- [Docker host networking](https://docs.docker.com/engine/network/drivers/host/)

AF_PACKET is a Linux receive/send primitive; UniShield exposes only reception.
Hardware/OS isolation is required to enforce a physical one-way boundary.
