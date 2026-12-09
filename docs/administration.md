# User and administrator guide

## Analyse traffic

Sign in, select a file under the mounted data directory, and click Analyse file.
Watch the run until completed. A failed run is not evidence of clean traffic.
Select an alert in Alerts & timeline for its flow ID, evidence, detector, source
type and timestamps. Suggested responses are advice only; nothing is executed.

For live monitoring start NetFlow/IPFIX, Zeek following, or the configured Linux
interface. One analysis runs at a time. Stop before changing sources. Restarting
does not silently start capture; an administrator starts monitoring deliberately.

## Accounts and access

Use named viewer, analyst and administrator accounts. Viewers read results;
analysts review alerts; administrators start analyses and manage accounts.
Passwords use Argon2id, sessions expire, and cookie-authenticated writes require
CSRF tokens. There are no default credentials. Use HTTPS for remote analysts.

```bash
docker compose exec api unishield-admin user create analyst-name --role analyst
```

Use `unishield-admin token --help` for scoped service tokens. Keep tokens, passwords
and session cookies out of Git and reports. Environment administrator tokens are
for controlled automation, not shared human logins.

## Health and operational failure

Check `/health`, Architecture status and `docker compose logs --tail=200 api`.
Storage failure is unhealthy; failed/interrupted analysis, missing required model
or missing administrator is degraded. Detector/extractor and storage callback
failures fail the run rather than silently returning successful clean results.

Watch malformed/lost input and dropped-record counters. Receive-only is not
lossless. Flow-export timeouts, session timeouts, windows, allowed lateness and
evidence accumulation all contribute to alert delay.

## Backups and upgrades

SQLite, exports and logs use separate named volumes. Restart and ordinary Compose
down preserve them. Stop the service before copying the entire database volume
with your backup tool. Protect backups: they contain network metadata and accounts.
Test restore in a separate installation, never over a running database.

Before upgrading, retain the previous image, configuration and database backup.
Review schema changes, install the new image, check health, sign in, and replay a
small known capture. Migrations run automatically by default. An older image alone
does not reverse a schema migration; rollback may require its matching backup.

## Passive boundary and configuration

Outbound email/webhook/syslog and transport DNS are permanently disabled. Remove
enabled outputs from old configs before startup. Local JSONL/CEF/STIX exports
remain available. External analyst tools can consume files; UniShield initiates
no delivery. The API replies to analysts; the collector only receives input.
Optional remote PostgreSQL makes database connections and is outside the strict
transport verifier. Use SQLite for a fully local store.

Set monitored networks accurately and restrict exporters. Validate the four MVP
detectors on authorized traffic. Retained state can preserve beacon histories and
baselines; do not mix unrelated datasets in the same live state.

## Timing and uncertainty

Record-processing latency excludes session/window waits. Storage latency is
window-close to the stored-alert timestamp. Browser timing samples newly displayed
alerts while the page is visible and includes polling and a paint opportunity;
it retains at most 1,000 samples and assumes synchronized clocks. Historical alerts
and hidden tabs are excluded. This is not a guarantee for every alert under load.

Missing reverse traffic does not establish connection failure. Beaconing and
exfiltration have legitimate lookalikes. Encrypted-session behavior is metadata
only. Rule confidence is a score, not a calibrated probability. Review evidence
and record analyst verdicts.
