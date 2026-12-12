# User and administrator guide

## Analyse traffic

Sign in, select a file under the mounted data directory, and click Analyse file.
Watch the run until completed. A failed run is not evidence of clean traffic.
Select an alert in Alerts & timeline for its flow ID, evidence, detector, source
type and timestamps. Suggested responses are advice only; nothing is executed.
New demos, file replays and live inputs keep stored alerts. `clear=true` on
replay or live-start requests is rejected. Only a signed-in administrator can
use Clear alerts, and the dialog requires that administrator's password again
before deleting all stored
alerts. API tokens cannot clear alerts. Keep a database backup before clearing
data you may need later.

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

Check `/health`, Operations and `docker compose logs --tail=200 api`.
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

The standard Compose deployment now creates an online SQLite backup on service
startup and then roughly every 24 hours while the API runs. It checks SQLite
integrity and restores each copy to a temporary local database before publishing
it. The newest 14 copies are kept in the separate `unishield-backups` named volume.
`/health` reports backup
failures as degraded. Set `UNISHIELD_BACKUP_ENABLED=false` when using PostgreSQL
or another backup process; change the interval and count through
`UNISHIELD_BACKUP_INTERVAL_HOURS` and `UNISHIELD_BACKUP_KEEP`.

To copy the newest scheduled backup to the Kali host and test a separate
Compose service restore, run from the repository root:

```bash
bash scripts/verify_latest_backup.sh
```

The protected host copy remains under `~/unishield-backups`. Keep another copy
away from the same machine to survive disk or VM loss. Automatic copies inside
Docker volumes alone do not provide disaster recovery.

For a running Compose installation, make a consistent SQLite backup through the
online backup API, then copy it to the host. The staging file belongs in the
persistent state volume: `/tmp` is a tmpfs and disappears if Compose recreates
the container. Run from the repository root:

```bash
sudo docker compose exec -T api python - <<'PY'
import sqlite3
source = sqlite3.connect('/app/state/unishield.db')
destination = sqlite3.connect('/app/state/unishield-backup.db')
source.backup(destination)
source.close()
assert destination.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
destination.close()
PY
mkdir -p ~/unishield-backups
sudo docker cp unishield-api:/app/state/unishield-backup.db ~/unishield-backups/unishield.db
sudo chmod 600 ~/unishield-backups/unishield.db
sudo python3 -c "import sqlite3,sys; db=sqlite3.connect(sys.argv[1]); assert db.execute('PRAGMA integrity_check').fetchone()[0]=='ok'; db.close()" "$HOME/unishield-backups/unishield.db"
sudo docker compose exec -T api rm /app/state/unishield-backup.db
```

Keep a protected copy away from the host. Test a full restore in a separate
installation before relying on the backup for recovery.
For a disposable local restore check, the repository includes:

```bash
sudo bash scripts/verify_compose_restore.sh "$HOME/unishield-backups/unishield.db"
```

This starts a separate Compose project on host loopback port 18000, checks its
database health and alert count, then removes that test project's containers and
volumes. It does not alter the normal deployment or the source backup file.

### Recover alerts deleted by an old demo/replay

Releases before the replay-preservation fix cleared stored alerts when starting
a demo or file replay. If you have a verified SQLite backup, use the recovery
script to merge its missing alerts into the live database. The script copies
the live database before writing; it does not replace current alerts or accounts.
From the repository root on Kali, first update and stage the protected backup:

```bash
git pull --ff-only
sudo docker compose up -d --build --wait
sudo cat "$HOME/unishield-backups/unishield-test.db" | sudo docker compose exec -T api sh -c 'umask 077; cat > /app/state/recovery-source.db'
```

Preview the two expected backup alert IDs. The result should list both IDs
under `missing_ids`, and the live count should include the newer alert:

```bash
sudo docker compose run --rm --no-deps -v "$PWD/scripts:/app/scripts:ro" api \
  python scripts/merge_alert_backup.py \
  --source /app/state/recovery-source.db --target /app/state/unishield.db \
  --expect-id US-01930E11 --expect-id US-B7ABB3B5
```

After reviewing the preview, apply with a new safety-backup filename. This
inserts only missing alert IDs, plus their available run and feedback records:

```bash
sudo docker compose run --rm --no-deps -v "$PWD/scripts:/app/scripts:ro" api \
  python scripts/merge_alert_backup.py \
  --source /app/state/recovery-source.db --target /app/state/unishield.db \
  --expect-id US-01930E11 --expect-id US-B7ABB3B5 \
  --apply --safety-backup /app/state/pre-alert-recovery.db
```

Refresh Alerts & timeline and confirm all expected rows. Keep the safety copy
until you have checked the dashboard. A source backup with other IDs, different
schema, corruption, or suppressed alerts is rejected for manual review.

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
