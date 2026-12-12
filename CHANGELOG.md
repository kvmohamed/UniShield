# Changelog

## Unreleased

- Permanently reject outbound email, webhook, syslog and transport DNS; preserve
  local file exports. Enabled legacy network configurations now fail startup.
- Add opt-in Linux receive-only mirror-interface input, admin-only start endpoint,
  idle session/window advancement, source provenance and dashboard control.
- Fail analysis on detector/extractor/storage delivery errors.
- Separate record processing, alert storage and browser display timings.
- Add Compose capture override, production authentication settings, bounded
  Docker logs, deployment smoke script and CI/release candidate workflows.
- Add Linux installation, administration and explicit release-readiness guidance.
- Reduce false host-scan alerts from successful connections spread across many
  ports; no-failure sweeps must concentrate at least 80% of contacted hosts on
  one port. Labeled host-sweep detection remains covered by tests.
- Reduce memory used by one-off beacon pairs by allocating a history deque only
  when a pair repeats. Keep the existing snapshot format and restore behavior.
- Pack repeated beacon timestamps and TLS flags in compact arrays while
  preserving per-pair limits, alert behavior and the JSON snapshot format.
- Align dashboard, API architecture and operations docs with local-only output;
  show integer chart ticks when alert or flow counts are small.
- Extend the authenticated Compose smoke check to benign traffic and all four
  MVP detector scenarios, querying alerts by the run that produced them.
- Give the interface-capture control the same styling as the other dashboard
  actions after visual review on Kali.
- Describe SYN-flood rates against configured thresholds instead of implying
  a learned normal rate in the alert explanation.
- Preserve stored alerts when starting demos, file replays or live inputs;
  reject legacy `clear=true`. Clearing alerts now requires an interactive administrator
  session, that administrator's password again, and CSRF protection.
- Improve the dashboard with a system activity summary, core detector counts,
  visible service and analysis errors, idle refresh and resettable alert filters.
- Improve dashboard button/error contrast and show intentionally disabled
  operations with neutral status dots.
- Stage a complete Compose release bundle and smoke-test the staged image and
  files before uploading the release candidate artifact.
- Add a Kali desktop launcher that checks Docker, bootstraps the first admin,
  starts and health-checks Compose, then opens the dashboard.
- Install missing Docker Engine and Compose packages from Kali's repository on
  first launch, while preserving existing installation and data on later runs.
- Add a downloadable Kali desktop installer entry, a Getting started dashboard
  guide, and scheduled local SQLite backups with integrity and restore checks.
- Pin the Compose project name so replacing a checkout with an extracted bundle
  keeps the same alert, export, log and backup volumes.

The current local suite passed with 989 tests and six skipped; all six
performance tests passed separately. Kali Compose replay, virtual capture and
isolated restore have been exercised. The 30-minute synthetic soak processed
1,802,704 records with zero errors but rising RSS and 42 benign INFO alerts.
The repeat 30-minute Kali soak on `0e0c673` still ended at 405.5 MB RSS; the
one-off history change was insufficient. The packed-history version on
`273184f` reduced final RSS to 290.7 MB in the same Kali run, though it was
still rising. Physical-interface execution, longer memory
validation, current-change CI and real-traffic evaluation remain open.
The core licence remains MIT. This is not a published release.
