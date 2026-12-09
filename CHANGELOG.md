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

The approved outbound-test migration passed the full local suite (986 passed,
six skipped); six performance tests passed separately. Known gates: Linux/Docker
and physical-interface execution, CI results, deployment-host backup/restore and
longer soak validation.
The core licence remains MIT. This is not a published release.
