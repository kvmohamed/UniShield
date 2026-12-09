"""Verify strict passive operation with a static scan and runtime tripwire.

Outbound transport/DNS entry points must reject before network I/O. Capture and
flow-export readers receive only; local exports remain available."""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from unishield.evaluation.passive import CAPTURE_MODULE, RECEIVE_ONLY_MODULE, render_markdown, verify


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--static-only", action="store_true")
    parser.add_argument("--out", type=Path, default=Path("reports"))
    args = parser.parse_args()

    report = verify(run_runtime=not args.static_only)
    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "passive_mode_verification.json").write_text(
        json.dumps(dict(report.to_dict(), generated_at=generated), indent=2), encoding="utf-8")
    (args.out / "passive_mode_verification.md").write_text(render_markdown(report, generated), encoding="utf-8")

    receive_only = sum(1 for f in report.scoped_allowances if f.file in (RECEIVE_ONLY_MODULE, CAPTURE_MODULE))
    print(f"Static scan: {report.files_scanned} modules, {len(report.static_findings)} findings, "
          f"{len(report.scoped_allowances) - receive_only} scoped allowances in the outbound transport, "
          f"{receive_only} in receive-only readers")
    for f in report.static_findings:
        print(f"  {f.file}:{f.line} {f.kind} {f.name}")
    print(f"Runtime: {len(report.runtime_exercised)} paths exercised, "
          f"{len(report.runtime_outbound)} outbound transport operations, "
          f"{len(report.runtime_refusals)} expected refusals, {len(report.runtime_attempts)} unexpected attempts")
    for r in report.runtime_refusals:
        print(f"  refused as required: {r}")
    for a in report.runtime_attempts:
        print(f"  {a}")
    print("PASSED" if report.passed else "FAILED")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
