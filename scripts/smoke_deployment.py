"""Check a loopback deployment; optionally add synthetic test runs without deleting alerts."""
import argparse
import ipaddress
import json
import os
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--exercise-demo", action="store_true", help="Add benign and four MVP detector runs; does not clear existing alerts")
    args = parser.parse_args()
    address = urlsplit(args.url)
    if address.scheme != "http" or address.username or address.password or not ipaddress.ip_address(address.hostname).is_loopback:
        parser.error("use an http loopback IP URL, with no embedded credentials")
    token = os.environ.get("UNISHIELD_ADMIN_API_KEY")
    if not token:
        parser.error("set UNISHIELD_ADMIN_API_KEY to an administrator token; it will not be printed")
    opener = build_opener(ProxyHandler({}))

    def call(path, method="GET", auth=True):
        req = Request(args.url.rstrip("/") + path, method=method,
                      headers={"X-API-Key": token} if auth else {})
        with opener.open(req, timeout=60) as response:
            raw = response.read()
            return json.loads(raw) if "json" in response.headers.get("Content-Type", "") else raw

    health = call("/health", auth=False)
    assert health["status"] == "healthy", health
    try:
        call("/alerts", auth=False)
    except HTTPError as exc:
        assert exc.code in (401, 403), exc.code
    else:
        raise AssertionError("unauthenticated alert access was allowed")
    assert b"UniShield" in call("/dashboard", auth=False)
    report = {"health": health["status"], "authentication": "enforced", "dashboard": "served", "runs": []}
    if args.exercise_demo:
        for scenario, expected in [
            ("benign_hard", None),
            ("ddos_syn", "SYN_FLOOD"),
            ("port_scan", "PORT_SCAN"),
            ("beacon_30s", "C2_BEACONING"),
            ("exfil_episodes", "DATA_EXFILTRATION"),
        ]:
            run = call("/replay/demo?" + urlencode(dict(scenario=scenario, wait="true", clear="false")), "POST")
            assert run["status"] == "completed", run
            alerts = call("/alerts?" + urlencode(dict(limit=1000, run_id=run["run_id"])))
            classes = sorted({a["threat_class"] for a in alerts})
            if expected:
                assert expected in classes, (scenario, classes)
            else:
                assert not classes, (scenario, classes)
            report["runs"].append({"scenario": scenario, "classes": classes, "run_id": run["run_id"]})
        report["metrics"] = call("/metrics")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
