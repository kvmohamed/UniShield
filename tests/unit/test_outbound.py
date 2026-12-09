from __future__ import annotations


import re


from datetime import datetime, timedelta, timezone


from pathlib import Path

import pytest


from unishield.config import UnishieldConfig


from unishield.export.notify import Throttle, notification_view

from unishield.export.policy import DestinationPolicy, DestinationRefused

from unishield.export.service import OutputService

from unishield.export.syslog import format_message, octet_frame

from unishield.schemas.alert import Alert, Severity, ThreatClass

HOME = ["10.20.0.0/16", "fd20::/48"]

T0 = datetime(2026, 10, 22, 10, 0, tzinfo=timezone.utc)

TLS_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "tls"

RFC5424 = re.compile(rb"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (\[.*?[^\\]\]|-) (.*)$", re.S)


def alert(
    cls=ThreatClass.PORT_SCAN,
    severity=Severity.HIGH,
    src="198.51.100.66",
    dst="10.20.1.5",
    sec=0,
    evidence=None,
):
    end = T0 + timedelta(seconds=sec + 10)
    return Alert(
        window_start=end - timedelta(seconds=10),
        window_end=end,
        timestamp=end,
        source_ip=src,
        destination_ip=dst,
        threat_class=cls,
        severity=severity,
        confidence=0.9,
        detector_name="scan_detector",
        mitre_techniques=["T1046"],
        evidence=evidence or {"summary": "vertical scan", "secret_detail": "10.20.1.99"},
    )


class TestPolicy:
    def policy(self, allowed=("192.0.2.0/24", "siem.analyst.example", "127.0.0.1")):
        return DestinationPolicy(allowed, HOME)

    def test_home_network_destinations_are_refused_first(self):
        with pytest.raises(DestinationRefused, match="inside the monitored network"):
            self.policy().check_host("10.20.4.4")
        with pytest.raises(DestinationRefused, match="inside the monitored network"):
            self.policy().check_host("::ffff:10.20.4.4")  # IPv4-mapped form
        with pytest.raises(DestinationRefused, match="inside the monitored network"):
            self.policy().check_host("fd20::9")

    def test_only_allow_listed_addresses_and_listed_names(self):
        p = self.policy()
        p.check_host("192.0.2.10")
        p.check_host("SIEM.analyst.example.")
        with pytest.raises(DestinationRefused, match="not in outbound.allowed_destinations"):
            p.check_host("198.51.100.1")
        with pytest.raises(DestinationRefused, match="listed by name"):
            p.check_host("other.analyst.example")
        with pytest.raises(DestinationRefused, match="unicast"):
            DestinationPolicy(["192.0.2.0/24"], HOME).check_host("0.0.0.0")

    def test_names_resolving_into_the_monitored_network_are_refused(self):
        p = self.policy()
        p.check_address("siem.analyst.example", "198.18.5.5")
        assert p.permits_address("198.18.5.5")  # remembered for the tripwire
        with pytest.raises(DestinationRefused, match="inside the monitored network"):
            p.check_address("siem.analyst.example", "10.20.0.7")
        assert not p.permits_address("10.20.0.7") and not p.permits_address("203.0.113.1")
        assert p.permits_name("siem.analyst.example") and not p.permits_name("example.org")

    def test_allow_list_must_not_overlap_the_monitored_network(self):
        with pytest.raises(ValueError, match="overlaps the monitored network"):
            DestinationPolicy(["10.0.0.0/8"], HOME)
        with pytest.raises(ValueError, match="not an address, network or host name"):
            DestinationPolicy(["bad host!"], HOME)
        with pytest.raises(DestinationRefused, match="home_networks"):
            DestinationPolicy(["192.0.2.1"], []).check_host("192.0.2.1")


class TestSyslogFormat:
    def test_rfc5424_header_structured_data_and_escaping(self):
        msg = format_message(
            severity=Severity.HIGH,
            facility=20,
            timestamp=T0,
            hostname="sensor 1",
            app_name="unishield",
            procid=42,
            msgid="PORT_SCAN",
            sd_id="unishield@32473",
            params={"alertId": "US-1", "note": 'a"b]c\\d', "empty": None},
            msg="CEF:0|x",
        )
        m = RFC5424.match(msg)
        assert m and int(m.group(1)) == 20 * 8 + 3  # local4.err
        assert m.group(2) == b"2026-10-22T10:00:00.000Z" and m.group(3) == b"sensor1"
        assert m.group(7) == b'[unishield@32473 alertId="US-1" note="a\\"b\\]c\\\\d"]'
        assert m.group(8) == b"CEF:0|x"

    def test_non_ascii_message_gets_a_bom_and_truncation_keeps_utf8_valid(self):
        msg = format_message(
            severity=Severity.LOW,
            facility=16,
            timestamp=T0,
            hostname="h",
            app_name="a",
            procid=1,
            msgid="M",
            sd_id="x@1",
            params={},
            msg="é" * 100,
            max_bytes=80,
        )
        assert len(msg) <= 80 and b"\xef\xbb\xbf" in msg
        msg.decode("utf-8")
        assert octet_frame(b"abc") == b"3 abc"


class TestNotifications:
    def test_view_has_only_configured_fields_and_redacts(self):
        a = alert(
            evidence={
                "summary": "vertical scan",
                "intel_matches": [{"source": "feodo"}],
                "x": "10.20.1.99",
            }
        )
        view = notification_view(
            a, ("alert_id", "severity", "source_ip", "summary", "intel_sources"), True
        )
        assert view == {
            "alert_id": a.alert_id,
            "severity": "HIGH",
            "source_ip": "redacted",
            "summary": "vertical scan",
            "intel_sources": ["feodo"],
        }

    def test_throttle_first_alert_immediate_burst_digested_hourly_cap(self):
        now = [0.0]
        t = Throttle(min_interval_sec=60, max_per_hour=3, digest_max_alerts=2, clock=lambda: now[0])
        t.offer({"severity": "HIGH"})
        assert t.due() and t.take()[1] == 1
        for s in ("MEDIUM", "CRITICAL", "HIGH"):
            t.offer({"severity": s})
        assert not t.due()
        now[0] = 61
        views, total, counts, _ = t.take() if t.due() else (None, 0, {}, {})
        assert total == 3 and [v["severity"] for v in views] == [
            "HIGH",
            "CRITICAL",
        ]  # most severe kept
        assert counts == {"MEDIUM": 1, "CRITICAL": 1, "HIGH": 1}
        now[0] = 130
        t.offer({"severity": "HIGH"})
        assert t.due() and t.take()
        now[0] = 200
        t.offer({"severity": "HIGH"})
        assert not t.due()  # 3 messages this hour
        now[0] = 3601
        assert t.due()


class TestService:
    def test_full_queue_drops_instead_of_blocking(self, tmp_path):
        cfg = UnishieldConfig(
            export={"continuous": True, "directory": str(tmp_path)}, outbound={"queue_size": 10}
        )
        service = OutputService(cfg)  # worker not started
        for i in range(15):
            service.submit(alert(sec=i))
        assert service.dropped == 5 and service.status()["queue"]["size"] == 10
