"""Receive-only interface contract and idle-window behavior (no real NIC used)."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import socket

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether

from unishield.ingest import capture
from unishield.ingest.base import ClockTick
from unishield.processing.pipeline import Pipeline
from unishield.processing.sessionizer import Sessionizer
from unishield.schemas.flow import InputSource, NormalisedFlow, ProtocolType


class ReceiveOnlySocket:
    def __init__(self, frames=()):
        self.frames = iter(frames)
        self.closed = False
        self.reader = None

    def setsockopt(self, *args): pass
    def settimeout(self, value): pass
    def bind(self, address): self.address = address
    def close(self): self.closed = True

    def recvfrom(self, size):
        try:
            return next(self.frames)
        except StopIteration:
            self.reader.stop()
            raise socket.timeout()


@pytest.fixture
def linux_mirror(monkeypatch):
    monkeypatch.setattr(capture.sys, "platform", "linux")
    monkeypatch.setattr(socket, "AF_PACKET", 17, raising=False)
    monkeypatch.setattr(socket, "if_nametoindex", lambda name: 3)
    monkeypatch.setattr(capture.psutil, "net_if_addrs", lambda: {"mirror0": []})
    def no_dns(*args, **kwargs):
        raise AssertionError("capture must not resolve names")
    monkeypatch.setattr(socket, "getaddrinfo", no_dns)


def test_capture_feeds_full_pipeline_without_send_methods(linux_mirror):
    frames = [(bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src="198.51.100.66", dst="192.168.1.20")/
                      TCP(sport=50000, dport=p, flags="S")), ("mirror0", 0, 0)) for p in range(1, 201)]
    sock = ReceiveOnlySocket(frames)
    reader = capture.InterfaceCaptureReader("mirror0", socket_factory=lambda *a: sock)
    sock.reader = reader
    result = Pipeline().run(reader)
    assert result.errors == 0 and reader.records_read == 200 and sock.closed
    scan = [a for a in result.alerts if a.threat_class.value == "PORT_SCAN"]
    assert scan and scan[0].source_type.value == "live_capture"


def test_capture_skips_local_outgoing_frames_and_stops_while_idle(linux_mirror):
    raw = bytes(Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src="192.0.2.1", dst="192.0.2.2")/TCP())
    sock = ReceiveOnlySocket([(raw, ("mirror0", 0, 4))])
    reader = capture.InterfaceCaptureReader("mirror0", socket_factory=lambda *a: sock)
    sock.reader = reader
    output = list(reader.read())
    assert reader.skipped == 1 and reader.records_read == 0 and sock.closed
    assert isinstance(output[-1], ClockTick)


def test_capture_refuses_addressed_interface_before_open(linux_mirror, monkeypatch):
    monkeypatch.setattr(capture.psutil, "net_if_addrs", lambda: {
        "mirror0": [SimpleNamespace(family=socket.AF_INET)]})
    def forbidden(*args): raise AssertionError("socket must not be opened")
    with pytest.raises(ValueError, match="no IPv4/IPv6"):
        capture.InterfaceCaptureReader("mirror0", socket_factory=forbidden).open()


def test_sessionizer_releases_idle_sessions_before_advancing_watermark():
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    packet = NormalisedFlow(timestamp=t, source_ip="192.0.2.1", destination_ip="192.0.2.2",
                            protocol=ProtocolType.TCP, source_port=50000, destination_port=80,
                            packet_count=1, byte_count=60, tcp_flags="SYN", source_type=InputSource.LIVE_CAPTURE)
    sessionizer = Sessionizer()
    output = list(sessionizer.process([packet, ClockTick(t+timedelta(seconds=60))]))
    assert len(output) == 2 and isinstance(output[-1], ClockTick)
    assert output[0].timestamp <= output[-1].event_time
    assert sessionizer.active_flows == 0


def test_capture_api_is_disabled_until_configured(api_client):
    client, _ = api_client
    response = client.post("/live/capture/start")
    assert response.status_code == 409 and "disabled" in response.json()["detail"]


def test_failed_detector_marks_run_failed():
    from unishield.data.sample_generator import SimulatedReader, build_scenario
    class BrokenDetector:
        name = "broken"
        def detect(self, *args): raise RuntimeError("model unavailable")
    result = Pipeline(detectors=[BrokenDetector()]).run(SimulatedReader(build_scenario("port_scan", 1).flows))
    assert result.errors == 1


def test_failed_storage_does_not_report_a_successful_run():
    from unishield.data.sample_generator import SimulatedReader, build_scenario
    def disk_full(alert): raise OSError("disk full")
    result = Pipeline(alert_callback=disk_full).run(SimulatedReader(build_scenario("port_scan", 1).flows))
    assert result.errors == 1
