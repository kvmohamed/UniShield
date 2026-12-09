"""Opt-in real AF_PACKET check on an isolated CI veth pair, never a production NIC."""
import os
import socket
import sys
import threading
import time

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or os.getenv("UNISHIELD_TEST_VETH") != "1",
    reason="requires isolated us-test0/us-peer0 veth pair and CAP_NET_RAW on Linux",
)


def test_real_receive_only_interface_to_alert():
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from unishield.ingest.capture import InterfaceCaptureReader
    from unishield.processing.pipeline import Pipeline

    reader = InterfaceCaptureReader("us-test0", tick_interval=0.1)
    reader.open()  # also rejects addressed interfaces
    pipeline = Pipeline()
    results = []
    thread = threading.Thread(target=lambda: results.append(pipeline.run(reader)), daemon=True)
    thread.start()
    try:
        # Test producer only: the paired veth has no IP address or external peer.
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as producer:
            producer.bind(("us-peer0", 0))
            for port in range(1, 101):
                frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(
                    src="198.51.100.66", dst="192.168.1.20")/TCP(sport=50000, dport=port, flags="S")
                producer.send(bytes(frame))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and not pipeline.get_metrics().total_alerts_generated:
            time.sleep(.1)
        assert pipeline.get_metrics().total_alerts_generated > 0, "idle ticks did not close scan window"
    finally:
        reader.stop()
        thread.join(5)
    assert not thread.is_alive()
    assert results and results[0].errors == 0
    assert any(a.threat_class.value == "PORT_SCAN" and a.source_type.value == "live_capture"
               for a in results[0].alerts)
