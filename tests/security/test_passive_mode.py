"""
Passive-mode verification: outbound transports are permanently rejected.
Only receive-only readers have scoped socket-import allowances; the runtime
tripwire checks that analysis and rejected delivery never attempt network access.
"""

from __future__ import annotations

import socket

import pytest

from unishield.evaluation.passive import (
    OUTBOUND_MODULE,
    RECEIVE_ONLY_MODULE,
    _PolicyBypass,
    _Tripwire,
    runtime_check_detailed,
    sample_intel,
    scan_with_allowances,
    static_scan,
)
from unishield.export import transport
from unishield.export.policy import DestinationRefused

pytestmark = pytest.mark.security

BAD_MODULE = """
import subprocess
import requests
from scapy.all import send, sniff
from scapy.layers.inet import IP
import socket

def probe(host):
    s = socket.socket()
    s.connect((host, 22))
    send(IP(dst=host))
    subprocess.Popen(["ping", host])
"""


def test_static_scan_detects_active_capabilities(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    (pkg / "bad.py").write_text(BAD_MODULE, encoding="utf-8")
    findings, files = static_scan(pkg)
    names = {f.name for f in findings}
    assert files == 1
    assert {
        "subprocess",
        "requests",
        "scapy.all.send",
        "scapy.all.sniff",
        "s.connect",
        "send",
        "subprocess.Popen",
    } <= names


def test_unishield_source_has_no_active_capabilities():
    findings, files = static_scan()
    assert files > 50
    assert findings == [], findings


def test_only_receive_only_readers_have_scoped_allowances():
    from unishield.evaluation.passive import CAPTURE_MODULE

    findings, allowances, _ = scan_with_allowances()
    assert findings == []
    assert {a.file for a in allowances} == {RECEIVE_ONLY_MODULE, CAPTURE_MODULE}


COLLECTOR_LIKE = """
import socket

def listen(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", port))
    data, addr = sock.recvfrom(65535)
    sock.sendto(b"ack", addr)
    sock.connect(addr)
"""


def test_receive_only_allowance_covers_the_import_and_nothing_it_could_send_with(tmp_path):
    pkg = tmp_path / "unishield"
    (pkg / "ingest").mkdir(parents=True)
    (pkg / "ingest" / "collector.py").write_text(COLLECTOR_LIKE, encoding="utf-8")
    findings, allowances, _ = scan_with_allowances(pkg)
    assert {f.name for f in findings} == {
        "sock.sendto",
        "sock.connect",
    }  # a reply or a connect is a finding
    assert [a.name for a in allowances] == ["socket"]


TRANSPORT_LIKE = """
import socket
import subprocess
import urllib.request

def deliver(host):
    socket.create_connection((host, 514))
    subprocess.Popen(["ping", host])
    urllib.request.urlopen("http://" + host)
"""


def test_allowance_is_limited_to_that_file_and_those_names(tmp_path):
    pkg = tmp_path / "unishield"
    (pkg / "export").mkdir(parents=True)
    (pkg / "export" / "transport.py").write_text(TRANSPORT_LIKE, encoding="utf-8")
    (pkg / "export" / "syslog.py").write_text(TRANSPORT_LIKE, encoding="utf-8")
    findings, allowances, _ = scan_with_allowances(pkg)
    in_transport = {f.name for f in findings if f.file == OUTBOUND_MODULE}
    assert in_transport == {
        "socket",
        "socket.create_connection",
        "subprocess",
        "urllib.request",
        "subprocess.Popen",
        "urllib.request.urlopen",
    }
    assert allowances == []
    in_syslog = {f.name for f in findings if f.file == "unishield/export/syslog.py"}
    assert "socket.create_connection" in in_syslog  # the same call elsewhere is a finding


def test_tripwire_blocks_remote_but_allows_loopback():
    with _Tripwire() as wire:
        with pytest.raises(PermissionError):
            socket.create_connection(("203.0.113.10", 80), timeout=0.1)
        with pytest.raises(PermissionError):
            socket.getaddrinfo("example.org", 443)
        import scapy.sendrecv as sendrecv

        with pytest.raises(PermissionError):
            sendrecv.send(None)
        a, b = socket.socketpair()  # loopback pair, as asyncio uses internally
        a.sendall(b"x")
        assert b.recv(1) == b"x"
        a.close()
        b.close()
    assert len(wire.attempts) == 3
    assert socket.create_connection.__module__ == "socket"  # restored


HOME = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]


def test_transport_rejects_without_touching_network():
    with _Tripwire(allow_loopback=False) as wire:
        for host in ("127.0.0.1", "10.1.2.3", "analyst.example"):
            with pytest.raises(DestinationRefused, match="Strict passive"):
                transport.deliver_datagrams(_PolicyBypass(), host, 514, [b"x"])
    assert wire.attempts == [] and wire.outbound == []


def test_pipeline_readers_and_detectors_make_no_socket_calls(
    sample_capture, sample_zeek_dir, sample_flow_csv
):
    """With every socket operation refused (loopback too), detection with intel loaded still completes."""
    from unishield.data.sample_generator import SimulatedReader, build_scenario
    from unishield.ingest.detect import open_reader
    from unishield.processing.pipeline import Pipeline

    intel = sample_intel()
    with _Tripwire(allow_loopback=False) as wire:
        for path in (sample_capture.path, sample_zeek_dir, sample_flow_csv):
            reader, _ = open_reader(path)
            Pipeline(intel=intel).run(reader)
        result = Pipeline(intel=intel).run(SimulatedReader(build_scenario("beacon_30s", 1).flows))
    assert wire.attempts == [] and wire.loopback_calls == 0 and wire.outbound == []
    assert any(a.threat_class.value == "INTEL_MATCH" for a in result.alerts)


def test_runtime_check_records_no_unexpected_network_attempts():
    attempts, exercised, outbound, refusals = runtime_check_detailed()
    assert attempts == []
    assert any(e.startswith("pipeline:pcap") for e in exercised)
    assert "api:/auth/login:200" in exercised
    assert any(e.startswith("api:/replay/demo:completed") for e in exercised)
    assert "outbound: all legacy transport entry points rejected" in exercised
    assert outbound == []
    assert len(refusals) == 8
