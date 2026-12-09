"""Linux mirror/TAP interface capture. Receive only; no sends, DNS, or probes.

Disabled until an operator selects an interface with no IP addresses. Packet
membership requests promiscuous reception and is released when the socket closes.
Hardware/host isolation is still needed: an application cannot create a data diode.
"""
from __future__ import annotations

import socket
import struct
import sys
import threading
import time
from datetime import datetime, timezone

import psutil

from unishield.ingest.base import BaseReader, ClockTick
from unishield.ingest.pcap_reader import PcapReader
from unishield.schemas.flow import InputSource


class InterfaceCaptureReader(BaseReader):
    packet_level = True
    live = True

    def __init__(self, interface: str, tick_interval: float = 1.0, *, socket_factory=None):
        super().__init__(None)
        self.interface = interface
        self.tick_interval = tick_interval
        self._factory = socket_factory or socket.socket
        self._sock = None
        self._stop = threading.Event()
        self.frames = self.skipped = 0

    def validate_source(self) -> bool:
        return bool(self.interface) and sys.platform == "linux"

    def open(self):
        if self._sock is not None:
            return self.interface
        if not self.validate_source():
            raise ValueError("Interface capture requires Linux and live.capture_interface; use NetFlow or Zeek on Windows")
        addresses = psutil.net_if_addrs()
        if self.interface not in addresses:
            raise ValueError(f"Capture interface {self.interface!r} does not exist")
        if any(a.family in (socket.AF_INET, socket.AF_INET6) for a in addresses[self.interface]):
            raise ValueError("Capture interface must have no IPv4/IPv6 addresses; use a dedicated mirror/TAP NIC")
        sock = self._factory(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            sock.bind((self.interface, 0))
            membership = struct.pack("IHH8s", socket.if_nametoindex(self.interface), 1, 0, b"")
            sock.setsockopt(263, 1, membership)  # SOL_PACKET / PACKET_ADD_MEMBERSHIP / MR_PROMISC
            sock.settimeout(self.tick_interval)
        except Exception:
            sock.close()
            raise
        self._sock = sock
        return self.interface

    def read(self):
        from scapy.layers.dns import DNS
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.l2 import Ether

        self.open()
        last_tick = time.monotonic()
        try:
            while not self._stop.is_set():
                if time.monotonic() - last_tick >= self.tick_interval:
                    yield ClockTick(datetime.now(timezone.utc))
                    last_tick = time.monotonic()
                try:
                    raw, address = self._sock.recvfrom(65535)
                except socket.timeout:
                    yield ClockTick(datetime.now(timezone.utc))
                    last_tick = time.monotonic()
                    continue
                self.frames += 1
                # AF_PACKET address[2] == PACKET_OUTGOING: never analyse locally generated traffic.
                if len(address) > 2 and address[2] == 4:
                    self.skipped += 1
                    continue
                try:
                    packet = Ether(raw)
                    packet.time = time.time()
                    ip = packet.getlayer(IP) or packet.getlayer(IPv6)
                    if ip is None:
                        self.skipped += 1
                        continue
                    flow = PcapReader._packet_to_flow(packet, ip, TCP, UDP, ICMP, DNS)
                    flow.source_type = InputSource.LIVE_CAPTURE
                except Exception:
                    self._errors += 1
                    continue
                self._records_read += 1
                yield flow
        finally:
            self.close()

    def stop(self):
        self._stop.set()

    def close(self):
        if self._sock is not None:
            self._sock.close()
            self._sock = None

    def stats(self):
        return {"interface": self.interface, "frames": self.frames, "records": self.records_read,
                "skipped": self.skipped, "malformed": self.errors, "receive_only": True}
