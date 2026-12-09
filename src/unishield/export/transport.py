"""Disabled legacy network transports.

Intelligence is exported to local files only. These entry points fail explicitly
even if callers bypass configuration validation or supply a permissive policy.
No DNS or socket code is present.
"""
from dataclasses import dataclass
from typing import Optional
from unishield.export.policy import DestinationRefused

REFUSAL = "Strict passive operation: outbound delivery and DNS resolution are disabled; use local file exports"


class DeliveryError(Exception):
    """Legacy error type retained for callers."""


@dataclass(frozen=True)
class TLSSettings:
    ca_file: Optional[str] = None
    cert_file: Optional[str] = None
    key_file: Optional[str] = None
    verify: bool = True


def resolve(*args, **kwargs):
    raise DestinationRefused(REFUSAL)


def deliver_datagrams(*args, **kwargs):
    raise DestinationRefused(REFUSAL)


def deliver_stream(*args, **kwargs):
    raise DestinationRefused(REFUSAL)


def deliver_email(*args, **kwargs):
    raise DestinationRefused(REFUSAL)


def deliver_http_post(*args, **kwargs):
    raise DestinationRefused(REFUSAL)
