"""The application must reject outbound delivery even if validation is bypassed."""
import pytest
from pydantic import ValidationError

from unishield.config import UnishieldConfig
from unishield.evaluation.passive import _PolicyBypass, _Tripwire
from unishield.export import transport
from unishield.export.policy import DestinationRefused
from unishield.export.service import OutputService


@pytest.mark.parametrize("channel", ["syslog", "email", "webhook"])
def test_network_output_cannot_be_enabled(channel):
    with pytest.raises(ValidationError, match="Strict passive"):
        UnishieldConfig(outbound={channel: {"enabled": True}})


@pytest.mark.parametrize("name", ["resolve", "deliver_datagrams", "deliver_stream", "deliver_email", "deliver_http_post"])
@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.1", "192.0.2.1", "analyst.example"])
def test_no_network_even_with_permissive_policy(name, host):
    with _Tripwire(allow_loopback=False) as wire:
        with pytest.raises(DestinationRefused, match="Strict passive"):
            getattr(transport, name)(_PolicyBypass(), host, 514, [b"test"])
    assert wire.attempts == [] and wire.outbound == []


def test_service_refuses_mutated_config():
    config = UnishieldConfig()
    config.outbound.syslog.enabled = True
    with pytest.raises(ValueError, match="Strict passive"):
        OutputService(config)
