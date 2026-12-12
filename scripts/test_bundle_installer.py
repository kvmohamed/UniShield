"""Check that the downloadable desktop entry resolves its own bundle path."""

from __future__ import annotations

import configparser
import os
import shlex
import subprocess
import tempfile
from pathlib import Path


def main() -> None:
    source = Path(__file__).resolve().parents[1] / "Install-UniShield.desktop"
    config = configparser.ConfigParser(interpolation=None)
    config.read(source, encoding="utf-8")
    entry = config["Desktop Entry"]
    assert entry["Terminal"] == "true"
    args = shlex.split(entry["Exec"])
    assert args[:2] == ["python3", "-c"] and args[-1] == "%k"

    with tempfile.TemporaryDirectory(prefix="unishield-installer-") as temporary:
        bundle = Path(temporary) / "bundle with spaces"
        script = bundle / "scripts" / "install_kali_launcher.sh"
        script.parent.mkdir(parents=True)
        script.write_text('#!/bin/bash\nprintf "%s" "$1" > "$UNISHIELD_INSTALL_TEST_MARKER"\n', encoding="utf-8")
        desktop = bundle / source.name
        desktop.write_bytes(source.read_bytes())
        marker = bundle / "marker"
        env = dict(os.environ, UNISHIELD_INSTALL_TEST_MARKER=str(marker))
        for location in (str(desktop), desktop.as_uri()):
            command = [location if argument == "%k" else argument for argument in args]
            subprocess.run(command, check=True, env=env, timeout=10)
            assert marker.read_text(encoding="utf-8") == "--start"
            marker.unlink()
    print("Bundle installer desktop entry OK")


if __name__ == "__main__":
    main()
