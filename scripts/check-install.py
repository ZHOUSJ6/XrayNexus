"""Non-destructive packaging checks. Only exercise DESTDIR inside a fresh fixture."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile


root = Path(__file__).resolve().parents[1]


def snapshot(dest):
    return {
        p.relative_to(dest): (p.stat().st_mode, hashlib.sha256(p.read_bytes()).digest())
        for p in dest.rglob("*")
        if p.is_file()
    }


def invoke(dest, installer, ok):
    app = dest / "fixture-app"
    result = subprocess.run(
        [str(root / "scripts" / installer), str(app)],
        capture_output=True,
        env={"DESTDIR": str(dest), "PATH": os.environ["PATH"]},
        timeout=15,
    )
    assert (result.returncode == 0) == ok, (installer, result.returncode)
    return result.stdout + result.stderr


def check(standalone):
    with tempfile.TemporaryDirectory() as work:
        dest = Path(work)
        app = dest / "fixture-app"
        app.write_bytes(b"#!/bin/sh\nexit 97\n")
        app.chmod(0o755)
        # Preserve an unrelated Xray unit, including state and original config.
        units = dest / "etc/systemd/system"
        units.mkdir(parents=True)
        existing = units / "xray.service"
        existing.write_text("[Service]\nExecStart=/usr/local/bin/xray\n")
        installer = "install-standalone.sh" if standalone else "install-node.sh"
        config = dest / "etc/xray-nexus"
        if standalone:
            config.mkdir(mode=0o700)
            guard = config / "controller.token"
            guard.write_text("must-survive")
            before = snapshot(dest)
            invoke(dest, installer, False)
            assert snapshot(dest) == before
            guard.unlink()
        output = invoke(dest, installer, True)
        assert existing.read_text() == "[Service]\nExecStart=/usr/local/bin/xray\n"
        exe = dest / "opt/xray-nexus/nexus-node"
        assert (
            exe.read_bytes() == app.read_bytes() and exe.stat().st_mode & 0o777 == 0o755
        )
        assert config.stat().st_mode & 0o077 == 0
        assert (units / "xray-nexus.service").exists()
        assert (units / "xray-nexus-agent.service").exists()
        if standalone:
            assert (
                "NEXUS_CENTRAL=http://127.0.0.1:8080"
                in (config / "node.env").read_text()
            )
            unit = (units / "xray-nexus-panel.service").read_text()
            assert "ExecStart=/opt/xray-nexus/nexus-node panel" in unit
            credentials = dict(
                re.findall(r"^LoadCredential=([^:]+):(/[^\n]+)$", unit, re.MULTILINE)
            )
            assert len(credentials) >= 4
            secrets = set()
            for key, path in credentials.items():
                f = dest / path.lstrip("/")
                value = f.read_bytes().strip()
                assert not f.stat().st_mode & 0o077 and not f.is_symlink()
                assert len(value) >= 24 and value not in output
                assert value not in secrets
                secrets.add(value)
            for file, prefix in [
                ("controller.token", b"nc_"),
                ("reporter.token", b"nx_"),
            ]:
                val = (config / file).read_bytes().strip()
                assert (
                    re.fullmatch(prefix + b"[0-9A-Za-z_-]{43}", val) and val in secrets
                )
        before = snapshot(dest)
        invoke(dest, installer, False)
        assert snapshot(dest) == before
        print(
            "PASS",
            installer,
            "private staging, no overwrite, independent existing Xray",
        )


if __name__ == "__main__":
    check(False)
    if os.environ.get("NEXUS_TEST_INSTALL_SINGLE") == "1":
        check(True)
