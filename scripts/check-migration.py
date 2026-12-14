"""Preflight and preservation checks inside an unprivileged, isolated container."""

import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid


def check(work):
    private = (
        subprocess.check_output(["/xray", "x25519"], text=True)
        .splitlines()[0]
        .split(":", 1)[1]
        .strip()
    )
    secret = base64.b64encode(os.urandom(32)).decode()
    identifier = str(uuid.uuid4())
    short_id = os.urandom(8).hex()
    payload = {
        "inbounds": [
            {
                "tag": "entry",
                "listen": "127.0.0.1",
                "port": 443,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": identifier, "flow": "xtls-rprx-vision"}],
                    "decryption": "none",
                    "fallbacks": [{"name": "fixture.example", "dest": 8443, "xver": 0}],
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                        "target": "127.0.0.1:8443",
                        "xver": 0,
                        "serverNames": ["fixture.example"],
                        "privateKey": private,
                        "shortIds": [short_id],
                    },
                },
            }
        ],
        "outbounds": [
            {
                "tag": "relay",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [
                        {
                            "address": "127.0.0.1",
                            "port": 12345,
                            "method": "2022-blake3-aes-256-gcm",
                            "password": secret,
                        }
                    ]
                },
            },
            {"tag": "local", "protocol": "freedom"},
        ],
        "routing": {
            "rules": [{"type": "field", "port": "50123", "outboundTag": "local"}]
        },
        "dns": {"hosts": {"only.example": "127.0.0.1"}},
        "custom": {"keep": 123456789123456789123},
    }
    text = "// 测试配置，必须原样保留\n" + json.dumps(payload, indent=2) + "\n"
    original = work / "original with spaces.json"
    original.write_text(text)

    def inspect(out, ok):
        before = original.read_bytes()
        result = subprocess.run(
            [
                "/migrate",
                "inspect",
                "-core",
                "/xray",
                "-config",
                str(original),
                "-stage",
                str(out),
            ],
            cwd=work,
            capture_output=True,
            timeout=20,
        )
        assert (result.returncode == 0) == ok, ("inspect", out.name, result.returncode)
        assert before == original.read_bytes()
        for item in [private, short_id, identifier, secret]:
            assert item.encode() not in result.stdout + result.stderr
        if ok:
            staged = out / "config.json"
            assert not out.stat().st_mode & 0o077
            assert not staged.stat().st_mode & 0o077
            assert staged.read_bytes() == before

    stage = work / "copy"
    inspect(stage, True)
    (stage / "hold").write_text("preserve")
    inspect(stage, False)
    assert (stage / "hold").read_text() == "preserve"
    for i, broken in enumerate(
        [
            text.replace('"outboundTag": "local"', '"outboundTag": "missing"'),
            text.replace('"security": "reality"', '"security": "unknown-transport"'),
            text.replace('"port": 443', '"port": 0'),
            text.replace('"privateKey":', '"privateKey":"dup","privateKey":'),
            text[:-20],
        ]
    ):
        assert broken != text
        original.write_text(broken)
        inspect(work / str(i), False)
    assert (stage / "config.json").read_text() == text
    print(
        "PASS offline migration: exact JSONC, private stage, real Xray check, bad inputs, no overwrite or secret output"
    )


if __name__ == "__main__":
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp))
