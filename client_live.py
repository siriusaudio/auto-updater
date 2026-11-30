#!/usr/bin/env python3
"""Live USB client: device_id identity, trial key issuance, authenticate → ZIP only.

Does NOT run install.sh; sirius-live-update.sh applies install_live.sh into RAM.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from client import (
    authenticate_live,
    ensure_device_id,
    ensure_keys,
    read_activation_key,
    register_live,
    request_trial,
    CLIENT_PRIVATE,
)

MARKER = Path("/var/lib/sirius-installer/registered")


def _write_marker(payload: dict) -> None:
    MARKER.parent.mkdir(parents=True, exist_ok=True)
    MARKER.write_text(json.dumps(payload) + "\n", encoding="utf-8")


def ensure_registered(server_ip: str, private_key, device_id: str) -> int:
    """Ensure server has a license for this stick.

    No local activation key → /request_trial (issues key + starts 15-day trial).
    Pre-seeded key → /register as live (full license, no trial).
    """
    if MARKER.is_file() and Path(CLIENT_PRIVATE).is_file():
        return 0

    key = read_activation_key()
    if not key:
        print("no activation key — requesting 15-day trial")
        try:
            data = request_trial(server_ip, device_id, private_key)
        except Exception as e:
            print(f"request_trial failed: {e}", file=sys.stderr)
            return 1
        print("Trial:", json.dumps(data))
        _write_marker(
            {
                "device_id": device_id,
                "trial_expires_at": data.get("trial_expires_at"),
                "activationKey": data.get("activationKey"),
                "status": data.get("status"),
            }
        )
        return 0

    print(f"registering with activation key (device_id={device_id})")
    res = register_live(server_ip, key, device_id, private_key)
    print("Registration:", res.status_code, res.text)
    if res.ok:
        _write_marker({"device_id": device_id, "activationKey": key, "status": "Registered"})
        return 0

    # Key already used or device already known — confirm with authenticate.
    try:
        err = res.json().get("error", res.text)
    except Exception:
        err = res.text
    err_l = str(err).lower()
    if any(s in err_l for s in ("already", "used", "invalid")):
        probe = authenticate_live(server_ip, device_id, private_key)
        if probe.status_code == 403:
            print("Authentication denied during ensure:", probe.text)
            return 3
        if probe.ok or probe.status_code == 200 or (
            "zip" in probe.headers.get("Content-Type", "") or probe.content[:2] == b"PK"
        ):
            _write_marker({"device_id": device_id, "activationKey": key, "status": "Existing"})
            return 0
    return 1


def main() -> int:
    if len(sys.argv) < 3:
        print(
            "Usage: client_live.py <ensure_registered|authenticate> <SERVER_IP> [out.zip]",
            file=sys.stderr,
        )
        return 2

    mode = sys.argv[1]
    server_ip = sys.argv[2]
    out_zip = sys.argv[3] if len(sys.argv) > 3 else "/run/sirius-update/update.zip"

    private_key, _ = ensure_keys()
    device_id = ensure_device_id()
    print(f"device_id={device_id}")

    if mode == "ensure_registered":
        return ensure_registered(server_ip, private_key, device_id)

    if mode != "authenticate":
        print("Unknown mode", file=sys.stderr)
        return 2

    rc = ensure_registered(server_ip, private_key, device_id)
    if rc != 0:
        return rc

    res = authenticate_live(server_ip, device_id, private_key)
    ctype = res.headers.get("Content-Type", "")
    if res.status_code == 403:
        print("Authentication denied:", res.text)
        return 3
    if "zip" in ctype or res.content[:2] == b"PK":
        Path(out_zip).parent.mkdir(parents=True, exist_ok=True)
        Path(out_zip).write_bytes(res.content)
        print(f"UPDATE_ZIP={out_zip}")
        return 10
    print("Authentication:", res.text)
    return 0 if res.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
