#!/usr/bin/env python3
"""Live USB client: device_id identity, authenticate → gate or full ZIP.

Does NOT run install.sh; sirius-live-update.sh applies install_live.sh into RAM.
Trial email registration is done by the gate GUI via /request_trial.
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
    _sirius_data_mounted,
    _write_text_fsync,
    CLIENT_PRIVATE,
    DATA_MP,
)

MARKER = Path("/var/lib/sirius-installer/registered")


def _marker_paths() -> list[Path]:
    paths = [MARKER]
    if _sirius_data_mounted():
        paths.extend(
            [
                DATA_MP / "sirius-installer" / "registered",
                DATA_MP / "registered",
            ]
        )
    return paths


def _write_marker(payload: dict) -> None:
    """Write registration marker to RAM and SIRIUS_DATA mirrors when mounted."""
    raw = json.dumps(payload) + "\n"
    wrote = False
    errors: list[str] = []
    for path in _marker_paths():
        try:
            _write_text_fsync(path, raw)
            wrote = True
        except OSError as exc:
            errors.append(f"{path}: {exc}")
    if not wrote:
        raise PermissionError(
            "Cannot write registration marker (" + "; ".join(errors) + ")"
        )


def _read_marker() -> dict:
    for path in _marker_paths():
        try:
            if path.is_file():
                data = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except (OSError, json.JSONDecodeError, TypeError):
            continue
    return {}


def ensure_registered(server_ip: str, private_key, device_id: str) -> int:
    """Ensure keys exist; paid sticks register with activation key.

    Public ISO sticks do NOT call /request_trial here — authenticate bootstraps
    a pending_email license and returns the gate package until email is confirmed.
    """
    key = read_activation_key()
    if not key:
        # Marker may already exist from a previous gate session; keep device_id.
        marker = _read_marker()
        if not marker.get("device_id"):
            _write_marker({"device_id": device_id, "registration_status": "pending_email"})
        print("no activation key — authenticate will deliver gate or full package")
        return 0

    if MARKER.is_file() and Path(CLIENT_PRIVATE).is_file():
        marker = _read_marker()
        # Paid/full markers skip re-register; pending_* still authenticate fine.
        if marker.get("status") in ("Registered", "Existing") or marker.get(
            "registration_status"
        ) == "full":
            return 0

    print(f"registering with activation key (device_id={device_id})")
    res = register_live(server_ip, key, device_id, private_key)
    print("Registration:", res.status_code, res.text)
    if res.ok:
        _write_marker(
            {
                "device_id": device_id,
                "activationKey": key,
                "status": "Registered",
                "registration_status": "full",
                "email_confirmed": True,
            }
        )
        return 0

    try:
        err = res.json().get("error", res.text)
    except Exception:
        err = res.text
    err_l = str(err).lower()
    if any(s in err_l for s in ("already", "used", "invalid")):
        probe = authenticate_live(server_ip, device_id, private_key)
        if probe.status_code >= 400 and probe.content[:2] != b"PK":
            print("Authentication denied during ensure:", probe.text)
            return 3
        if probe.ok or probe.status_code == 200 or (
            "zip" in probe.headers.get("Content-Type", "") or probe.content[:2] == b"PK"
        ):
            _write_marker(
                {
                    "device_id": device_id,
                    "activationKey": key,
                    "status": "Existing",
                    "registration_status": "full",
                    "email_confirmed": True,
                }
            )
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

    # Stream ZIP to disk with retries. Never use Response.raw.read() here —
    # after a small peek it can stall forever on some paths while iter_content
    # finishes the same 20 MB package in under a second (no GUI until then).
    import time

    import requests

    Path(out_zip).parent.mkdir(parents=True, exist_ok=True)
    last_err = ""
    for attempt in range(1, 6):
        tmp = Path(f"{out_zip}.partial")
        try:
            res = authenticate_live(
                server_ip,
                device_id,
                private_key,
                stream=True,
                timeout=(20, 60),
            )
            if res.status_code == 403:
                print("Authentication denied:", res.text)
                return 3
            ctype = (res.headers.get("Content-Type") or "").lower()
            chunks = res.iter_content(64 * 1024)
            first = next(chunks, b"")
            if not first.startswith(b"PK") and "zip" not in ctype:
                rest = first + b"".join(chunks)
                text = rest.decode("utf-8", errors="replace")
                print("Authentication:", text or res.reason)
                return 0 if res.ok else 1
            wrote = 0
            with tmp.open("wb") as fh:
                if first:
                    fh.write(first)
                    wrote += len(first)
                for chunk in chunks:
                    if not chunk:
                        continue
                    fh.write(chunk)
                    wrote += len(chunk)
            if wrote < 1_000_000 and "zip" in ctype:
                raise OSError(f"ZIP too small ({wrote} bytes) — incomplete download")
            tmp.replace(out_zip)
            print(f"UPDATE_ZIP={out_zip} bytes={wrote} (attempt {attempt})")
            return 10
        except (requests.RequestException, OSError) as exc:
            last_err = str(exc)
            print(f"authenticate download attempt {attempt} failed: {exc}")
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            if attempt < 5:
                time.sleep(2 * attempt)
    print(f"authenticate download failed after retries: {last_err}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
