"""Unit tests for ensure_device_id mint preference and persistence."""
from __future__ import annotations

import importlib.util
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLIENT_PATH = ROOT / "client.py"


def _load_client(monkeypatch, tmp_path: Path):
    spec = importlib.util.spec_from_file_location("sirius_auth_client_under_test", CLIENT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    # Isolate module-level paths before exec.
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)

    installer = tmp_path / "installer"
    data = tmp_path / "sirius-data"
    installer.mkdir()
    data.mkdir()
    monkeypatch.setattr(mod, "DEVICE_ID_PATH", installer / "device_id")
    monkeypatch.setattr(mod, "DATA_MP", data)
    monkeypatch.setattr(mod, "_sirius_data_mounted", lambda: True)
    monkeypatch.setattr(mod, "_usb_hardware_device_id", lambda: "")
    monkeypatch.setattr(mod, "_stable_id_from_data_partition", lambda: "")
    monkeypatch.setattr(mod, "_img_template_present", lambda: False)
    return mod, installer, data


def test_cache_hit_preserved(monkeypatch, tmp_path):
    mod, installer, data = _load_client(monkeypatch, tmp_path)
    cached = "11111111-1111-5111-8111-111111111111"
    (data / "sirius-installer").mkdir(parents=True)
    (data / "sirius-installer" / "device_id").write_text(cached + "\n")
    monkeypatch.setattr(mod, "_usb_hardware_device_id", lambda: "22222222-2222-5222-8222-222222222222")

    got = mod.ensure_device_id()
    assert got == cached
    assert (installer / "device_id").read_text().strip() == cached


def test_usb_hw_mint_when_no_cache(monkeypatch, tmp_path):
    mod, installer, _data = _load_client(monkeypatch, tmp_path)
    usb = "aaaaaaaa-aaaa-5aaa-8aaa-aaaaaaaaaaaa"
    monkeypatch.setattr(mod, "_usb_hardware_device_id", lambda: usb)

    got = mod.ensure_device_id()
    assert got == usb
    assert (installer / "device_id").read_text().strip() == usb


def test_data_uuid_mint_after_claim(monkeypatch, tmp_path):
    mod, installer, data = _load_client(monkeypatch, tmp_path)
    data_id = "bbbbbbbb-bbbb-5bbb-8bbb-bbbbbbbbbbbb"
    monkeypatch.setattr(mod, "_usb_hardware_device_id", lambda: "")
    monkeypatch.setattr(mod, "_stable_id_from_data_partition", lambda: data_id)
    monkeypatch.setattr(mod, "_img_template_present", lambda: False)

    got = mod.ensure_device_id()
    assert got == data_id
    assert (data / "sirius-installer" / "device_id").read_text().strip() == data_id
    assert (installer / "device_id").read_text().strip() == data_id


def test_template_skips_data_uuid_falls_to_random(monkeypatch, tmp_path):
    mod, installer, _data = _load_client(monkeypatch, tmp_path)
    monkeypatch.setattr(mod, "_usb_hardware_device_id", lambda: "")
    monkeypatch.setattr(
        mod, "_stable_id_from_data_partition", lambda: "cccccccc-cccc-5ccc-8ccc-cccccccccccc"
    )
    monkeypatch.setattr(mod, "_img_template_present", lambda: True)
    fixed = uuid.UUID("dddddddd-dddd-5ddd-8ddd-dddddddddddd")
    monkeypatch.setattr(mod.uuid, "uuid4", lambda: fixed)

    got = mod.ensure_device_id()
    assert got == str(fixed)
    assert (installer / "device_id").read_text().strip() == str(fixed)


def test_remint_cloned_template_uuid(monkeypatch, tmp_path):
    mod, installer, data = _load_client(monkeypatch, tmp_path)
    legacy = "eeeeeeee-eeee-5eee-8eee-eeeeeeeeeeee"
    usb = "ffffffff-ffff-5fff-8fff-ffffffffffff"
    (data / "device_id").write_text(legacy + "\n")
    monkeypatch.setattr(mod, "_usb_hardware_device_id", lambda: usb)
    monkeypatch.setattr(mod, "_stable_id_from_data_partition", lambda: legacy)

    got = mod.ensure_device_id()
    assert got == usb
    assert (installer / "device_id").read_text().strip() == usb


def test_write_marker_mirrors_to_data(monkeypatch, tmp_path):
    """client_live writes registered to SIRIUS_DATA as well as RAM."""
    live_path = ROOT / "client_live.py"
    # Ensure client helpers resolve from the same tree.
    sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location("sirius_client_live_under_test", live_path)
    assert spec and spec.loader
    # Load real client first so imports work, then patch paths.
    client_mod, installer, data = _load_client(monkeypatch, tmp_path)
    monkeypatch.setitem(sys.modules, "client", client_mod)

    live = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = live
    spec.loader.exec_module(live)

    monkeypatch.setattr(live, "MARKER", installer / "registered")
    monkeypatch.setattr(client_mod, "DATA_MP", data)
    monkeypatch.setattr(client_mod, "_sirius_data_mounted", lambda: True)
    (data / "sirius-installer").mkdir(parents=True, exist_ok=True)

    live._write_marker({"device_id": "x", "registration_status": "active_trial"})
    assert (installer / "registered").is_file()
    assert (data / "sirius-installer" / "registered").is_file()
    assert (data / "registered").is_file()
