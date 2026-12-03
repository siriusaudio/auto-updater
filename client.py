#!/usr/bin/env python3
import os
import sys
import uuid
import json
import requests
import zipfile
import tempfile
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend

CLIENT_PRIVATE = "/var/lib/sirius-installer/.keys/client_private.pem"
CLIENT_PUBLIC = "/var/lib/sirius-installer/.keys/client_public.pem"
DEVICE_ID_PATH = Path("/var/lib/sirius-installer/device_id")
DATA_MP = Path("/mnt/sirius-data")
DATA_LABEL = os.environ.get("SIRIUS_DATA_LABEL", "SIRIUS_DATA")
# Namespace for uuid5(device_id) from USB hardware / optional data partition.
_DEVICE_ID_NS = uuid.UUID("6b1c0f2a-5d7e-4c3b-9a10-8f2e4d6c7b5a")
_BOOT_MEDIUM_MOUNTS = (
    "/cdrom",
    "/run/live/medium",
    "/lib/live/mount/medium",
    "/run/live/rootfs",
)
_BAD_USB_SERIALS = {
    "",
    "0",
    "0000",
    "00000000",
    "000000000000",
    "0000000000000000",
    "none",
    "null",
    "na",
    "to be filled by o.e.m.",
}
AUTH_KEY_PATHS = [
    Path("/mnt/sirius-data/authentication-key.txt"),
    Path("/var/lib/sirius-installer/authentication-key.txt"),
]


def get_mac() -> str:
    node = uuid.getnode()
    mac = ':'.join(f"{(node >> ele) & 0xff:02x}" for ele in range(40, -1, -8))
    if mac == "00:00:00:00:00:00":
        raise RuntimeError("No MAC address found")
    return mac


def _sirius_data_mounted() -> bool:
    """True only when SIRIUS_DATA is actually mounted (not a toram placeholder dir)."""
    try:
        r = subprocess.run(
            ["findmnt", "-n", str(DATA_MP)],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        return r.returncode == 0 and bool((r.stdout or "").strip())
    except (OSError, subprocess.TimeoutExpired):
        return False


def _device_id_mirrors() -> tuple[Path, ...]:
    return (
        DATA_MP / "sirius-installer" / "device_id",
        DATA_MP / "device_id",
    )


def _read_id_file(path: Path) -> str:
    try:
        if path.is_file():
            value = path.read_text(encoding="utf-8").strip()
            if value:
                return value
    except OSError:
        pass
    return ""


def _persist_device_id(value: str) -> None:
    """Cache device_id in RAM; also on SIRIUS_DATA when that partition exists."""
    DEVICE_ID_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEVICE_ID_PATH.write_text(value + "\n", encoding="utf-8")
    if not _sirius_data_mounted():
        return
    for mirror in _device_id_mirrors():
        try:
            mirror.parent.mkdir(parents=True, exist_ok=True)
            mirror.write_text(value + "\n", encoding="utf-8")
        except OSError:
            continue


def _run_txt(cmd: list[str], timeout: float = 5.0) -> str:
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return (r.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _blkid_value(device: str, key: str) -> str:
    return _run_txt(["blkid", "-s", key, "-o", "value", device])


def _parent_disk(node: str) -> str:
    """/dev/sdb1 → /dev/sdb ; /dev/nvme0n1p2 → /dev/nvme0n1."""
    if not node:
        return ""
    name = Path(node).name
    pk = _run_txt(["lsblk", "-no", "PKNAME", node], timeout=3)
    if pk:
        return f"/dev/{pk}"
    # Fallback: strip partition suffix.
    if name.startswith("nvme") or name.startswith("mmcblk"):
        base = name.split("p")[0]
        return f"/dev/{base}" if base else node
    trimmed = name.rstrip("0123456789")
    return f"/dev/{trimmed}" if trimmed and trimmed != name else node


def _boot_medium_source() -> str:
    """Block device backing the live ISO/casper medium (partition or disk)."""
    for mp in _BOOT_MEDIUM_MOUNTS:
        src = _run_txt(["findmnt", "-n", "-o", "SOURCE", mp], timeout=3)
        if src and src.startswith("/dev/"):
            return src.split("[", 1)[0]
    # iso9660 / UDF often still visible after toram copy.
    try:
        r = subprocess.run(
            ["findmnt", "-n", "-o", "SOURCE,FSTYPE"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1].lower() in ("iso9660", "udf") and parts[0].startswith("/dev/"):
                return parts[0].split("[", 1)[0]
    except (OSError, subprocess.TimeoutExpired):
        pass
    return ""


def _udevadm_props(device: str) -> dict[str, str]:
    out = _run_txt(["udevadm", "info", "--query=property", f"--name={device}"], timeout=5)
    props: dict[str, str] = {}
    for line in out.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def _usb_serial_usable(serial: str) -> bool:
    s = (serial or "").strip()
    if not s:
        return False
    if s.lower() in _BAD_USB_SERIALS:
        return False
    if set(s) <= {"0"}:
        return False
    return True


def _stable_id_from_boot_usb() -> str:
    """Deterministic id from the USB stick hardware — survives Rufus/ISO reflash.

    Reflash overwrites partitions/filesystems, but not the controller serial
    exposed by udev / sysfs.
    """
    src = _boot_medium_source()
    disk = _parent_disk(src) if src else ""
    candidates = [d for d in (disk, src) if d]
    # Enrich with the matching /dev/disk/by-id/usb-* node for the boot disk only
    # (do not pick some other thumb drive on the machine).
    by_id = Path("/dev/disk/by-id")
    if disk and by_id.is_dir():
        try:
            disk_real = str(Path(disk).resolve())
        except OSError:
            disk_real = disk
        for link in sorted(by_id.glob("usb-*")):
            if "-part" in link.name:
                continue
            try:
                target = str(link.resolve())
            except OSError:
                continue
            if target == disk_real and target not in candidates:
                candidates.insert(0, target)

    for dev in candidates:
        props = _udevadm_props(dev)
        bus = (props.get("ID_BUS") or "").lower()
        # Accept USB bus, or any node with a usb- style serial id.
        serial = (
            props.get("ID_SERIAL_SHORT")
            or props.get("ID_USB_SERIAL_SHORT")
            or ""
        ).strip()
        full = (props.get("ID_SERIAL") or props.get("ID_USB_SERIAL") or "").strip()
        vendor = (props.get("ID_VENDOR") or props.get("ID_USB_VENDOR") or "").strip()
        model = (props.get("ID_MODEL") or props.get("ID_USB_MODEL") or "").strip()
        if bus and bus not in ("usb",) and not full.lower().startswith("usb-"):
            # Skip internal SATA/NVMe when we only have a vague serial.
            if not _usb_serial_usable(serial):
                continue
        if not _usb_serial_usable(serial) and not _usb_serial_usable(full):
            continue
        seed = "|".join(
            [
                "usb-hw",
                vendor or "-",
                model or "-",
                serial or full,
                full or "-",
            ]
        )
        return str(uuid.uuid5(_DEVICE_ID_NS, seed.lower()))
    return ""


def _sirius_data_device() -> str:
    return _run_txt(["blkid", "-L", DATA_LABEL])


def _stable_id_from_data_partition() -> str:
    """Optional: id from SIRIUS_DATA fs UUID (write_usb.sh only; wiped by reflash)."""
    dev = _sirius_data_device()
    if not dev and _sirius_data_mounted():
        dev = _run_txt(["findmnt", "-n", "-o", "SOURCE", str(DATA_MP)], timeout=3)
    if not dev:
        return ""
    seed = _blkid_value(dev, "UUID") or _blkid_value(dev, "PARTUUID")
    if not seed:
        return ""
    return str(uuid.uuid5(_DEVICE_ID_NS, f"sirius-data:{seed}"))


def ensure_device_id() -> str:
    """Stable stick identity for distributed ISOs (Rufus-safe).

    Preference:
      1) cached file (this boot / optional SIRIUS_DATA)
      2) USB *hardware* serial of the boot stick (survives reflash)
      3) SIRIUS_DATA fs UUID if that extra partition exists
      4) random UUID (last resort)
    """
    DEVICE_ID_PATH.parent.mkdir(parents=True, exist_ok=True)

    value = _read_id_file(DEVICE_ID_PATH)
    if value:
        _persist_device_id(value)
        return value

    if _sirius_data_mounted():
        for mirror in _device_id_mirrors():
            value = _read_id_file(mirror)
            if value:
                _persist_device_id(value)
                return value

    value = _stable_id_from_boot_usb()
    if value:
        _persist_device_id(value)
        return value

    value = _stable_id_from_data_partition()
    if value:
        _persist_device_id(value)
        return value

    value = str(uuid.uuid4())
    _persist_device_id(value)
    return value


def read_activation_key() -> str:
    for path in AUTH_KEY_PATHS:
        try:
            if path.is_file():
                key = path.read_text(encoding="utf-8").strip()
                if key:
                    return key
        except OSError:
            continue
    return ""


def write_activation_key(key: str) -> None:
    key = key.strip()
    for path in AUTH_KEY_PATHS:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(key + "\n", encoding="utf-8")
        except OSError:
            continue


def generate_keypair() -> (rsa.RSAPrivateKey, rsa.RSAPublicKey):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    public_key = private_key.public_key()

    Path(CLIENT_PRIVATE).parent.mkdir(parents=True, exist_ok=True)
    with open(CLIENT_PRIVATE, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open(CLIENT_PUBLIC, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))

    return private_key, public_key


def load_keys() -> (rsa.RSAPrivateKey, rsa.RSAPublicKey):
    with open(CLIENT_PRIVATE, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
    with open(CLIENT_PUBLIC, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read(), backend=default_backend())
    return private_key, public_key


def sign_data(private_key: rsa.RSAPrivateKey, data: str) -> bytes:
    signature = private_key.sign(
        data.encode(),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    return signature


def ensure_keys():
    if not (Path(CLIENT_PRIVATE).exists() and Path(CLIENT_PUBLIC).exists()):
        return generate_keypair()
    return load_keys()


def request_trial(server_ip: str, device_id: str, private_key, target_hardware: str = "x86_64") -> dict:
    pub_pem = Path(CLIENT_PUBLIC).read_text(encoding="utf-8")
    signature = sign_data(private_key, device_id)
    payload = {
        "device_id": device_id,
        "publicKey": pub_pem,
        "signature": signature.hex(),
        "target_hardware": target_hardware,
        "client_kind": "live",
    }
    url = f"http://{server_ip}:3000/request_trial"
    res = requests.post(url, json=payload, timeout=60)
    try:
        data = res.json()
    except Exception:
        data = {"error": res.text, "status_code": res.status_code}
    if res.status_code >= 400:
        raise RuntimeError(f"request_trial failed ({res.status_code}): {data}")
    key = (data.get("activationKey") or "").strip()
    if key:
        write_activation_key(key)
    return data


def register_live(server_ip: str, activation_key: str, device_id: str, private_key) -> requests.Response:
    pub_pem = Path(CLIENT_PUBLIC).read_text(encoding="utf-8")
    reg_data = device_id + activation_key
    signature = sign_data(private_key, reg_data)
    payload = {
        "device_id": device_id,
        "activationKey": activation_key,
        "publicKey": pub_pem,
        "signature": signature.hex(),
        "client_kind": "live",
    }
    url = f"http://{server_ip}:3000/register"
    return requests.post(url, json=payload, timeout=60)


def authenticate_live(server_ip: str, device_id: str, private_key) -> requests.Response:
    pub_pem = Path(CLIENT_PUBLIC).read_text(encoding="utf-8")
    auth_sig = sign_data(private_key, device_id)
    payload = {
        "device_id": device_id,
        "publicKey": pub_pem,
        "signature": auth_sig.hex(),
        "client_kind": "live",
    }
    url = f"http://{server_ip}:3000/authenticate"
    return requests.post(url, json=payload, timeout=600)


def main():
    if len(sys.argv) < 3:
        print(
            "Usage: python client.py <register|authenticate|request_trial> "
            "[ACTIVATION_KEY] <SERVER_IP>"
        )
        sys.exit(1)

    mode = sys.argv[1]
    activation_key = ""
    server_ip = ""

    if mode == "register":
        if len(sys.argv) < 4:
            print("Usage for registration: python client.py register <ACTIVATION_KEY> <SERVER_IP>")
            sys.exit(1)
        activation_key = sys.argv[2]
        server_ip = sys.argv[3]
    elif mode == "authenticate":
        server_ip = sys.argv[2]
    elif mode == "request_trial":
        server_ip = sys.argv[2]
    else:
        print('Unknown mode. Use "register", "authenticate", or "request_trial".')
        sys.exit(1)

    # Fixed installs keep MAC-based identity; live helpers are in client_live.py.
    mac = get_mac()
    private_key, public_key = ensure_keys()

    if mode == "request_trial":
        device_id = ensure_device_id()
        data = request_trial(server_ip, device_id, private_key)
        print("Trial:", json.dumps(data))
        return

    if mode == "register":
        reg_data = mac + activation_key
        signature = sign_data(private_key, reg_data)
        with open(CLIENT_PUBLIC, "r", encoding="utf-8") as f:
            pub_pem = f.read()
        payload = {
            "mac": mac,
            "activationKey": activation_key,
            "publicKey": pub_pem,
            "signature": signature.hex(),
            "client_kind": "fixed",
        }
        url = f"http://{server_ip}:3000/register"
        res = requests.post(url, json=payload)
        print("Registration:", res.text)
    else:  # authenticate (fixed)
        auth_sig = sign_data(private_key, mac)
        with open(CLIENT_PUBLIC, "r", encoding="utf-8") as f:
            pub_pem = f.read()
        payload = {
            "mac": mac,
            "publicKey": pub_pem,
            "signature": auth_sig.hex(),
            "client_kind": "fixed",
        }
        url = f"http://{server_ip}:3000/authenticate"
        res = requests.post(url, json=payload)
        if res.headers.get("Content-Type") == "application/zip" or res.content[:2] == b"PK":
            with tempfile.TemporaryDirectory() as tmpdir:
                zip_path = os.path.join(tmpdir, "response.zip")
                with open(zip_path, "wb") as f:
                    f.write(res.content)
                with zipfile.ZipFile(zip_path, "r") as zip_ref:
                    zip_ref.extractall(tmpdir)
                install_sh = os.path.join(tmpdir, "install.sh")
                if os.path.exists(install_sh):
                    os.chmod(install_sh, 0o755)
                    try:
                        subprocess.run([install_sh], check=True, cwd=tmpdir)
                        version_file = os.path.join(tmpdir, "version.txt")
                        if os.path.exists(version_file):
                            with open(version_file, "r", encoding="utf-8") as vf:
                                version = vf.read().strip()
                        else:
                            version = "unknown"
                        update_payload = {
                            "mac": mac,
                            "version": version
                        }
                        update_url = f"http://{server_ip}:3000/update_complete"
                        update_res = requests.post(update_url, json=update_payload)
                        print("Update complete:", update_res.text)
                    except subprocess.CalledProcessError as e:
                        print(f"install.sh failed: {e}")
                else:
                    print("install.sh not found in the zip file.")
        else:
            print("Authentication:", res.text)


if __name__ == "__main__":
    main()
