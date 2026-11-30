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


def ensure_device_id() -> str:
    """Stable stick identity for live USB; created once and persisted."""
    DEVICE_ID_PATH.parent.mkdir(parents=True, exist_ok=True)
    if DEVICE_ID_PATH.is_file():
        value = DEVICE_ID_PATH.read_text(encoding="utf-8").strip()
        if value:
            return value
    value = str(uuid.uuid4())
    DEVICE_ID_PATH.write_text(value + "\n", encoding="utf-8")
    # Mirror onto data partition root when mounted.
    data_mirror = Path("/mnt/sirius-data/device_id")
    try:
        if Path("/mnt/sirius-data").is_dir():
            data_mirror.write_text(value + "\n", encoding="utf-8")
    except OSError:
        pass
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
