import base64
import json
import os
import re
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

REQUIRED_FOLDERS = (
    "private_keys",
    "public_keys",
    "encrypted_messages",
    "decrypted_messages",
)

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def ensure_directories() -> None:
    """Create the storage directories if they do not already exist."""
    for folder in REQUIRED_FOLDERS:
        os.makedirs(folder, exist_ok=True)


def validate_name(name: str, label: str = "Name") -> str:
    """Validate and normalize a key/message name to prevent path traversal and invalid filenames."""
    if not isinstance(name, str):
        raise ValueError(f"{label} must be a string.")
    cleaned = name.strip()
    if not cleaned:
        raise ValueError(f"{label} cannot be empty.")
    if cleaned in (".", "..") or ".." in cleaned or not _SAFE_NAME_RE.match(cleaned):
        raise ValueError(
            f"Invalid {label.lower()} '{name}'. Use only letters, numbers, '.', '_', and '-'."
        )
    return cleaned


def load_aes_shared_key(name: str) -> bytes:
    name = validate_name(name, "AES shared key name")
    path = os.path.join("private_keys", f"{name}_shared_key.json")
    if not os.path.exists(path):
        raise FileNotFoundError(f"AES shared key '{name}' not found at {path}.")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return base64.b64decode(data["secret_shared_key"])


def load_x25519(name: str) -> dict:
    name = validate_name(name, "X25519 key name")
    result = {
        "private": None,
        "public": None,
        "public_bytes": None,
        "signature": None,
        "signing_public_key_str": None,
    }

    priv_path = os.path.join("private_keys", f"{name}_x25519_private.json")
    try:
        with open(priv_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            result["private"] = X25519PrivateKey.from_private_bytes(
                base64.b64decode(data["private_key"])
            )
    except FileNotFoundError:
        pass

    pub_path = os.path.join("public_keys", f"{name}_x25519_public.json")
    try:
        with open(pub_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            raw_pub_bytes = base64.b64decode(data["public_key"])
            result["public_bytes"] = raw_pub_bytes
            result["public"] = X25519PublicKey.from_public_bytes(raw_pub_bytes)
            result["signature"] = base64.b64decode(data["signature"])
            result["signing_public_key_str"] = data["signing_public_key"]
    except FileNotFoundError:
        pass

    return result


def load_ed25519(name: str) -> dict:
    name = validate_name(name, "Ed25519 key name")
    result = {
        "private": None,
        "private_str": None,
        "public": None,
        "public_str": None,
    }

    priv_path = os.path.join("private_keys", f"{name}_ed25519_private.json")
    try:
        with open(priv_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            private_bytes = data["private_key"].encode("utf-8")
            result["private"] = serialization.load_pem_private_key(
                private_bytes,
                password=None,
            )
            result["private_str"] = data["private_key"]
    except FileNotFoundError:
        pass

    pub_path = os.path.join("public_keys", f"{name}_ed25519_public.json")
    try:
        with open(pub_path, "r", encoding="utf-8") as f:
            data = json.load(f)
            public_bytes = data["public_key"].encode("utf-8")
            result["public"] = serialization.load_pem_public_key(public_bytes)
            result["public_str"] = data["public_key"]
    except FileNotFoundError:
        pass

    return result


def load_ciphertext(name: str) -> tuple:
    name = validate_name(name, "Encrypted message name")
    path = os.path.join("encrypted_messages", f"{name}_encrypted_message.json")
    if not os.path.exists(path):
        raise FileNotFoundError(f"Encrypted message '{name}' not found at {path}.")

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    signing_public_key_str = data["signing_public_key"]
    public_bytes = signing_public_key_str.encode("utf-8")

    iv = base64.b64decode(data["iv"])
    ciphertext = base64.b64decode(data["ciphertext"])
    tag = base64.b64decode(data["tag"])
    signature = base64.b64decode(data["signature"])
    signing_public_key = serialization.load_pem_public_key(public_bytes)

    return (
        name,
        iv,
        ciphertext,
        tag,
        signature,
        signing_public_key,
        signing_public_key_str,
    )
