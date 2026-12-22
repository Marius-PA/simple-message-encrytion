import base64
import json
import os
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from load_keys import (
    ensure_directories,
    load_ciphertext,
    load_ed25519,
    validate_name,
)

ensure_directories()


def find_signer_locally(pub_key_pem: str) -> tuple:
    """Look up a PEM Ed25519 public key in local public_keys/ and return (name, public_key_obj)."""
    ensure_directories()
    for filename in os.listdir("public_keys"):
        if filename.endswith("_ed25519_public.json"):
            path = os.path.join("public_keys", filename)
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if data.get("public_key") == pub_key_pem:
                signer_name = data.get("name") or filename.split("_")[0]
                loaded = load_ed25519(signer_name)
                return signer_name, loaded["public"]
    return None, None


def find_signer_name_locally(pub_key_pem: str) -> str:
    """Return the local name for a trusted Ed25519 public key PEM, or 'Unknown'."""
    signer_name, _ = find_signer_locally(pub_key_pem)
    return signer_name if signer_name is not None else "Unknown"


def encrypt(
    name: str,
    key: bytes,
    plaintext: bytes,
    signer_name: str,
) -> dict:
    """Encrypt plaintext with AES-256-GCM and sign the payload with an Ed25519 private key."""
    name = validate_name(name, "Encrypted message name")
    signer_name = validate_name(signer_name, "Ed25519 signer key name")
    ensure_directories()

    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes.")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("Plaintext must be bytes.")

    ed_keys = load_ed25519(signer_name)
    ed_priv = ed_keys["private"]
    ed_pub_str = ed_keys["public_str"]

    if ed_priv is None:
        raise FileNotFoundError(
            f"Ed25519 private key '{signer_name}' not found in private_keys/."
        )
    if ed_pub_str is None:
        raise FileNotFoundError(
            f"Ed25519 public key '{signer_name}' not found in public_keys/."
        )

    iv = os.urandom(12)
    encryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv),
    ).encryptor()

    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    tag = encryptor.tag

    # Sign IV + ciphertext + GCM tag so the full encrypted payload is authenticated
    signature = ed_priv.sign(iv + ciphertext + tag)

    data = {
        "algorithm": "AES-256-GCM",
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "tag": base64.b64encode(tag).decode("utf-8"),
        "signature": base64.b64encode(signature).decode("utf-8"),
        "signing_public_key": ed_pub_str,
    }

    out_path = os.path.join("encrypted_messages", f"{name}_encrypted_message.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    return {"iv": iv, "ciphertext": ciphertext, "tag": tag}


def decrypt(
    name: str,
    key: bytes,
    trusted_signer_name: str = None,
) -> dict:
    """Verify the message signature against a trusted local Ed25519 key and decrypt with AES-256-GCM."""
    name = validate_name(name, "Encrypted message name")
    ensure_directories()

    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes.")

    (
        msg_name,
        iv,
        ciphertext,
        tag,
        signature,
        _embedded_public_key,
        signing_public_key_str,
    ) = load_ciphertext(name)

    if trusted_signer_name and trusted_signer_name.strip():
        trusted_signer_name = validate_name(
            trusted_signer_name, "Trusted Ed25519 signer name"
        )
        ed_keys = load_ed25519(trusted_signer_name)
        trusted_pub_key = ed_keys["public"]
        trusted_pub_str = ed_keys["public_str"]
        if trusted_pub_key is None:
            raise FileNotFoundError(
                f"Trusted Ed25519 public key '{trusted_signer_name}' not found in public_keys/."
            )
        signer_name = trusted_signer_name
    else:
        signer_name, trusted_pub_key = find_signer_locally(signing_public_key_str)
        trusted_pub_str = signing_public_key_str
        if trusted_pub_key is None:
            raise ValueError(
                "Untrusted signer: the message's signing public key was not found in public_keys/."
            )

    # Verify signature using the trusted local key (never blindly trust the embedded key)
    try:
        trusted_pub_key.verify(signature, iv + ciphertext + tag)
    except InvalidSignature as exc:
        raise ValueError(
            f"Signature verification failed against trusted signer '{signer_name}'."
        ) from exc

    decryptor = Cipher(
        algorithms.AES(key),
        modes.GCM(iv, tag),
    ).decryptor()

    try:
        plaintext_bytes = decryptor.update(ciphertext) + decryptor.finalize()
    except InvalidTag as exc:
        raise ValueError(
            "Decryption failed: invalid AES key or corrupted ciphertext/authentication tag."
        ) from exc

    plaintext_str = plaintext_bytes.decode("utf-8")

    data = {
        "signed by": f"{signer_name} ({trusted_pub_str.strip()})",
        "signer_name": signer_name,
        "plaintext": plaintext_str,
    }

    out_path = os.path.join("decrypted_messages", f"{msg_name}_decrypted_message.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)

    return data
