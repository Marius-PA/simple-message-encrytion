import base64
import json
import os
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from load_keys import (
    ensure_directories,
    load_ed25519,
    load_x25519,
    validate_name,
)


def generate_ed25519_keypair(name: str) -> None:
    """Generate an Ed25519 signing keypair and save private/public JSON files."""
    name = validate_name(name, "Ed25519 key name")
    ensure_directories()

    # --- PRIVATE KEY (PEM, PKCS8) ---
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # --- PUBLIC KEY (PEM, SubjectPublicKeyInfo) ---
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path = os.path.join("private_keys", f"{name}_ed25519_private.json")
    pub_path = os.path.join("public_keys", f"{name}_ed25519_public.json")

    with open(priv_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "algorithm": "ed25519",
                "name": name,
                "private_key": private_bytes.decode("utf-8"),
            },
            f,
            indent=2,
        )

    with open(pub_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "algorithm": "ed25519",
                "name": name,
                "public_key": public_bytes.decode("utf-8"),
            },
            f,
            indent=2,
        )


def generate_x25519_keypair(name: str, signer_name: str) -> None:
    """Generate an X25519 keypair and sign its public key with an Ed25519 private key."""
    name = validate_name(name, "X25519 key name")
    signer_name = validate_name(signer_name, "Ed25519 signer key name")
    ensure_directories()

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

    private_key = X25519PrivateKey.generate()
    public_key = private_key.public_key()

    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    signature = ed_priv.sign(public_bytes)

    priv_path = os.path.join("private_keys", f"{name}_x25519_private.json")
    pub_path = os.path.join("public_keys", f"{name}_x25519_public.json")

    with open(priv_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "algorithm": "X25519",
                "name": name,
                "private_key": base64.b64encode(private_bytes).decode("utf-8"),
            },
            f,
            indent=2,
        )

    with open(pub_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "algorithm": "X25519",
                "name": name,
                "signing_public_key": ed_pub_str,
                "signature": base64.b64encode(signature).decode("utf-8"),
                "public_key": base64.b64encode(public_bytes).decode("utf-8"),
            },
            f,
            indent=2,
        )


def derive_shared_secret(
    name: str,
    own_x25519_name: str,
    peer_x25519_name: str,
    peer_ed25519_name: str,
) -> bytes:
    """Verify the peer's signed X25519 public key and derive a 256-bit AES shared key."""
    name = validate_name(name, "Shared secret key name")
    own_x25519_name = validate_name(own_x25519_name, "Own X25519 key name")
    peer_x25519_name = validate_name(peer_x25519_name, "Peer X25519 key name")
    peer_ed25519_name = validate_name(peer_ed25519_name, "Peer Ed25519 public key name")
    ensure_directories()

    own_keys = load_x25519(own_x25519_name)
    if own_keys["private"] is None:
        raise FileNotFoundError(
            f"Own X25519 private key '{own_x25519_name}' not found in private_keys/."
        )

    peer_keys = load_x25519(peer_x25519_name)
    if peer_keys["public"] is None or peer_keys["public_bytes"] is None:
        raise FileNotFoundError(
            f"Peer X25519 public key '{peer_x25519_name}' not found in public_keys/."
        )
    if peer_keys["signature"] is None:
        raise ValueError(
            f"Peer X25519 public key '{peer_x25519_name}' is missing a signature."
        )

    peer_ed_keys = load_ed25519(peer_ed25519_name)
    if peer_ed_keys["public"] is None:
        raise FileNotFoundError(
            f"Peer Ed25519 public key '{peer_ed25519_name}' not found in public_keys/."
        )

    # Verify peer's X25519 public key signature BEFORE performing key exchange
    try:
        peer_ed_keys["public"].verify(
            peer_keys["signature"],
            peer_keys["public_bytes"],
        )
    except InvalidSignature as exc:
        raise ValueError(
            f"Signature verification failed for peer X25519 key '{peer_x25519_name}' "
            f"using Ed25519 public key '{peer_ed25519_name}'."
        ) from exc

    # Perform X25519 Diffie-Hellman exchange
    shared_key = own_keys["private"].exchange(peer_keys["public"])

    # Derive a 32-byte AES-256 key using HKDF-SHA256
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"handshake data",
    ).derive(shared_key)

    data = {
        "algorithm": "AES-256-GCM",
        "name": name,
        "own_x25519": own_x25519_name,
        "peer_x25519": peer_x25519_name,
        "verified_by_ed25519": peer_ed25519_name,
        "secret_shared_key": base64.b64encode(derived_key).decode("utf-8"),
    }

    out_path = os.path.join("private_keys", f"{name}_shared_key.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    return derived_key
