# Simple Message Encryption

A lightweight Python application for end-to-end encrypted and signed messaging. It combines **Ed25519** digital signatures, **X25519 + HKDF-SHA256** key exchange, and **AES-256-GCM** authenticated encryption, with both a **terminal CLI** and a **Tkinter desktop GUI**.

---

## Features

- **Identity & Signing Keys (`Ed25519`)** — Generate long-term signing keypairs to authenticate key exchanges and messages.
- **Authenticated Key Exchange (`X25519` + `HKDF-SHA256`)** — Sign X25519 public keys with Ed25519 and verify a peer's signature before deriving a 256-bit shared AES key.
- **Authenticated Encryption (`AES-256-GCM`)** — Encrypt messages with a unique 12-byte random IV and sign the full encrypted payload (`IV + ciphertext + GCM tag`).
- **Trusted Signer Verification** — Decryption only accepts signatures verified against a trusted local Ed25519 public key in `public_keys/`.
- **Two Interfaces** — Use either the interactive command-line menu (`cli.py`) or the desktop window (`interface.py`).

---

## Requirements & Installation

- **Python 3.10+** (includes `tkinter` on standard Windows/macOS installers; on Linux install `python3-tk` if using the GUI)
- **`cryptography`** library

Install the dependency:

```bash
pip install cryptography
```

---

## How to Run

### Option 1: Command-Line Interface (CLI)

```bash
python cli.py
```

### Option 2: Desktop GUI (Tkinter)

```bash
python interface.py
```

Both interfaces provide the exact same 5 actions:
1. Generate `ed25519` keypair
2. Generate `x25519` keypair
3. Derive shared secret
4. Encrypt message
5. Decrypt message

---

## Step-by-Step Walkthrough (Alice & Bob Example)

Follow these steps to exchange an encrypted message between two users, `alice` and `bob`:

### 1. Generate Ed25519 Identity Keypairs
Run **Generate ed25519 keypair** twice:
- Name: `alice`
- Name: `bob`

This saves their private keys in `private_keys/` and public keys in `public_keys/`.

### 2. Generate Signed X25519 Keypairs
Run **Generate x25519 keypair** for each user:
- X25519 key name: `alice` → Ed25519 signer key: `alice`
- X25519 key name: `bob` → Ed25519 signer key: `bob`

Each X25519 public key is signed by the user's Ed25519 private key so the peer can verify its authenticity.

### 3. Derive the Shared AES-256 Secret
Run **Derive shared secret** for Alice (and optionally for Bob—both sides derive the exact same key):
- Shared secret key name: `alice_bob`
- Your own X25519 key name: `alice`
- Peer's X25519 public key name: `bob`
- Peer's Ed25519 public key name (for verification): `bob`

The app verifies Bob's X25519 public key signature first, performs the X25519 Diffie-Hellman exchange, derives a 32-byte AES key via HKDF-SHA256, and saves it to `private_keys/alice_bob_shared_key.json`.

### 4. Encrypt a Message
Run **Encrypt message**:
- Encrypted message name: `hello`
- AES shared key name: `alice_bob`
- Ed25519 key name to sign the message: `alice`
- Message to encrypt: `Hello Bob!`

The signed, encrypted JSON payload is saved to `encrypted_messages/hello_encrypted_message.json`.

### 5. Decrypt & Verify the Message
Run **Decrypt message**:
- Encrypted message name: `hello`
- AES key name: `alice_bob`
- Expected signer Ed25519 key name: `alice` *(or leave blank to automatically match against trusted keys in `public_keys/`)*

The app verifies the signature against the trusted local public key, decrypts the message, displays the sender and plaintext, and saves the result to `decrypted_messages/hello_decrypted_message.json`.

---

## Project Structure

```text
.
├── cli.py                 # Interactive terminal menu interface
├── interface.py           # Tkinter desktop GUI interface
├── keys_generation.py     # Ed25519/X25519 key generation & HKDF shared-secret derivation
├── encrypt_decrypt.py     # AES-256-GCM encryption/decryption & Ed25519 signature verification
├── load_keys.py           # JSON key/ciphertext loading, directory setup, and name validation
├── private_keys/          # Stored private keys and derived AES shared secrets (auto-created)
├── public_keys/           # Stored public keys (auto-created)
├── encrypted_messages/    # Encrypted message JSON payloads (auto-created)
└── decrypted_messages/    # Decrypted message JSON outputs (auto-created)
```

---

## Security Notes

- **Trusted Keys Only**: Decryption rejects messages whose signing key does not exist in your local `public_keys/` folder, preventing attackers from substituting their own key in the payload.
- **Safe Filenames**: Key and message names only allow letters, numbers, `.`, `_`, and `-` to prevent invalid paths or directory traversal.
- **Local Key Storage**: Private keys and derived shared secrets are stored unencrypted on disk in `private_keys/` for simplicity and educational use—keep `private_keys/` private and out of version control.
