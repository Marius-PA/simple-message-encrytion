from encrypt_decrypt import decrypt, encrypt
from keys_generation import (
    derive_shared_secret,
    generate_ed25519_keypair,
    generate_x25519_keypair,
)
from load_keys import load_aes_shared_key


def main() -> None:
    while True:
        try:
            choose_action = input(
                "\nChoose an action:\n"
                "1. Generate ed25519 keypair\n"
                "2. Generate x25519 keypair\n"
                "3. Derive shared secret\n"
                "4. Encrypt message\n"
                "5. Decrypt message\n"
                "6. Exit\n\n"
                "[!] Choice: "
            ).strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[+] Bye")
            break

        if choose_action == "1":
            try:
                name = input("Enter a name for the ed25519 key: ")
                generate_ed25519_keypair(name=name)
                print("[+] Key generation successful ✅")
            except Exception as e:
                print(f"[-] Error generating ed25519 keypair: {e}")

        elif choose_action == "2":
            try:
                name = input("Enter a name for the x25519 key: ")
                signer_name = input(
                    "Enter the name of the ed25519 private key to sign the x25519 public key: "
                )
                generate_x25519_keypair(name=name, signer_name=signer_name)
                print("[+] Key generation successful ✅")
            except Exception as e:
                print(f"[-] Error generating x25519 keypair: {e}")

        elif choose_action == "3":
            try:
                name = input("Enter a name for the shared secret key: ")
                own_x25519_name = input("Enter your own x25519 key name: ")
                peer_x25519_name = input("Enter the peer's x25519 public key name: ")
                peer_ed25519_name = input(
                    "Enter the peer's ed25519 public key name (to verify their x25519 key): "
                )
                derive_shared_secret(
                    name=name,
                    own_x25519_name=own_x25519_name,
                    peer_x25519_name=peer_x25519_name,
                    peer_ed25519_name=peer_ed25519_name,
                )
                print("[+] Shared secret derived successfully ✅")
            except Exception as e:
                print(f"[-] Error deriving shared secret: {e}")

        elif choose_action == "4":
            try:
                msg_name = input("Enter a name for the encrypted message: ")
                aes_key_name = input("Enter the name of the AES shared key for encryption: ")
                signer_name = input("Enter the name of the ed25519 key to sign the message: ")
                plaintext = input("Enter a message to encrypt: ").encode("utf-8")
                encrypt(
                    name=msg_name,
                    key=load_aes_shared_key(aes_key_name),
                    plaintext=plaintext,
                    signer_name=signer_name,
                )
                print("[+] Encryption successful ✅")
            except Exception as e:
                print("[-] Encryption failed ❌")
                print(f"Error encrypting message: {e}")

        elif choose_action == "5":
            try:
                msg_name = input("Enter the name of the encrypted message to retrieve: ")
                aes_key_name = input("Enter the name of the AES key to use for decryption: ")
                trusted_signer = input(
                    "Enter expected signer's ed25519 key name (leave blank to auto-match local public_keys/): "
                ).strip() or None
                result = decrypt(
                    name=msg_name,
                    key=load_aes_shared_key(aes_key_name),
                    trusted_signer_name=trusted_signer,
                )
                print(f"[+] Decryption successful ✅ (signed by: {result['signer_name']})")
                print(f"[+] Plaintext: {result['plaintext']}")
            except Exception as e:
                print("[-] Decryption failed ❌")
                print(f"Error decrypting message: {e}")

        elif choose_action == "6":
            print("[+] Bye")
            break

        else:
            print("[-] Invalid choice. Please enter a number from 1 to 6.")


if __name__ == "__main__":
    main()
