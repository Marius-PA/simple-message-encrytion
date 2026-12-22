import tkinter as tk
from tkinter import messagebox, simpledialog

from encrypt_decrypt import decrypt, encrypt
from keys_generation import (
    derive_shared_secret,
    generate_ed25519_keypair,
    generate_x25519_keypair,
)
from load_keys import load_aes_shared_key


class CryptoApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Simple Message Encryption")
        self.geometry("420x400")
        self.resizable(False, False)

        tk.Label(
            self,
            text="Simple Message Encryption",
            font=("Helvetica", 16, "bold"),
        ).pack(pady=15)

        self.make_button("Generate ed25519 keypair", self.gen_ed25519)
        self.make_button("Generate x25519 keypair", self.gen_x25519)
        self.make_button("Derive shared secret", self.derive_secret)
        self.make_button("Encrypt message", self.encrypt_message)
        self.make_button("Decrypt message", self.decrypt_message)
        self.make_button("Exit", self.destroy)

    def make_button(self, text, command):
        tk.Button(
            self,
            text=text,
            width=35,
            pady=5,
            command=command,
        ).pack(pady=4)

    # ---- Actions ----

    def gen_ed25519(self):
        try:
            name = simpledialog.askstring("ed25519", "Enter ed25519 key name:", parent=self)
            if not name:
                return
            generate_ed25519_keypair(name)
            messagebox.showinfo("Success", "ed25519 keypair generated ✅", parent=self)
        except Exception as e:
            messagebox.showerror("Error", str(e), parent=self)

    def gen_x25519(self):
        try:
            name = simpledialog.askstring("x25519", "Enter x25519 key name:", parent=self)
            if not name:
                return
            signer_name = simpledialog.askstring(
                "x25519",
                "Enter ed25519 private key name to sign this x25519 key:",
                parent=self,
            )
            if not signer_name:
                return
            generate_x25519_keypair(name=name, signer_name=signer_name)
            messagebox.showinfo("Success", "x25519 keypair generated ✅", parent=self)
        except Exception as e:
            messagebox.showerror("Error", str(e), parent=self)

    def derive_secret(self):
        try:
            name = simpledialog.askstring(
                "Shared secret", "Name for shared secret key:", parent=self
            )
            if not name:
                return
            own_x25519 = simpledialog.askstring(
                "Shared secret", "Your own x25519 key name:", parent=self
            )
            if not own_x25519:
                return
            peer_x25519 = simpledialog.askstring(
                "Shared secret", "Peer's x25519 public key name:", parent=self
            )
            if not peer_x25519:
                return
            peer_ed25519 = simpledialog.askstring(
                "Shared secret",
                "Peer's ed25519 public key name (for verification):",
                parent=self,
            )
            if not peer_ed25519:
                return

            derive_shared_secret(
                name=name,
                own_x25519_name=own_x25519,
                peer_x25519_name=peer_x25519,
                peer_ed25519_name=peer_ed25519,
            )
            messagebox.showinfo("Success", "Shared secret derived ✅", parent=self)
        except Exception as e:
            messagebox.showerror("Error", str(e), parent=self)

    def encrypt_message(self):
        try:
            msg_name = simpledialog.askstring(
                "Encrypt", "Encrypted message name:", parent=self
            )
            if not msg_name:
                return
            key_name = simpledialog.askstring(
                "Encrypt", "AES shared key name:", parent=self
            )
            if not key_name:
                return
            signer_name = simpledialog.askstring(
                "Encrypt", "ed25519 key name to sign the message:", parent=self
            )
            if not signer_name:
                return
            message = simpledialog.askstring(
                "Encrypt", "Message to encrypt:", parent=self
            )
            if message is None:
                return

            key = load_aes_shared_key(key_name)
            encrypt(
                name=msg_name,
                key=key,
                plaintext=message.encode("utf-8"),
                signer_name=signer_name,
            )
            messagebox.showinfo("Success", "Message encrypted ✅", parent=self)
        except Exception as e:
            messagebox.showerror("Encryption failed", str(e), parent=self)

    def decrypt_message(self):
        try:
            msg_name = simpledialog.askstring(
                "Decrypt", "Encrypted message name:", parent=self
            )
            if not msg_name:
                return
            key_name = simpledialog.askstring(
                "Decrypt", "AES shared key name:", parent=self
            )
            if not key_name:
                return
            trusted_signer = simpledialog.askstring(
                "Decrypt",
                "Expected signer ed25519 key name (leave blank to auto-match local public_keys/):",
                parent=self,
            )
            if trusted_signer is None:
                return

            key = load_aes_shared_key(key_name)
            result = decrypt(
                name=msg_name,
                key=key,
                trusted_signer_name=trusted_signer.strip() or None,
            )
            messagebox.showinfo(
                "Success",
                f"Message decrypted ✅\n"
                f"Signed by: {result['signer_name']}\n"
                f"Plaintext: {result['plaintext']}\n\n"
                f"Saved to decrypted_messages/{msg_name}_decrypted_message.json",
                parent=self,
            )
        except Exception as e:
            messagebox.showerror("Decryption failed", str(e), parent=self)


if __name__ == "__main__":
    app = CryptoApp()
    app.mainloop()
