import base64
import json
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


class VaultError(Exception):
    """Raised when the encrypted vault cannot be opened or saved."""


class Vault:
    def __init__(self, file_path="vault.enc"):
        self.file_path = Path(file_path)
        self._key = None
        self._salt = None

    def exists(self):
        return self.file_path.exists()

    @staticmethod
    def _derive_key(master_password, salt):
        if len(master_password) < 12:
            raise VaultError("Use a master password with at least 12 characters.")
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        raw_key = kdf.derive(master_password.encode("utf-8"))
        return base64.urlsafe_b64encode(raw_key)

    def unlock(self, master_password):
        if self.exists():
            try:
                payload = json.loads(self.file_path.read_text(encoding="utf-8"))
                self._salt = base64.b64decode(payload["salt"])
                self._key = self._derive_key(master_password, self._salt)
                encrypted_data = payload["ciphertext"].encode("ascii")
                plaintext = Fernet(self._key).decrypt(encrypted_data)
                records = json.loads(plaintext.decode("utf-8"))
                if not isinstance(records, list):
                    raise VaultError("Vault data has an invalid format.")
                return records
            except (InvalidToken, KeyError, ValueError, json.JSONDecodeError):
                self._key = None
                self._salt = None
                raise VaultError("Could not unlock vault. Check the master password or vault file.")

        self._salt = secrets.token_bytes(16)
        self._key = self._derive_key(master_password, self._salt)
        self.save([])
        return []

    def save(self, records):
        if self._key is None or self._salt is None:
            raise VaultError("Unlock the vault before saving.")

        plaintext = json.dumps(records).encode("utf-8")
        encrypted_data = Fernet(self._key).encrypt(plaintext).decode("ascii")
        payload = {
            "salt": base64.b64encode(self._salt).decode("ascii"),
            "ciphertext": encrypted_data
        }

        self.file_path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self.file_path.with_suffix(".tmp")
        temporary_path.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(temporary_path, self.file_path)
