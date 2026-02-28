"""
Module: Encryption Layer
Simulates AES-256 encryption/decryption for log data at rest.
Enforces the Egyptian data sovereignty requirement that all
sensitive data must be encrypted before processing.
"""
import json
import base64
import os
from pathlib import Path
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config.settings import ENCRYPTED_DATA_DIR, ENCRYPTION_KEY_ENV_VAR


class EncryptionLayer:
    """
    Provides symmetric encryption for cloud log data.
    Uses Fernet (AES-128-CBC under the hood) as a safe, authenticated
    encryption scheme suitable for academic demonstration.
    For production CNI: upgrade to AES-256-GCM with HSM-managed keys.
    """

    def __init__(self, key: bytes | None = None):
        if key:
            self._fernet = Fernet(key)
            self._key = key
        else:
            self._key = self._load_or_generate_key()
            self._fernet = Fernet(self._key)

    def _load_or_generate_key(self) -> bytes:
        """Load key from environment or generate a new one."""
        env_key = os.environ.get(ENCRYPTION_KEY_ENV_VAR)
        if env_key:
            return env_key.encode()

        key_file = ENCRYPTED_DATA_DIR / ".enc_key"
        if key_file.exists():
            return key_file.read_bytes()

        key = Fernet.generate_key()
        key_file.write_bytes(key)
        print(f"[ENCRYPTION] Generated new encryption key → {key_file}")
        return key

    def encrypt_data(self, plaintext: str) -> bytes:
        """Encrypt a string and return ciphertext bytes."""
        return self._fernet.encrypt(plaintext.encode("utf-8"))

    def decrypt_data(self, ciphertext: bytes) -> str:
        """Decrypt ciphertext bytes and return plaintext string."""
        return self._fernet.decrypt(ciphertext).decode("utf-8")

    def encrypt_logs(self, logs: list[dict], output_filename: str = "encrypted_logs.bin") -> Path:
        """Encrypt entire log dataset and write to file."""
        plaintext = json.dumps(logs, ensure_ascii=False)
        ciphertext = self.encrypt_data(plaintext)

        output_path = ENCRYPTED_DATA_DIR / output_filename
        output_path.write_bytes(ciphertext)
        print(f"[ENCRYPTION] Encrypted {len(logs)} log entries → {output_path}")
        print(f"[ENCRYPTION] Plaintext: {len(plaintext):,} bytes | Ciphertext: {len(ciphertext):,} bytes")
        return output_path

    def decrypt_logs(self, encrypted_path: Path | str) -> list[dict]:
        """Read and decrypt log file, returning list of log dicts."""
        encrypted_path = Path(encrypted_path)
        ciphertext = encrypted_path.read_bytes()
        plaintext = self.decrypt_data(ciphertext)
        logs = json.loads(plaintext)
        print(f"[ENCRYPTION] Decrypted {len(logs)} log entries from {encrypted_path}")
        return logs

    @staticmethod
    def derive_key_from_password(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
        """
        Derive a Fernet-compatible key from a password using PBKDF2.
        Returns (key, salt) tuple.
        """
        if salt is None:
            salt = os.urandom(16)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=480000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key, salt

    def get_encryption_metadata(self) -> dict:
        """Return metadata about the encryption configuration."""
        return {
            "algorithm": "Fernet (AES-128-CBC + HMAC-SHA256)",
            "key_source": "environment" if os.environ.get(ENCRYPTION_KEY_ENV_VAR) else "local_file",
            "production_recommendation": "AES-256-GCM with HSM-managed keys",
            "compliance": "Egyptian NCA encryption-at-rest requirement",
        }


if __name__ == "__main__":
    enc = EncryptionLayer()
    print("[ENCRYPTION] Metadata:", json.dumps(enc.get_encryption_metadata(), indent=2))

    # Round-trip test
    test_data = "Sensitive Egyptian government cloud log data — القاهرة"
    encrypted = enc.encrypt_data(test_data)
    decrypted = enc.decrypt_data(encrypted)
    assert decrypted == test_data, "Round-trip encryption failed!"
    print("[ENCRYPTION] Round-trip test PASSED ✓")
