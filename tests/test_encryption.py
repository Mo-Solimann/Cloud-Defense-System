"""Tests for Encryption Module"""
import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from modules.encryption import EncryptionLayer


def test_encrypt_decrypt_roundtrip():
    enc = EncryptionLayer()
    plaintext = "Sensitive Egyptian government cloud data — القاهرة"
    encrypted = enc.encrypt_data(plaintext)
    decrypted = enc.decrypt_data(encrypted)
    assert decrypted == plaintext


def test_encrypted_differs_from_plaintext():
    enc = EncryptionLayer()
    plaintext = "test data"
    encrypted = enc.encrypt_data(plaintext)
    assert encrypted != plaintext.encode()


def test_encrypt_logs_roundtrip():
    enc = EncryptionLayer()
    test_logs = [{"event": "test", "id": 1}, {"event": "test2", "id": 2}]
    output_path = enc.encrypt_logs(test_logs, "test_encrypted.bin")
    assert output_path.exists()
    decrypted_logs = enc.decrypt_logs(output_path)
    assert len(decrypted_logs) == 2
    assert decrypted_logs[0]["event"] == "test"
    # Cleanup
    output_path.unlink(missing_ok=True)


def test_key_derivation():
    key, salt = EncryptionLayer.derive_key_from_password("test_password")
    assert len(key) > 0
    assert len(salt) == 16
    # Same password + salt = same key
    key2, _ = EncryptionLayer.derive_key_from_password("test_password", salt)
    assert key == key2


def test_encryption_metadata():
    enc = EncryptionLayer()
    meta = enc.get_encryption_metadata()
    assert "algorithm" in meta
    assert "compliance" in meta
