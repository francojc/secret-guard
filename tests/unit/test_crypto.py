"""
Unit tests for cryptographic utilities.

Tests key generation, PBKDF2 derivation, AES-256-GCM encryption/decryption,
and utility functions.
"""

import pytest
from cryptography.exceptions import InvalidTag
from secret_guard.utils.crypto import (
    generate_encryption_key,
    generate_salt,
    derive_key,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
    hash_key_id,
    secure_zero_bytes,
    encode_key_for_storage,
    decode_key_from_storage,
    validate_encryption_key,
    is_high_entropy,
)


class TestKeyGeneration:
    """Test key and salt generation functions."""

    def test_generate_encryption_key_length(self):
        """Test that generated keys are 32 bytes."""
        key = generate_encryption_key()
        assert len(key) == 32
        assert isinstance(key, bytes)

    def test_generate_encryption_key_uniqueness(self):
        """Test that each generated key is unique."""
        keys = [generate_encryption_key() for _ in range(10)]
        # All keys should be different
        assert len(set(keys)) == 10

    def test_generate_salt_length(self):
        """Test that generated salts are 32 bytes."""
        salt = generate_salt()
        assert len(salt) == 32
        assert isinstance(salt, bytes)

    def test_generate_salt_uniqueness(self):
        """Test that each generated salt is unique."""
        salts = [generate_salt() for _ in range(10)]
        # All salts should be different
        assert len(set(salts)) == 10


class TestKeyDerivation:
    """Test PBKDF2 key derivation."""

    def test_derive_key_length(self):
        """Test that derived keys are 32 bytes."""
        salt = generate_salt()
        key = derive_key("password", salt)
        assert len(key) == 32

    def test_derive_key_deterministic(self):
        """Test that same inputs produce same key."""
        salt = generate_salt()
        password = "test-password-123"

        key1 = derive_key(password, salt, iterations=10000)
        key2 = derive_key(password, salt, iterations=10000)

        assert key1 == key2

    def test_derive_key_different_passwords(self):
        """Test that different passwords produce different keys."""
        salt = generate_salt()

        key1 = derive_key("password1", salt)
        key2 = derive_key("password2", salt)

        assert key1 != key2

    def test_derive_key_different_salts(self):
        """Test that different salts produce different keys."""
        password = "same-password"

        key1 = derive_key(password, generate_salt())
        key2 = derive_key(password, generate_salt())

        assert key1 != key2

    def test_derive_key_different_iterations(self):
        """Test that different iteration counts produce different keys."""
        salt = generate_salt()
        password = "password"

        key1 = derive_key(password, salt, iterations=10000)
        key2 = derive_key(password, salt, iterations=20000)

        assert key1 != key2

    def test_derive_key_minimum_iterations(self):
        """Test that too few iterations raises error."""
        salt = generate_salt()

        with pytest.raises(ValueError, match="Iteration count too low"):
            derive_key("password", salt, iterations=5000)

    def test_derive_key_unicode_password(self):
        """Test key derivation with Unicode passwords."""
        salt = generate_salt()
        password = "пароль-中文-🔐"

        key = derive_key(password, salt)
        assert len(key) == 32


class TestAESEncryption:
    """Test AES-256-GCM encryption and decryption."""

    def test_encrypt_decrypt_roundtrip(self):
        """Test that encryption followed by decryption returns original."""
        key = generate_encryption_key()
        plaintext = b"This is a secret message"

        encrypted = encrypt_aes_gcm(plaintext, key)
        decrypted = decrypt_aes_gcm(encrypted, key)

        assert decrypted == plaintext

    def test_encrypt_produces_different_ciphertext(self):
        """Test that encrypting same plaintext twice produces different results."""
        key = generate_encryption_key()
        plaintext = b"same message"

        ciphertext1 = encrypt_aes_gcm(plaintext, key)
        ciphertext2 = encrypt_aes_gcm(plaintext, key)

        # Different ciphertexts (due to different nonces)
        assert ciphertext1 != ciphertext2

        # But both decrypt to same plaintext
        assert decrypt_aes_gcm(ciphertext1, key) == plaintext
        assert decrypt_aes_gcm(ciphertext2, key) == plaintext

    def test_encrypt_empty_plaintext(self):
        """Test encrypting empty data."""
        key = generate_encryption_key()
        plaintext = b""

        encrypted = encrypt_aes_gcm(plaintext, key)
        decrypted = decrypt_aes_gcm(encrypted, key)

        assert decrypted == plaintext

    def test_encrypt_large_plaintext(self):
        """Test encrypting large data."""
        key = generate_encryption_key()
        plaintext = b"x" * 1000000  # 1 MB

        encrypted = encrypt_aes_gcm(plaintext, key)
        decrypted = decrypt_aes_gcm(encrypted, key)

        assert decrypted == plaintext

    def test_encrypt_unicode_plaintext(self):
        """Test encrypting Unicode text."""
        key = generate_encryption_key()
        plaintext = "Hello 世界 🌍".encode('utf-8')

        encrypted = encrypt_aes_gcm(plaintext, key)
        decrypted = decrypt_aes_gcm(encrypted, key)

        assert decrypted == plaintext

    def test_encrypt_wrong_key_length(self):
        """Test that wrong key length raises error."""
        short_key = b"short"

        with pytest.raises(ValueError, match="Key must be 32 bytes"):
            encrypt_aes_gcm(b"data", short_key)

    def test_decrypt_wrong_key_length(self):
        """Test that wrong key length raises error during decryption."""
        short_key = b"short"

        with pytest.raises(ValueError, match="Key must be 32 bytes"):
            decrypt_aes_gcm(b"data", short_key)

    def test_decrypt_wrong_key(self):
        """Test that decryption with wrong key fails."""
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()
        plaintext = b"secret"

        encrypted = encrypt_aes_gcm(plaintext, key1)

        with pytest.raises(InvalidTag):
            decrypt_aes_gcm(encrypted, key2)

    def test_decrypt_tampered_ciphertext(self):
        """Test that tampered ciphertext is detected."""
        key = generate_encryption_key()
        plaintext = b"original message"

        encrypted = encrypt_aes_gcm(plaintext, key)

        # Tamper with ciphertext (flip a bit in the middle)
        tampered = bytearray(encrypted)
        tampered[len(tampered) // 2] ^= 0x01
        tampered = bytes(tampered)

        with pytest.raises(InvalidTag):
            decrypt_aes_gcm(tampered, key)

    def test_decrypt_short_ciphertext(self):
        """Test that too-short ciphertext raises error."""
        key = generate_encryption_key()

        with pytest.raises(ValueError, match="Encrypted data too short"):
            decrypt_aes_gcm(b"short", key)

    def test_encrypted_size(self):
        """Test that encrypted data has expected size."""
        key = generate_encryption_key()
        plaintext = b"test"

        encrypted = encrypt_aes_gcm(plaintext, key)

        # Should be: 12 bytes (nonce) + len(plaintext) + 16 bytes (tag)
        expected_size = 12 + len(plaintext) + 16
        assert len(encrypted) == expected_size


class TestKeyUtilities:
    """Test key management utility functions."""

    def test_hash_key_id_length(self):
        """Test that key hash is 64 characters (SHA256)."""
        key = generate_encryption_key()
        key_hash = hash_key_id(key)

        assert len(key_hash) == 64
        assert isinstance(key_hash, str)

    def test_hash_key_id_deterministic(self):
        """Test that same key produces same hash."""
        key = generate_encryption_key()

        hash1 = hash_key_id(key)
        hash2 = hash_key_id(key)

        assert hash1 == hash2

    def test_hash_key_id_different_keys(self):
        """Test that different keys produce different hashes."""
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()

        hash1 = hash_key_id(key1)
        hash2 = hash_key_id(key2)

        assert hash1 != hash2

    def test_secure_zero_bytes(self):
        """Test that bytearray is zeroed out."""
        data = bytearray(b"sensitive data")
        original_length = len(data)

        secure_zero_bytes(data)

        assert len(data) == original_length
        assert all(byte == 0 for byte in data)

    def test_encode_decode_key_roundtrip(self):
        """Test that encoding and decoding returns original key."""
        key = generate_encryption_key()

        encoded = encode_key_for_storage(key)
        decoded = decode_key_from_storage(encoded)

        assert decoded == key

    def test_encode_key_produces_ascii(self):
        """Test that encoded key is ASCII text."""
        key = generate_encryption_key()
        encoded = encode_key_for_storage(key)

        assert isinstance(encoded, str)
        assert encoded.isascii()

    def test_decode_invalid_base64(self):
        """Test that invalid base64 raises error."""
        with pytest.raises(ValueError, match="Invalid base64-encoded key"):
            decode_key_from_storage("not-valid-base64!!!")

    def test_validate_encryption_key_valid(self):
        """Test that valid key passes validation."""
        key = generate_encryption_key()
        # Should not raise
        validate_encryption_key(key)

    def test_validate_encryption_key_wrong_length(self):
        """Test that wrong-length key fails validation."""
        with pytest.raises(ValueError, match="Key must be 32 bytes"):
            validate_encryption_key(b"short")


class TestEntropyCheck:
    """Test entropy checking utility."""

    def test_is_high_entropy_random_data(self):
        """Test that random data has high entropy."""
        random_data = generate_encryption_key()
        assert is_high_entropy(random_data)

    def test_is_high_entropy_low_entropy_data(self):
        """Test that repetitive data has low entropy."""
        low_entropy_data = b"aaaaaaaaaaaaaaaa"
        assert not is_high_entropy(low_entropy_data)

    def test_is_high_entropy_english_text(self):
        """Test that English text has moderate entropy."""
        english_text = b"The quick brown fox jumps over the lazy dog"
        # English text entropy is borderline, depends on threshold
        # Default threshold 4.5 should classify it as low
        assert not is_high_entropy(english_text)

    def test_is_high_entropy_empty_data(self):
        """Test that empty data is not considered high entropy."""
        assert not is_high_entropy(b"")

    def test_is_high_entropy_custom_threshold(self):
        """Test entropy check with custom threshold."""
        data = b"abc123xyz789"  # Moderate entropy

        # With low threshold, should be high entropy
        assert is_high_entropy(data, threshold=3.0)

        # With high threshold, should be low entropy
        assert not is_high_entropy(data, threshold=6.0)


class TestPropertyBased:
    """Property-based tests using hypothesis."""

    def test_any_bytes_encrypt_decrypt(self):
        """Test that any bytes can be encrypted and decrypted."""
        # This would use hypothesis if installed, for now use examples
        key = generate_encryption_key()

        test_cases = [
            b"",
            b"a",
            b"test",
            b"\x00\x01\x02\xff",
            b"x" * 1000,
            "Unicode: 中文 🔐".encode('utf-8'),
        ]

        for plaintext in test_cases:
            encrypted = encrypt_aes_gcm(plaintext, key)
            decrypted = decrypt_aes_gcm(encrypted, key)
            assert decrypted == plaintext

    def test_key_derivation_always_32_bytes(self):
        """Test that key derivation always produces 32-byte keys."""
        test_passwords = ["password", "p", "very-long-password" * 10, "🔐"]
        iterations_list = [10000, 50000, 100000, 200000]

        for password in test_passwords:
            for iterations in iterations_list:
                salt = generate_salt()
                key = derive_key(password, salt, iterations)
                assert len(key) == 32
