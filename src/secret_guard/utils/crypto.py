"""
Cryptographic utilities for Secret-Guard.

Provides AES-256-GCM encryption, PBKDF2 key derivation, and key management
utilities. All encryption uses industry-standard algorithms and best practices.
"""

import os
import hashlib
import base64
from typing import Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


# Key generation
def generate_encryption_key() -> bytes:
    """
    Generate random 32-byte encryption key for AES-256.

    Returns:
        32-byte random key suitable for AES-256-GCM

    Example:
        >>> key = generate_encryption_key()
        >>> len(key)
        32
    """
    return os.urandom(32)


def generate_salt() -> bytes:
    """
    Generate random 32-byte salt for PBKDF2.

    Returns:
        32-byte random salt

    Example:
        >>> salt = generate_salt()
        >>> len(salt)
        32
    """
    return os.urandom(32)


# Key derivation
def derive_key(password: str, salt: bytes, iterations: int = 100000) -> bytes:
    """
    Derive 32-byte encryption key from password using PBKDF2-HMAC-SHA256.

    This function uses PBKDF2 (Password-Based Key Derivation Function 2) with
    HMAC-SHA256 to securely derive an encryption key from a password. The
    iteration count is configurable but defaults to 100,000 to provide strong
    protection against brute-force attacks.

    Args:
        password: Master password to derive key from
        salt: 32-byte random salt (use generate_salt())
        iterations: Number of PBKDF2 iterations (default 100,000)

    Returns:
        32-byte derived key suitable for AES-256

    Raises:
        ValueError: If iterations < 10000 (too weak)

    Example:
        >>> salt = generate_salt()
        >>> key = derive_key("my-strong-password", salt)
        >>> len(key)
        32

    Security Notes:
        - Use a unique salt for each password
        - Higher iteration counts increase security but slow derivation
        - 100,000 iterations is reasonable for 2024
        - Same password + salt + iterations always produces same key
    """
    if iterations < 10000:
        raise ValueError(
            f"Iteration count too low ({iterations}). "
            "Use at least 10,000 for security."
        )

    return hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        iterations,
        dklen=32
    )


# AES-256-GCM encryption/decryption
def encrypt_aes_gcm(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt data using AES-256-GCM.

    AES-GCM provides authenticated encryption, meaning it ensures both
    confidentiality (encryption) and integrity (authentication). Each
    encryption uses a unique random nonce, so encrypting the same plaintext
    twice produces different ciphertexts.

    Format: [12-byte nonce][ciphertext+16-byte tag]

    Args:
        plaintext: Data to encrypt
        key: 32-byte encryption key

    Returns:
        Encrypted data with nonce prepended (12 + len(plaintext) + 16 bytes)

    Raises:
        ValueError: If key is not 32 bytes

    Example:
        >>> key = generate_encryption_key()
        >>> encrypted = encrypt_aes_gcm(b"secret data", key)
        >>> len(encrypted) >= 12 + 11 + 16  # nonce + plaintext + tag
        True

    Security Notes:
        - Each encryption uses a unique random 12-byte nonce
        - GCM provides authenticated encryption (detects tampering)
        - Same plaintext encrypted twice produces different ciphertext
        - Never reuse the same key+nonce combination
    """
    if len(key) != 32:
        raise ValueError(
            f"Key must be 32 bytes for AES-256, got {len(key)} bytes"
        )

    # Generate random 96-bit (12-byte) nonce
    # GCM mode uses 96-bit nonces for optimal performance
    nonce = os.urandom(12)

    # Create cipher and encrypt
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    # Return nonce + ciphertext (ciphertext includes 16-byte authentication tag)
    return nonce + ciphertext


def decrypt_aes_gcm(encrypted: bytes, key: bytes) -> bytes:
    """
    Decrypt data encrypted with AES-256-GCM.

    Args:
        encrypted: Encrypted data with nonce prepended
        key: 32-byte encryption key (must match encryption key)

    Returns:
        Decrypted plaintext

    Raises:
        ValueError: If key is wrong length or encrypted data too short
        InvalidTag: If authentication fails (wrong key or tampered data)

    Example:
        >>> key = generate_encryption_key()
        >>> encrypted = encrypt_aes_gcm(b"secret", key)
        >>> decrypted = decrypt_aes_gcm(encrypted, key)
        >>> decrypted
        b'secret'

    Security Notes:
        - Will raise InvalidTag if ciphertext has been tampered with
        - Will raise InvalidTag if wrong key is used
        - Failure to decrypt does not leak information about the key
    """
    if len(key) != 32:
        raise ValueError(
            f"Key must be 32 bytes for AES-256, got {len(key)} bytes"
        )

    if len(encrypted) < 12 + 16:
        raise ValueError(
            f"Encrypted data too short ({len(encrypted)} bytes). "
            "Must be at least 28 bytes (12-byte nonce + 16-byte tag)"
        )

    # Extract nonce and ciphertext
    nonce = encrypted[:12]
    ciphertext = encrypted[12:]

    # Decrypt and authenticate
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise InvalidTag(
            "Decryption failed: wrong key or tampered ciphertext"
        )


# Key management utilities
def hash_key_id(key: bytes) -> str:
    """
    Create SHA256 hash of key for identification.

    This allows creating a unique identifier for a key without exposing the
    key itself. Use this for logging and identification, never log keys!

    Args:
        key: Encryption key to hash

    Returns:
        Hex-encoded SHA256 hash (64 characters)

    Example:
        >>> key = generate_encryption_key()
        >>> key_hash = hash_key_id(key)
        >>> len(key_hash)
        64

    Security Notes:
        - Hash is one-way: cannot recover key from hash
        - Use this for logging instead of logging keys
        - Different keys produce different hashes (collision-resistant)
    """
    return hashlib.sha256(key).hexdigest()


def secure_zero_bytes(data: bytearray) -> None:
    """
    Securely zero out sensitive data in memory.

    Overwrites a bytearray with zeros to prevent sensitive data from
    remaining in memory after use. Note: Python's garbage collector may
    have made copies, so this is not a complete solution but reduces risk.

    Args:
        data: Bytearray to zero out (modified in-place)

    Example:
        >>> secret = bytearray(b"password")
        >>> secure_zero_bytes(secret)
        >>> secret
        bytearray(b'\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00')

    Security Notes:
        - Modifies the bytearray in-place
        - Does not guarantee all copies in memory are cleared
        - Use as part of defense-in-depth strategy
    """
    for i in range(len(data)):
        data[i] = 0


def encode_key_for_storage(key: bytes) -> str:
    """
    Base64 encode key for text storage.

    Converts binary key to ASCII text for storage in JSON, config files,
    or system keyrings that require text values.

    Args:
        key: Binary key to encode

    Returns:
        Base64-encoded key as ASCII string

    Example:
        >>> key = b"\\x00" * 32
        >>> encoded = encode_key_for_storage(key)
        >>> len(encoded)
        44
        >>> encoded
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
    """
    return base64.b64encode(key).decode('ascii')


def decode_key_from_storage(encoded: str) -> bytes:
    """
    Decode base64-encoded key from storage.

    Converts ASCII text back to binary key. Inverse of encode_key_for_storage().

    Args:
        encoded: Base64-encoded key

    Returns:
        Binary key

    Raises:
        ValueError: If encoded string is not valid base64

    Example:
        >>> key = generate_encryption_key()
        >>> encoded = encode_key_for_storage(key)
        >>> decoded = decode_key_from_storage(encoded)
        >>> decoded == key
        True
    """
    try:
        return base64.b64decode(encoded.encode('ascii'))
    except Exception as e:
        raise ValueError(f"Invalid base64-encoded key: {e}")


# Validation utilities
def validate_encryption_key(key: bytes) -> None:
    """
    Validate that a key is suitable for AES-256.

    Args:
        key: Key to validate

    Raises:
        ValueError: If key is not 32 bytes

    Example:
        >>> validate_encryption_key(generate_encryption_key())  # No error
        >>> validate_encryption_key(b"short")
        Traceback (most recent call last):
        ...
        ValueError: Key must be 32 bytes for AES-256, got 5 bytes
    """
    if len(key) != 32:
        raise ValueError(
            f"Key must be 32 bytes for AES-256, got {len(key)} bytes"
        )


def is_high_entropy(data: bytes, threshold: float = 4.5) -> bool:
    """
    Check if data has high entropy (appears random).

    Uses Shannon entropy to measure randomness. High entropy suggests
    data is already encrypted or is cryptographically random.

    Args:
        data: Data to check
        threshold: Entropy threshold (default 4.5 bits/byte)

    Returns:
        True if entropy >= threshold

    Example:
        >>> is_high_entropy(b"aaaaaaaa")  # Low entropy
        False
        >>> is_high_entropy(generate_encryption_key())  # High entropy
        True

    Note:
        - Entropy ranges from 0 (all same byte) to 8 (perfectly random)
        - 4.5 is a reasonable threshold for detecting encryption
        - English text typically has entropy around 3.5-4.5
    """
    import math

    if len(data) == 0:
        return False

    # Calculate byte frequency
    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1

    # Calculate Shannon entropy
    entropy = 0.0
    data_len = len(data)
    for count in byte_counts:
        if count == 0:
            continue
        probability = count / data_len
        entropy -= probability * math.log2(probability)

    return entropy >= threshold
