"""
Encrypted file-based key storage.

Provides password-protected key storage for environments where system keyring
is not available or desired. Keys are encrypted with AES-256-GCM using a
master key derived from a user password via PBKDF2.
"""

import os
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List

from .keyring import KeyManager, KeyInfo, KeyNotFoundError, KeyStorageError
from ..utils.crypto import (
    derive_key,
    generate_salt,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
    encode_key_for_storage,
    decode_key_from_storage,
)
from ..utils.file_utils import atomic_write, ensure_directory_exists


class FileBackend(KeyManager):
    """
    Encrypted file-based key storage.

    Master password → PBKDF2 → master key → encrypts storage keys

    File format (JSON):
    {
        "version": 1,
        "salt": "base64-encoded-salt",
        "iterations": 100000,
        "keys": {
            "current": {
                "encrypted": "base64-encoded-encrypted-key",
                "created": "2024-01-01T00:00:00",
                "backend": "file"
            },
            ...
        }
    }

    Advantages:
    - Works everywhere (no system dependencies)
    - Portable across machines
    - Can be version controlled (encrypted)

    Disadvantages:
    - Requires password entry
    - Password must be remembered
    - Less convenient than keyring

    Security:
    - Password never stored (only salt)
    - 100,000 PBKDF2 iterations (configurable)
    - AES-256-GCM authenticated encryption
    - File permissions: 0600 (owner read/write only)

    Example:
        >>> from pathlib import Path
        >>> manager = FileBackend(".secret-guard", "strong-password")
        >>> key = generate_encryption_key()
        >>> manager.save_key(key, "current")
        >>> loaded = manager.load_key("current")
        >>> loaded == key
        True
    """

    KEYFILE_NAME = "keyfile.enc"
    ITERATIONS = 100000

    def __init__(self, storage_path: str, password: str):
        """
        Initialize file backend.

        Args:
            storage_path: Directory for key storage
            password: Master password for key encryption

        Raises:
            ValueError: If password is empty
            KeyStorageError: If storage directory cannot be created

        Note:
            Creates storage directory with secure permissions (0700) if it
            doesn't exist.
        """
        if not password:
            raise ValueError("Password cannot be empty")

        self.storage_path = Path(storage_path)
        self.keyfile_path = self.storage_path / self.KEYFILE_NAME
        self.password = password

        # Create storage directory
        try:
            ensure_directory_exists(str(self.storage_path))
            self._ensure_secure_permissions()
        except Exception as e:
            raise KeyStorageError(f"Failed to create storage directory: {e}")

        # Load or initialize keyfile
        self.data = self._load_keyfile()

    def _ensure_secure_permissions(self):
        """
        Set secure permissions on storage directory (0700).

        Only the owner should be able to access the key storage.
        """
        if self.storage_path.exists():
            os.chmod(self.storage_path, 0o700)

    def _derive_master_key(self, salt: bytes) -> bytes:
        """
        Derive master encryption key from password.

        Args:
            salt: Salt for PBKDF2

        Returns:
            32-byte master key
        """
        return derive_key(self.password, salt, self.ITERATIONS)

    def _load_keyfile(self) -> dict:
        """
        Load and validate keyfile.

        If keyfile doesn't exist, creates new empty structure.

        Returns:
            Keyfile data dictionary

        Raises:
            KeyStorageError: If keyfile is corrupted
        """
        if not self.keyfile_path.exists():
            # Initialize new keyfile
            salt = generate_salt()
            return {
                'version': 1,
                'salt': encode_key_for_storage(salt),
                'iterations': self.ITERATIONS,
                'keys': {}
            }

        try:
            with open(self.keyfile_path, 'r') as f:
                data = json.load(f)

            # Validate structure
            if 'version' not in data or 'salt' not in data or 'keys' not in data:
                raise KeyStorageError(
                    "Invalid keyfile format (missing required fields)"
                )

            # Check version
            if data['version'] != 1:
                raise KeyStorageError(
                    f"Unsupported keyfile version: {data['version']}"
                )

            return data

        except json.JSONDecodeError as e:
            raise KeyStorageError(f"Failed to parse keyfile: {e}")
        except IOError as e:
            raise KeyStorageError(f"Failed to load keyfile: {e}")

    def _save_keyfile(self):
        """
        Save keyfile with atomic write and secure permissions.

        Raises:
            KeyStorageError: If save fails
        """
        try:
            content = json.dumps(self.data, indent=2)
            atomic_write(str(self.keyfile_path), content)

            # Set secure permissions (owner read/write only)
            os.chmod(self.keyfile_path, 0o600)

        except Exception as e:
            raise KeyStorageError(f"Failed to save keyfile: {e}")

    def save_key(self, key: bytes, key_id: str) -> None:
        """
        Save key to encrypted file.

        Process:
        1. Derive master key from password + salt
        2. Encrypt storage key with master key
        3. Store encrypted key in JSON file
        4. Save file atomically with secure permissions

        Args:
            key: 32-byte encryption key
            key_id: Key identifier

        Raises:
            ValueError: If key is not 32 bytes
            KeyStorageError: If encryption or save fails
        """
        if len(key) != 32:
            raise ValueError(
                f"Key must be 32 bytes for AES-256, got {len(key)} bytes"
            )

        try:
            # Get salt and derive master key
            salt = decode_key_from_storage(self.data['salt'])
            master_key = self._derive_master_key(salt)

            # Encrypt the storage key with master key
            encrypted_key = encrypt_aes_gcm(key, master_key)

            # Store encrypted key with metadata
            self.data['keys'][key_id] = {
                'encrypted': encode_key_for_storage(encrypted_key),
                'created': datetime.utcnow().isoformat(),
                'backend': 'file'
            }

            # Save atomically
            self._save_keyfile()

        except Exception as e:
            raise KeyStorageError(f"Failed to save key: {e}")

    def load_key(self, key_id: str) -> bytes:
        """
        Load and decrypt key from file.

        Process:
        1. Derive master key from password + salt
        2. Load encrypted key from JSON file
        3. Decrypt with master key
        4. Return decrypted storage key

        Args:
            key_id: Key identifier

        Returns:
            32-byte decrypted key

        Raises:
            KeyNotFoundError: If key not found
            KeyStorageError: If decryption fails (wrong password)
        """
        if key_id not in self.data['keys']:
            raise KeyNotFoundError(f"Key not found: {key_id}")

        try:
            # Get encrypted key
            encrypted = decode_key_from_storage(
                self.data['keys'][key_id]['encrypted']
            )

            # Derive master key
            salt = decode_key_from_storage(self.data['salt'])
            master_key = self._derive_master_key(salt)

            # Decrypt storage key
            return decrypt_aes_gcm(encrypted, master_key)

        except Exception as e:
            # Don't expose details about decryption failure
            # (could leak info about password strength)
            raise KeyStorageError(
                f"Failed to load key (wrong password or corrupted data?): {e}"
            )

    def delete_key(self, key_id: str) -> None:
        """
        Delete key from file.

        Args:
            key_id: Key identifier

        Raises:
            KeyStorageError: If save fails

        Note:
            Idempotent - doesn't raise error if key doesn't exist
        """
        if key_id in self.data['keys']:
            del self.data['keys'][key_id]
            self._save_keyfile()

    def key_exists(self, key_id: str) -> bool:
        """
        Check if key exists in file.

        Args:
            key_id: Key identifier

        Returns:
            True if key exists
        """
        return key_id in self.data['keys']

    def list_keys(self) -> List[KeyInfo]:
        """
        List all stored keys.

        Returns:
            List of KeyInfo objects
        """
        keys = []
        for key_id, meta in self.data['keys'].items():
            keys.append(KeyInfo(
                key_id=key_id,
                created=datetime.fromisoformat(meta['created']),
                backend='file',
                is_current=(key_id == 'current')
            ))
        return keys

    def change_password(self, new_password: str) -> None:
        """
        Change master password.

        Re-encrypts all stored keys with new password-derived key.

        Process:
        1. Decrypt all keys with old password
        2. Generate new salt
        3. Derive new master key from new password
        4. Re-encrypt all keys with new master key
        5. Save atomically

        Args:
            new_password: New master password

        Raises:
            ValueError: If new password is empty
            KeyStorageError: If re-encryption fails

        Warning:
            This operation is NOT atomic across power failures.
            Recommend backing up keyfile before password change.
        """
        if not new_password:
            raise ValueError("New password cannot be empty")

        try:
            # Decrypt all keys with old password
            decrypted_keys = {}
            for key_id in self.data['keys']:
                decrypted_keys[key_id] = self.load_key(key_id)

            # Generate new salt and derive new master key
            new_salt = generate_salt()
            new_master_key = derive_key(new_password, new_salt, self.ITERATIONS)

            # Re-encrypt all keys
            new_keys = {}
            for key_id, decrypted_key in decrypted_keys.items():
                encrypted = encrypt_aes_gcm(decrypted_key, new_master_key)
                new_keys[key_id] = {
                    'encrypted': encode_key_for_storage(encrypted),
                    'created': self.data['keys'][key_id]['created'],
                    'backend': 'file'
                }

            # Update data structure
            self.data['salt'] = encode_key_for_storage(new_salt)
            self.data['keys'] = new_keys
            self.password = new_password

            # Save atomically
            self._save_keyfile()

        except Exception as e:
            raise KeyStorageError(f"Failed to change password: {e}")

    def verify_password(self) -> bool:
        """
        Verify that current password is correct.

        Attempts to decrypt a key (if any exist) to test password.

        Returns:
            True if password is correct, False otherwise

        Note:
            If no keys exist, returns True (cannot verify)
        """
        if not self.data['keys']:
            # No keys to decrypt, assume password is correct
            return True

        try:
            # Try to decrypt the first key
            first_key_id = list(self.data['keys'].keys())[0]
            self.load_key(first_key_id)
            return True
        except KeyStorageError:
            return False

    def __repr__(self) -> str:
        """
        String representation that masks sensitive data.

        Security: Never exposes passwords or keys in repr/str.
        """
        num_keys = len(self.data.get('keys', {}))
        return (
            f"FileBackend(storage_path='{self.storage_path}', "
            f"password='[REDACTED]', "
            f"num_keys={num_keys})"
        )
