"""
Key management with multiple storage backends.

Provides abstract KeyManager interface and implementations for:
- System keyring (macOS Keychain, Linux Secret Service, Windows Credential Manager)
- Environment variables (CI/CD only, read-only)

File backend is in separate module (file_backend.py).
"""

import os
import json
import uuid
from abc import ABC, abstractmethod
from typing import List, Optional
from dataclasses import dataclass
from datetime import datetime

import keyring
from keyring.errors import KeyringError

from ..utils.crypto import (
    encode_key_for_storage,
    decode_key_from_storage,
    generate_encryption_key,
)


# ============================================================================
# Exceptions
# ============================================================================

class KeyNotFoundError(Exception):
    """Raised when requested key is not found in storage."""
    pass


class KeyStorageError(Exception):
    """Raised when key storage operation fails."""
    pass


class KeyringNotAvailableError(Exception):
    """Raised when system keyring is not accessible."""
    pass


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class KeyInfo:
    """
    Information about a stored encryption key.

    Attributes:
        key_id: Unique identifier for the key
        created: When the key was created
        backend: Storage backend name ("keyring", "file", "env")
        is_current: Whether this is the current active key
    """
    key_id: str
    created: datetime
    backend: str
    is_current: bool = False


# ============================================================================
# Abstract Base Class
# ============================================================================

class KeyManager(ABC):
    """
    Abstract interface for encryption key storage.

    Implementations must provide secure storage and retrieval of 32-byte
    AES-256 encryption keys. Keys are identified by string IDs, with
    "current" being a special ID for the active encryption key.

    Security requirements:
    - Keys must never be logged or exposed in error messages
    - Storage must be encrypted or use OS-level secure storage
    - Failed operations must not leak key material

    Example:
        >>> manager = KeyringBackend()
        >>> key = generate_encryption_key()
        >>> manager.save_key(key, "current")
        >>> loaded = manager.load_key("current")
        >>> loaded == key
        True
    """

    @abstractmethod
    def save_key(self, key: bytes, key_id: str) -> None:
        """
        Store encryption key.

        Args:
            key: 32-byte encryption key
            key_id: Unique identifier for the key

        Raises:
            ValueError: If key is not 32 bytes
            KeyStorageError: If save operation fails
        """
        pass

    @abstractmethod
    def load_key(self, key_id: str) -> bytes:
        """
        Retrieve encryption key.

        Args:
            key_id: Key identifier

        Returns:
            32-byte encryption key

        Raises:
            KeyNotFoundError: If key doesn't exist
            KeyStorageError: If load operation fails
        """
        pass

    @abstractmethod
    def delete_key(self, key_id: str) -> None:
        """
        Remove encryption key from storage.

        Args:
            key_id: Key identifier

        Raises:
            KeyStorageError: If delete operation fails

        Note:
            Should not raise error if key doesn't exist (idempotent)
        """
        pass

    @abstractmethod
    def list_keys(self) -> List[KeyInfo]:
        """
        List all stored keys.

        Returns:
            List of KeyInfo objects for all stored keys
        """
        pass

    @abstractmethod
    def key_exists(self, key_id: str) -> bool:
        """
        Check if key exists in storage.

        Args:
            key_id: Key identifier

        Returns:
            True if key exists, False otherwise
        """
        pass


# ============================================================================
# Keyring Backend
# ============================================================================

class KeyringBackend(KeyManager):
    """
    System keyring-based key storage.

    Uses platform-specific secure storage:
    - macOS: Keychain
    - Linux: Secret Service API (GNOME Keyring, KWallet)
    - Windows: Credential Manager

    Advantages:
    - No password required (uses OS authentication)
    - Encrypted by OS
    - Integrated with system security

    Disadvantages:
    - Not available in headless/CI environments
    - Platform-dependent behavior

    Example:
        >>> try:
        ...     manager = KeyringBackend()
        ...     key = generate_encryption_key()
        ...     manager.save_key(key, "test-key")
        ... except KeyringNotAvailableError:
        ...     print("Keyring not available, use FileBackend")
    """

    SERVICE_NAME = "secret-guard"
    METADATA_KEY = "secret-guard-metadata"

    def __init__(self):
        """
        Initialize keyring backend.

        Raises:
            KeyringNotAvailableError: If system keyring is not available
        """
        # Verify keyring is available
        try:
            backend = keyring.get_keyring()
            if backend is None:
                raise KeyringNotAvailableError("No keyring backend available")

            # Check for "fail" keyring (placeholder when real keyring unavailable)
            backend_name = str(type(backend).__name__).lower()
            if "fail" in backend_name or "null" in backend_name:
                raise KeyringNotAvailableError(
                    f"Keyring backend not functional: {type(backend).__name__}"
                )

        except KeyringError as e:
            raise KeyringNotAvailableError(f"Keyring error: {e}")

        self.metadata = self._load_metadata()

    def save_key(self, key: bytes, key_id: str) -> None:
        """
        Save key to system keyring.

        Args:
            key: 32-byte encryption key
            key_id: Key identifier

        Raises:
            ValueError: If key is not 32 bytes
            KeyStorageError: If keyring operation fails
        """
        if len(key) != 32:
            raise ValueError(
                f"Key must be 32 bytes for AES-256, got {len(key)} bytes"
            )

        try:
            # Encode key for text storage
            encoded = encode_key_for_storage(key)

            # Save to keyring
            keyring.set_password(self.SERVICE_NAME, key_id, encoded)

            # Update metadata
            self.metadata[key_id] = {
                'created': datetime.utcnow().isoformat(),
                'backend': 'keyring'
            }
            self._save_metadata()

        except KeyringError as e:
            raise KeyStorageError(f"Failed to save key to keyring: {e}")

    def load_key(self, key_id: str) -> bytes:
        """
        Load key from system keyring.

        Args:
            key_id: Key identifier

        Returns:
            32-byte encryption key

        Raises:
            KeyNotFoundError: If key not found
            KeyStorageError: If keyring operation fails
        """
        try:
            encoded = keyring.get_password(self.SERVICE_NAME, key_id)

            if encoded is None:
                raise KeyNotFoundError(f"Key not found: {key_id}")

            return decode_key_from_storage(encoded)

        except KeyringError as e:
            raise KeyStorageError(f"Failed to load key from keyring: {e}")

    def delete_key(self, key_id: str) -> None:
        """
        Delete key from keyring.

        Args:
            key_id: Key identifier

        Raises:
            KeyStorageError: If keyring operation fails
        """
        try:
            keyring.delete_password(self.SERVICE_NAME, key_id)

            # Remove from metadata
            if key_id in self.metadata:
                del self.metadata[key_id]
                self._save_metadata()

        except KeyringError as e:
            # Don't raise error if key doesn't exist (idempotent)
            if "not found" not in str(e).lower():
                raise KeyStorageError(f"Failed to delete key from keyring: {e}")

    def key_exists(self, key_id: str) -> bool:
        """
        Check if key exists in keyring.

        Args:
            key_id: Key identifier

        Returns:
            True if key exists, False otherwise
        """
        try:
            password = keyring.get_password(self.SERVICE_NAME, key_id)
            return password is not None
        except KeyringError:
            return False

    def list_keys(self) -> List[KeyInfo]:
        """
        List all stored keys.

        Returns:
            List of KeyInfo objects

        Note:
            Relies on metadata since keyring doesn't provide key enumeration
        """
        keys = []
        for key_id, meta in self.metadata.items():
            keys.append(KeyInfo(
                key_id=key_id,
                created=datetime.fromisoformat(meta['created']),
                backend='keyring',
                is_current=(key_id == 'current')
            ))
        return keys

    def _load_metadata(self) -> dict:
        """
        Load key metadata from keyring.

        Metadata tracks which keys exist since keyring doesn't support
        key enumeration. Stored as JSON in special metadata key.

        Returns:
            Dictionary mapping key_id -> metadata
        """
        try:
            data = keyring.get_password(self.SERVICE_NAME, self.METADATA_KEY)
            if data:
                return json.loads(data)
        except (KeyringError, json.JSONDecodeError):
            pass
        return {}

    def _save_metadata(self) -> None:
        """
        Save key metadata to keyring.

        Raises:
            KeyStorageError: If save fails
        """
        try:
            keyring.set_password(
                self.SERVICE_NAME,
                self.METADATA_KEY,
                json.dumps(self.metadata)
            )
        except KeyringError as e:
            raise KeyStorageError(f"Failed to save metadata: {e}")


# ============================================================================
# Environment Variable Backend
# ============================================================================

class EnvBackend(KeyManager):
    """
    Environment variable-based key storage (READ-ONLY).

    For CI/CD and automated environments only. Keys must be set externally.

    Variable format: SECRET_GUARD_KEY_<KEY_ID>
    Example: SECRET_GUARD_KEY_CURRENT contains the current encryption key

    Advantages:
    - Works in any environment
    - Simple integration with CI/CD systems
    - No dependencies

    Disadvantages:
    - Less secure (visible in process listings)
    - Read-only (cannot create new keys)
    - Keys visible in environment

    Security Warning:
        Environment variables are less secure than keyring or file storage.
        Only use in automated environments where alternatives aren't available.
        Never use for long-lived keys or production secrets.

    Example:
        >>> import os
        >>> key = generate_encryption_key()
        >>> os.environ["SECRET_GUARD_KEY_TEST"] = encode_key_for_storage(key)
        >>> manager = EnvBackend()
        >>> loaded = manager.load_key("test")
        >>> loaded == key
        True
    """

    VAR_PREFIX = "SECRET_GUARD_KEY_"

    def load_key(self, key_id: str) -> bytes:
        """
        Load key from environment variable.

        Args:
            key_id: Key identifier (converted to uppercase for var name)

        Returns:
            32-byte encryption key

        Raises:
            KeyNotFoundError: If environment variable not set
            KeyStorageError: If value is not a valid base64-encoded key
        """
        var_name = f"{self.VAR_PREFIX}{key_id.upper()}"
        encoded = os.environ.get(var_name)

        if not encoded:
            raise KeyNotFoundError(
                f"Environment variable not set: {var_name}"
            )

        try:
            return decode_key_from_storage(encoded)
        except Exception as e:
            raise KeyStorageError(
                f"Invalid key in environment variable {var_name}: {e}"
            )

    def save_key(self, key: bytes, key_id: str) -> None:
        """
        Not supported - environment backend is read-only.

        Raises:
            NotImplementedError: Always
        """
        raise NotImplementedError(
            "EnvBackend is read-only. Set environment variables externally."
        )

    def delete_key(self, key_id: str) -> None:
        """
        Not supported - environment backend is read-only.

        Raises:
            NotImplementedError: Always
        """
        raise NotImplementedError(
            "EnvBackend is read-only. Unset environment variables externally."
        )

    def key_exists(self, key_id: str) -> bool:
        """
        Check if environment variable is set.

        Args:
            key_id: Key identifier

        Returns:
            True if environment variable exists
        """
        var_name = f"{self.VAR_PREFIX}{key_id.upper()}"
        return var_name in os.environ

    def list_keys(self) -> List[KeyInfo]:
        """
        List keys from environment variables.

        Scans environment for SECRET_GUARD_KEY_* variables.

        Returns:
            List of KeyInfo objects (created timestamp unknown)
        """
        keys = []
        for var_name in os.environ:
            if var_name.startswith(self.VAR_PREFIX):
                key_id = var_name[len(self.VAR_PREFIX):].lower()
                keys.append(KeyInfo(
                    key_id=key_id,
                    created=datetime.utcnow(),  # Unknown, use current time
                    backend='env',
                    is_current=(key_id == 'current')
                ))
        return keys


# ============================================================================
# Backend Selection
# ============================================================================

def get_key_manager(config, password: Optional[str] = None) -> KeyManager:
    """
    Select and initialize key manager based on config and availability.

    Tries backends in priority order:
    1. Configured primary backend
    2. Fallback backend (if specified and primary fails)
    3. Raises error if no backend available

    Args:
        config: Configuration object with key_management settings
        password: Master password for file backend (prompted if needed)

    Returns:
        Initialized KeyManager instance

    Raises:
        KeyStorageError: If no usable backend available

    Example:
        >>> from secret_guard.core.config import Config
        >>> config = Config()
        >>> manager = get_key_manager(config)  # Uses keyring or file
    """
    # Get backend configuration
    key_mgmt = getattr(config, 'key_management', {})
    backend = key_mgmt.get('backend', 'keyring')
    fallback = key_mgmt.get('fallback', 'file')

    # Try primary backend
    if backend == 'keyring':
        try:
            return KeyringBackend()
        except KeyringNotAvailableError as e:
            # Try fallback if specified
            if fallback:
                if fallback == 'file':
                    # Import here to avoid circular dependency
                    from .file_backend import FileBackend

                    if not password:
                        # Prompt for password
                        import getpass
                        password = getpass.getpass("Master password: ")

                    storage_path = getattr(config, 'storage_path', '.secret-guard')
                    return FileBackend(storage_path, password)

                elif fallback == 'env':
                    return EnvBackend()

            # No fallback or fallback failed
            raise KeyStorageError(
                f"Keyring not available and no fallback configured: {e}"
            )

    elif backend == 'file':
        # Import here to avoid circular dependency
        from .file_backend import FileBackend

        if not password:
            import getpass
            password = getpass.getpass("Master password: ")

        storage_path = getattr(config, 'storage_path', '.secret-guard')
        return FileBackend(storage_path, password)

    elif backend == 'env':
        return EnvBackend()

    else:
        raise KeyStorageError(f"Unknown backend: {backend}")


# ============================================================================
# Key Rotation
# ============================================================================

def rotate_encryption_key(
    key_manager: KeyManager,
    old_key_id: str = "current",
    keep_old_days: int = 7
) -> str:
    """
    Rotate encryption key.

    Process:
    1. Generate new key
    2. Save new key with timestamp ID
    3. Update "current" pointer to new key
    4. Archive old key with retention metadata
    5. Return new key ID

    Note: Re-encryption of session data happens in Phase 3 when SessionManager
    is implemented. This function only handles key rotation itself.

    Args:
        key_manager: Key manager instance
        old_key_id: Current key ID to rotate from (default "current")
        keep_old_days: Days to retain old key (default 7)

    Returns:
        New key ID

    Raises:
        KeyNotFoundError: If old key doesn't exist
        KeyStorageError: If rotation fails

    Example:
        >>> manager = KeyringBackend()
        >>> key = generate_encryption_key()
        >>> manager.save_key(key, "current")
        >>> new_id = rotate_encryption_key(manager)
        >>> manager.key_exists(new_id)
        True
        >>> manager.key_exists("current")
        True

    Security Note:
        Old keys are archived (not deleted) to allow decryption of data
        encrypted with previous keys. Clean up old keys after grace period.
    """
    # Verify old key exists
    if not key_manager.key_exists(old_key_id):
        raise KeyNotFoundError(f"Old key not found: {old_key_id}")

    try:
        # Load old key (for archiving)
        old_key = key_manager.load_key(old_key_id)

        # Generate new key
        new_key = generate_encryption_key()
        new_key_id = f"key_{uuid.uuid4().hex[:12]}"

        # Save new key with unique ID
        key_manager.save_key(new_key, new_key_id)

        # Update "current" pointer to new key
        key_manager.save_key(new_key, "current")

        # Archive old key with timestamp
        timestamp = int(datetime.utcnow().timestamp())
        old_archived_id = f"old_{old_key_id}_{timestamp}"
        key_manager.save_key(old_key, old_archived_id)

        # Delete original key ID if it's not "current"
        # (avoid deleting "current" since we just updated it)
        if old_key_id != "current":
            key_manager.delete_key(old_key_id)

        return new_key_id

    except Exception as e:
        raise KeyStorageError(f"Key rotation failed: {e}")
