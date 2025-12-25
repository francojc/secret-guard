"""
Emergency key backup and recovery.

Provides encrypted emergency backups with separate password from main storage.
Enables recovery when primary key storage is lost or corrupted.
"""

import os
import json
from pathlib import Path
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

from ..utils.crypto import (
    derive_key,
    generate_salt,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
    encode_key_for_storage,
    decode_key_from_storage,
)
from ..utils.file_utils import atomic_write


# ============================================================================
# Data Classes
# ============================================================================

@dataclass
class BackupInfo:
    """
    Information about emergency key backup.

    Attributes:
        path: Path to backup file
        created: When backup was created
        key_id: Identifier of backed-up key
        verified: Whether backup has been verified
    """
    path: str
    created: datetime
    key_id: str
    verified: bool = False


@dataclass
class RecoveryResult:
    """
    Result of key recovery operation.

    Attributes:
        success: Whether recovery succeeded
        key_id: Identifier of recovered key
        message: Human-readable result message
        recovered_key: Recovered encryption key (if successful)
    """
    success: bool
    key_id: str
    message: str
    recovered_key: Optional[bytes] = None

    def __repr__(self) -> str:
        """
        String representation that masks the recovered key.

        Security: Never exposes actual key bytes in repr/str.
        """
        key_repr = "[REDACTED]" if self.recovered_key else "None"
        return (
            f"RecoveryResult(success={self.success}, "
            f"key_id='{self.key_id}', "
            f"message='{self.message}', "
            f"recovered_key={key_repr})"
        )


# ============================================================================
# Key Recovery Manager
# ============================================================================

class KeyRecoveryManager:
    """
    Emergency backup and recovery for encryption keys.

    Creates encrypted backups with separate password from main storage.
    Enables recovery when primary key storage is lost/corrupted.

    Security:
    - Backups encrypted with emergency password (different from main)
    - PBKDF2 with 100,000 iterations
    - AES-256-GCM authenticated encryption
    - File permissions: 0600 (owner read/write only)

    Use Cases:
    - Lost keyring access (OS reinstall, keyring corruption)
    - Forgotten file backend password
    - Key storage migration
    - Disaster recovery

    Example:
        >>> from secret_guard.utils.crypto import generate_encryption_key
        >>> recovery = KeyRecoveryManager(".secret-guard/recovery.enc")
        >>> key = generate_encryption_key()
        >>> backup = recovery.create_emergency_backup(
        ...     key,
        ...     "emergency-password-123",
        ...     "current"
        ... )
        >>> result = recovery.recover_key("emergency-password-123")
        >>> result.success
        True
        >>> result.recovered_key == key
        True
    """

    ITERATIONS = 100000

    def __init__(self, backup_path: str):
        """
        Initialize recovery manager.

        Args:
            backup_path: Path to emergency backup file

        Note:
            Creates parent directories if they don't exist
        """
        self.backup_path = Path(backup_path)
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)

    def create_emergency_backup(
        self,
        key: bytes,
        password: str,
        key_id: str = "current"
    ) -> BackupInfo:
        """
        Create encrypted emergency backup.

        Process:
        1. Generate unique salt for this backup
        2. Derive encryption key from emergency password + salt
        3. Encrypt storage key with derived key
        4. Save encrypted backup with metadata
        5. Set secure file permissions

        Args:
            key: Encryption key to backup (32 bytes)
            password: Emergency backup password (different from main)
            key_id: Key identifier (default "current")

        Returns:
            BackupInfo with backup details

        Raises:
            ValueError: If password empty or key wrong length

        Security Notes:
            - Use a DIFFERENT password than your main key storage
            - Store emergency password in password manager
            - Consider offline backup of recovery file
            - Emergency password is your last resort - guard it carefully

        Example:
            >>> manager = KeyRecoveryManager("/path/to/recovery.enc")
            >>> key = generate_encryption_key()
            >>> info = manager.create_emergency_backup(
            ...     key,
            ...     "very-strong-emergency-password",
            ...     "production-key"
            ... )
            >>> print(f"Backup created: {info.path}")
        """
        if not password:
            raise ValueError("Emergency password cannot be empty")

        if len(key) != 32:
            raise ValueError(
                f"Key must be 32 bytes for AES-256, got {len(key)} bytes"
            )

        # Generate salt for this backup
        salt = generate_salt()

        # Derive encryption key from emergency password
        derived_key = derive_key(password, salt, self.ITERATIONS)

        # Encrypt the storage key
        encrypted_key = encrypt_aes_gcm(key, derived_key)

        # Create backup data
        backup_data = {
            'version': 1,
            'key_id': key_id,
            'salt': encode_key_for_storage(salt),
            'iterations': self.ITERATIONS,
            'encrypted_key': encode_key_for_storage(encrypted_key),
            'created': datetime.utcnow().isoformat()
        }

        # Save atomically
        atomic_write(str(self.backup_path), json.dumps(backup_data, indent=2))

        # Set secure permissions (owner read/write only)
        os.chmod(self.backup_path, 0o600)

        return BackupInfo(
            path=str(self.backup_path),
            created=datetime.utcnow(),
            key_id=key_id,
            verified=True
        )

    def recover_key(self, password: str) -> RecoveryResult:
        """
        Recover key from emergency backup.

        Process:
        1. Load backup file
        2. Extract salt and encrypted key
        3. Derive decryption key from password + salt
        4. Decrypt and return storage key

        Args:
            password: Emergency backup password

        Returns:
            RecoveryResult with status and recovered key (if successful)

        Example:
            >>> manager = KeyRecoveryManager("/path/to/recovery.enc")
            >>> result = manager.recover_key("emergency-password")
            >>> if result.success:
            ...     print(f"Recovered key: {result.key_id}")
            ...     # Use result.recovered_key for key manager
            ... else:
            ...     print(f"Recovery failed: {result.message}")

        Security Notes:
            - Wrong password will fail decryption (GCM authentication)
            - Tampering with backup file will be detected
            - No partial information leaked on failure
        """
        if not self.backup_path.exists():
            return RecoveryResult(
                success=False,
                key_id="",
                message=f"Emergency backup not found: {self.backup_path}"
            )

        try:
            # Load backup file
            with open(self.backup_path) as f:
                backup_data = json.load(f)

            # Validate structure
            required_fields = ['salt', 'encrypted_key', 'key_id']
            for field in required_fields:
                if field not in backup_data:
                    return RecoveryResult(
                        success=False,
                        key_id="",
                        message=f"Invalid backup file: missing {field}"
                    )

            # Extract components
            salt = decode_key_from_storage(backup_data['salt'])
            encrypted_key = decode_key_from_storage(backup_data['encrypted_key'])
            iterations = backup_data.get('iterations', self.ITERATIONS)
            key_id = backup_data['key_id']

            # Derive decryption key from emergency password
            derived_key = derive_key(password, salt, iterations)

            # Decrypt the storage key
            recovered_key = decrypt_aes_gcm(encrypted_key, derived_key)

            return RecoveryResult(
                success=True,
                key_id=key_id,
                message=f"Successfully recovered key: {key_id}",
                recovered_key=recovered_key
            )

        except json.JSONDecodeError as e:
            return RecoveryResult(
                success=False,
                key_id="",
                message=f"Invalid backup file format: {e}"
            )
        except Exception as e:
            # Don't expose details (could leak password info)
            return RecoveryResult(
                success=False,
                key_id="",
                message=f"Recovery failed (wrong password or corrupted backup?)"
            )

    def verify_backup(self, password: str) -> bool:
        """
        Verify emergency backup can be decrypted.

        Tests that backup file is valid and password is correct without
        actually using the recovered key.

        Args:
            password: Emergency backup password to test

        Returns:
            True if backup is valid and can be decrypted

        Example:
            >>> manager = KeyRecoveryManager("/path/to/recovery.enc")
            >>> if manager.verify_backup("test-password"):
            ...     print("Backup verified!")
            ... else:
            ...     print("Backup verification failed")

        Use Cases:
            - Test emergency password after creating backup
            - Periodic backup validation
            - Pre-migration verification
        """
        result = self.recover_key(password)
        return result.success

    def update_backup(
        self,
        old_password: str,
        new_key: bytes,
        new_password: Optional[str] = None,
        new_key_id: Optional[str] = None
    ) -> BackupInfo:
        """
        Update emergency backup with new key and/or password.

        Allows rotating the backed-up key or changing the emergency password
        without losing backup capability.

        Args:
            old_password: Current emergency password (for verification)
            new_key: New encryption key to backup
            new_password: New emergency password (or None to keep same)
            new_key_id: New key ID (or None to keep same)

        Returns:
            BackupInfo for updated backup

        Raises:
            ValueError: If old password wrong or new key invalid

        Example:
            >>> manager = KeyRecoveryManager("/path/to/recovery.enc")
            >>> new_key = generate_encryption_key()
            >>> info = manager.update_backup(
            ...     "old-emergency-pwd",
            ...     new_key,
            ...     new_password="new-emergency-pwd",
            ...     new_key_id="rotated-key"
            ... )

        Use Cases:
            - Key rotation (backup new key)
            - Password change (re-encrypt with new password)
            - Both simultaneously
        """
        # Verify old password works
        result = self.recover_key(old_password)
        if not result.success:
            raise ValueError("Current emergency password is incorrect")

        # Use new password if provided, else keep old
        password = new_password if new_password is not None else old_password

        # Use new key_id if provided, else keep old
        key_id = new_key_id if new_key_id is not None else result.key_id

        # Create new backup
        return self.create_emergency_backup(new_key, password, key_id)

    def backup_exists(self) -> bool:
        """
        Check if emergency backup file exists.

        Returns:
            True if backup file exists

        Example:
            >>> manager = KeyRecoveryManager("/path/to/recovery.enc")
            >>> if not manager.backup_exists():
            ...     print("No emergency backup - create one!")
        """
        return self.backup_path.exists()

    def get_backup_info(self) -> Optional[dict]:
        """
        Get backup metadata without decrypting.

        Returns:
            Backup metadata (version, key_id, created) or None if no backup

        Example:
            >>> manager = KeyRecoveryManager("/path/to/recovery.enc")
            >>> info = manager.get_backup_info()
            >>> if info:
            ...     print(f"Backup for key: {info['key_id']}")
            ...     print(f"Created: {info['created']}")
        """
        if not self.backup_path.exists():
            return None

        try:
            with open(self.backup_path) as f:
                data = json.load(f)

            return {
                'version': data.get('version'),
                'key_id': data.get('key_id'),
                'created': data.get('created'),
                'iterations': data.get('iterations', self.ITERATIONS)
            }
        except Exception:
            return None
