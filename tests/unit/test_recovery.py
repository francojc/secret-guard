"""
Unit tests for emergency key backup and recovery.

Tests KeyRecoveryManager for creating encrypted backups and recovering keys.
"""

import os
import json
import pytest
import tempfile
import shutil
from pathlib import Path
from datetime import datetime

from secret_guard.storage.recovery import (
    KeyRecoveryManager,
    BackupInfo,
    RecoveryResult,
)
from secret_guard.utils.crypto import generate_encryption_key


class TestBackupInfo:
    """Test BackupInfo dataclass."""

    def test_backup_info_creation(self):
        """Test creating BackupInfo object."""
        now = datetime.utcnow()
        info = BackupInfo(
            path="/test/path",
            created=now,
            key_id="test-key",
            verified=True
        )

        assert info.path == "/test/path"
        assert info.created == now
        assert info.key_id == "test-key"
        assert info.verified is True

    def test_backup_info_defaults(self):
        """Test BackupInfo with default values."""
        now = datetime.utcnow()
        info = BackupInfo(
            path="/test/path",
            created=now,
            key_id="test"
        )

        assert info.verified is False  # Default


class TestRecoveryResult:
    """Test RecoveryResult dataclass."""

    def test_recovery_result_success(self):
        """Test successful recovery result."""
        key = generate_encryption_key()
        result = RecoveryResult(
            success=True,
            key_id="test-key",
            message="Success",
            recovered_key=key
        )

        assert result.success is True
        assert result.key_id == "test-key"
        assert result.message == "Success"
        assert result.recovered_key == key

    def test_recovery_result_failure(self):
        """Test failed recovery result."""
        result = RecoveryResult(
            success=False,
            key_id="",
            message="Failed"
        )

        assert result.success is False
        assert result.recovered_key is None  # Default


class TestKeyRecoveryManager:
    """Test emergency backup and recovery manager."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        # Cleanup
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    @pytest.fixture
    def backup_path(self, temp_dir):
        """Get backup file path."""
        return os.path.join(temp_dir, "recovery.enc")

    @pytest.fixture
    def recovery_manager(self, backup_path):
        """Create KeyRecoveryManager instance."""
        return KeyRecoveryManager(backup_path)

    def test_init_creates_parent_directory(self, temp_dir):
        """Test that initialization creates parent directory."""
        backup_path = os.path.join(temp_dir, "subdir", "recovery.enc")
        parent_dir = os.path.dirname(backup_path)

        assert not os.path.exists(parent_dir)

        manager = KeyRecoveryManager(backup_path)

        assert os.path.exists(parent_dir)

    def test_create_emergency_backup_success(self, recovery_manager, backup_path):
        """Test creating emergency backup."""
        key = generate_encryption_key()
        password = "strong-emergency-password-123"

        info = recovery_manager.create_emergency_backup(key, password, "test-key")

        assert info.path == backup_path
        assert info.key_id == "test-key"
        assert info.verified is True
        assert isinstance(info.created, datetime)

        # Verify backup file exists
        assert os.path.exists(backup_path)

    def test_create_backup_default_key_id(self, recovery_manager):
        """Test backup creation with default key_id."""
        key = generate_encryption_key()
        password = "password"

        info = recovery_manager.create_emergency_backup(key, password)

        assert info.key_id == "current"  # Default

    def test_create_backup_empty_password(self, recovery_manager):
        """Test that empty password raises error."""
        key = generate_encryption_key()

        with pytest.raises(ValueError, match="Emergency password cannot be empty"):
            recovery_manager.create_emergency_backup(key, "", "test")

    def test_create_backup_wrong_key_length(self, recovery_manager):
        """Test that wrong-length key raises error."""
        with pytest.raises(ValueError, match="Key must be 32 bytes"):
            recovery_manager.create_emergency_backup(b"short", "password", "test")

    def test_create_backup_file_permissions(self, recovery_manager, backup_path):
        """Test that backup file has secure permissions (0600)."""
        key = generate_encryption_key()
        password = "password"

        recovery_manager.create_emergency_backup(key, password)

        # Check file permissions
        stat = os.stat(backup_path)
        assert oct(stat.st_mode)[-3:] == '600'

    def test_create_backup_file_structure(self, recovery_manager, backup_path):
        """Test backup file contains correct structure."""
        key = generate_encryption_key()
        password = "password"

        recovery_manager.create_emergency_backup(key, password, "test-key")

        # Load and verify structure
        with open(backup_path) as f:
            data = json.load(f)

        assert 'version' in data
        assert data['version'] == 1
        assert 'key_id' in data
        assert data['key_id'] == "test-key"
        assert 'salt' in data
        assert 'iterations' in data
        assert data['iterations'] == 100000
        assert 'encrypted_key' in data
        assert 'created' in data

    def test_recover_key_success(self, recovery_manager):
        """Test successful key recovery."""
        original_key = generate_encryption_key()
        password = "emergency-password-456"

        # Create backup
        recovery_manager.create_emergency_backup(original_key, password, "prod-key")

        # Recover key
        result = recovery_manager.recover_key(password)

        assert result.success is True
        assert result.key_id == "prod-key"
        assert "Successfully recovered" in result.message
        assert result.recovered_key == original_key

    def test_recover_key_wrong_password(self, recovery_manager):
        """Test recovery with wrong password fails."""
        key = generate_encryption_key()
        correct_password = "correct-password"
        wrong_password = "wrong-password"

        # Create backup with correct password
        recovery_manager.create_emergency_backup(key, correct_password)

        # Try to recover with wrong password
        result = recovery_manager.recover_key(wrong_password)

        assert result.success is False
        assert result.recovered_key is None
        assert "failed" in result.message.lower()

    def test_recover_key_missing_backup(self, recovery_manager, backup_path):
        """Test recovery fails when backup doesn't exist."""
        result = recovery_manager.recover_key("any-password")

        assert result.success is False
        assert result.recovered_key is None
        assert "not found" in result.message.lower()
        assert backup_path in result.message

    def test_recover_key_corrupted_json(self, recovery_manager, backup_path):
        """Test recovery fails with corrupted JSON."""
        # Create corrupted backup file
        Path(backup_path).parent.mkdir(parents=True, exist_ok=True)
        with open(backup_path, 'w') as f:
            f.write("corrupted {invalid json")

        result = recovery_manager.recover_key("password")

        assert result.success is False
        assert result.recovered_key is None

    def test_recover_key_missing_fields(self, recovery_manager, backup_path):
        """Test recovery fails when backup missing required fields."""
        # Create backup with missing fields
        Path(backup_path).parent.mkdir(parents=True, exist_ok=True)
        with open(backup_path, 'w') as f:
            json.dump({'version': 1}, f)  # Missing salt, encrypted_key, key_id

        result = recovery_manager.recover_key("password")

        assert result.success is False
        assert result.recovered_key is None

    def test_verify_backup_correct_password(self, recovery_manager):
        """Test verifying backup with correct password."""
        key = generate_encryption_key()
        password = "test-password-789"

        recovery_manager.create_emergency_backup(key, password)

        assert recovery_manager.verify_backup(password) is True

    def test_verify_backup_wrong_password(self, recovery_manager):
        """Test verifying backup with wrong password fails."""
        key = generate_encryption_key()
        correct_password = "correct"
        wrong_password = "wrong"

        recovery_manager.create_emergency_backup(key, correct_password)

        assert recovery_manager.verify_backup(wrong_password) is False

    def test_verify_backup_missing(self, recovery_manager):
        """Test verifying non-existent backup fails."""
        assert recovery_manager.verify_backup("any-password") is False

    def test_update_backup_new_key(self, recovery_manager):
        """Test updating backup with new key."""
        old_key = generate_encryption_key()
        new_key = generate_encryption_key()
        password = "password"

        # Create initial backup
        recovery_manager.create_emergency_backup(old_key, password, "key-v1")

        # Update with new key
        info = recovery_manager.update_backup(password, new_key)

        assert info.key_id == "key-v1"  # Same ID

        # Verify new key is stored
        result = recovery_manager.recover_key(password)
        assert result.recovered_key == new_key

    def test_update_backup_new_password(self, recovery_manager):
        """Test updating backup with new password."""
        key = generate_encryption_key()
        old_password = "old-password"
        new_password = "new-password"

        # Create initial backup
        recovery_manager.create_emergency_backup(key, old_password)

        # Update password
        recovery_manager.update_backup(old_password, key, new_password=new_password)

        # Old password should not work
        assert recovery_manager.verify_backup(old_password) is False

        # New password should work
        assert recovery_manager.verify_backup(new_password) is True

    def test_update_backup_new_key_and_password(self, recovery_manager):
        """Test updating both key and password."""
        old_key = generate_encryption_key()
        new_key = generate_encryption_key()
        old_password = "old-pwd"
        new_password = "new-pwd"

        # Create initial backup
        recovery_manager.create_emergency_backup(old_key, old_password, "v1")

        # Update both
        info = recovery_manager.update_backup(
            old_password,
            new_key,
            new_password=new_password,
            new_key_id="v2"
        )

        assert info.key_id == "v2"

        # Verify with new password
        result = recovery_manager.recover_key(new_password)
        assert result.success is True
        assert result.key_id == "v2"
        assert result.recovered_key == new_key

    def test_update_backup_wrong_old_password(self, recovery_manager):
        """Test update fails with wrong old password."""
        key = generate_encryption_key()
        correct_password = "correct"
        wrong_password = "wrong"

        # Create backup
        recovery_manager.create_emergency_backup(key, correct_password)

        # Try to update with wrong password
        with pytest.raises(ValueError, match="Current emergency password is incorrect"):
            recovery_manager.update_backup(wrong_password, key)

    def test_backup_exists_true(self, recovery_manager):
        """Test backup_exists returns True when backup exists."""
        key = generate_encryption_key()
        password = "password"

        assert recovery_manager.backup_exists() is False

        recovery_manager.create_emergency_backup(key, password)

        assert recovery_manager.backup_exists() is True

    def test_backup_exists_false(self, recovery_manager):
        """Test backup_exists returns False when no backup."""
        assert recovery_manager.backup_exists() is False

    def test_get_backup_info_success(self, recovery_manager):
        """Test getting backup metadata."""
        key = generate_encryption_key()
        password = "password"

        recovery_manager.create_emergency_backup(key, password, "prod-key")

        info = recovery_manager.get_backup_info()

        assert info is not None
        assert info['version'] == 1
        assert info['key_id'] == "prod-key"
        assert info['iterations'] == 100000
        assert 'created' in info

    def test_get_backup_info_no_backup(self, recovery_manager):
        """Test get_backup_info returns None when no backup."""
        info = recovery_manager.get_backup_info()

        assert info is None

    def test_get_backup_info_corrupted(self, recovery_manager, backup_path):
        """Test get_backup_info returns None for corrupted backup."""
        # Create corrupted backup
        Path(backup_path).parent.mkdir(parents=True, exist_ok=True)
        with open(backup_path, 'w') as f:
            f.write("invalid json")

        info = recovery_manager.get_backup_info()

        assert info is None

    def test_multiple_backups_same_manager(self, recovery_manager):
        """Test creating multiple backups overwrites previous."""
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()
        password = "password"

        # Create first backup
        recovery_manager.create_emergency_backup(key1, password, "key1")

        # Create second backup (should overwrite)
        recovery_manager.create_emergency_backup(key2, password, "key2")

        # Should recover second key
        result = recovery_manager.recover_key(password)
        assert result.key_id == "key2"
        assert result.recovered_key == key2

    def test_persistence_across_instances(self, backup_path):
        """Test backup persists across manager instances."""
        key = generate_encryption_key()
        password = "persistent-password"

        # Create backup with first instance
        manager1 = KeyRecoveryManager(backup_path)
        manager1.create_emergency_backup(key, password, "persistent-key")

        # Recover with second instance
        manager2 = KeyRecoveryManager(backup_path)
        result = manager2.recover_key(password)

        assert result.success is True
        assert result.recovered_key == key

    def test_unicode_key_id(self, recovery_manager):
        """Test using Unicode characters in key ID."""
        key = generate_encryption_key()
        password = "password"
        key_id = "клавиша-中文-🔐"

        recovery_manager.create_emergency_backup(key, password, key_id)

        result = recovery_manager.recover_key(password)
        assert result.key_id == key_id
        assert result.recovered_key == key

    def test_long_password(self, recovery_manager):
        """Test with very long password."""
        key = generate_encryption_key()
        # 256 character password
        password = "a" * 256

        recovery_manager.create_emergency_backup(key, password)

        result = recovery_manager.recover_key(password)
        assert result.success is True
        assert result.recovered_key == key

    def test_special_characters_password(self, recovery_manager):
        """Test password with special characters."""
        key = generate_encryption_key()
        password = "p@$$w0rd!#%&*()[]{}|\\:;\"'<>,.?/~`"

        recovery_manager.create_emergency_backup(key, password)

        result = recovery_manager.recover_key(password)
        assert result.success is True
        assert result.recovered_key == key
