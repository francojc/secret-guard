"""
Integration tests for key management backends.

Tests backend switching, cross-backend compatibility, emergency recovery,
and key rotation with different backends.
"""

import os
import tempfile
import shutil
import pytest
from pathlib import Path
from unittest.mock import Mock, patch

from secret_guard.storage.keyring import (
    KeyringBackend,
    EnvBackend,
    get_key_manager,
    rotate_encryption_key,
    KeyringNotAvailableError,
    KeyNotFoundError,
)
from secret_guard.storage.file_backend import FileBackend
from secret_guard.storage.recovery import KeyRecoveryManager
from secret_guard.utils.crypto import (
    generate_encryption_key,
    encode_key_for_storage,
)


class TestBackendSwitching:
    """Test switching between different key storage backends."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    @pytest.fixture
    def mock_config(self, temp_dir):
        """Mock configuration object."""
        config = Mock()
        config.key_management = {
            'backend': 'keyring',
            'fallback': 'file'
        }
        config.storage_path = temp_dir
        return config

    @patch('secret_guard.storage.keyring.KeyringBackend')
    @patch('getpass.getpass')
    def test_fallback_to_file_backend(self, mock_getpass, mock_keyring_class,
                                      mock_config):
        """Test fallback to file backend when keyring unavailable."""
        # Make keyring raise error
        mock_keyring_class.side_effect = KeyringNotAvailableError(
            "Keyring not available"
        )

        # Mock password prompt
        mock_getpass.return_value = "test-password"

        # Should fall back to file backend
        manager = get_key_manager(mock_config)

        assert isinstance(manager, FileBackend)
        assert mock_getpass.called

    def test_env_backend_selection(self, mock_config):
        """Test selecting environment variable backend."""
        mock_config.key_management = {'backend': 'env'}

        manager = get_key_manager(mock_config)

        assert isinstance(manager, EnvBackend)

    def test_file_backend_direct_selection(self, mock_config):
        """Test directly selecting file backend."""
        mock_config.key_management = {'backend': 'file'}

        with patch('getpass.getpass', return_value='password'):
            manager = get_key_manager(mock_config)

        assert isinstance(manager, FileBackend)


class TestCrossBackendCompatibility:
    """Test key compatibility across different backends."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    def test_file_to_env_transfer(self, temp_dir):
        """Test transferring key from file backend to env backend."""
        # Create key in file backend
        file_manager = FileBackend(temp_dir, "password")
        original_key = generate_encryption_key()
        file_manager.save_key(original_key, "transfer-key")

        # Load and export to environment
        loaded_key = file_manager.load_key("transfer-key")
        encoded = encode_key_for_storage(loaded_key)
        os.environ["SECRET_GUARD_KEY_TRANSFER"] = encoded

        try:
            # Load from env backend
            env_manager = EnvBackend()
            env_key = env_manager.load_key("transfer")

            assert env_key == original_key

        finally:
            if "SECRET_GUARD_KEY_TRANSFER" in os.environ:
                del os.environ["SECRET_GUARD_KEY_TRANSFER"]

    def test_multiple_backends_same_key(self, temp_dir):
        """Test storing same key in multiple backends."""
        original_key = generate_encryption_key()

        # Save in file backend
        file_manager = FileBackend(temp_dir, "password")
        file_manager.save_key(original_key, "shared-key")

        # Save in env backend (via environment)
        encoded = encode_key_for_storage(original_key)
        os.environ["SECRET_GUARD_KEY_SHARED"] = encoded

        try:
            # Load from both
            file_key = file_manager.load_key("shared-key")
            env_manager = EnvBackend()
            env_key = env_manager.load_key("shared")

            # Should be identical
            assert file_key == env_key == original_key

        finally:
            if "SECRET_GUARD_KEY_SHARED" in os.environ:
                del os.environ["SECRET_GUARD_KEY_SHARED"]


class TestEmergencyRecoveryWorkflow:
    """Test complete emergency recovery workflow."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    def test_full_recovery_workflow(self, temp_dir):
        """Test complete emergency backup and recovery workflow."""
        # Step 1: Create key in file backend
        file_manager = FileBackend(temp_dir, "main-password")
        original_key = generate_encryption_key()
        file_manager.save_key(original_key, "current")

        # Step 2: Create emergency backup
        backup_path = os.path.join(temp_dir, "emergency.enc")
        recovery_manager = KeyRecoveryManager(backup_path)
        backup_info = recovery_manager.create_emergency_backup(
            original_key,
            "emergency-password-different-from-main",
            "current"
        )

        assert backup_info.verified is True
        assert os.path.exists(backup_path)

        # Step 3: Simulate loss of main storage (delete keyfile)
        keyfile = Path(temp_dir) / "keyfile.enc"
        if keyfile.exists():
            os.remove(keyfile)

        # Step 4: Recover from emergency backup
        result = recovery_manager.recover_key("emergency-password-different-from-main")

        assert result.success is True
        assert result.key_id == "current"
        assert result.recovered_key == original_key

        # Step 5: Restore to new file backend
        new_file_manager = FileBackend(temp_dir, "new-main-password")
        new_file_manager.save_key(result.recovered_key, "current")

        # Step 6: Verify restored key works
        restored_key = new_file_manager.load_key("current")
        assert restored_key == original_key

    def test_recovery_after_password_change(self, temp_dir):
        """Test recovery after changing file backend password."""
        # Create key with original password
        file_manager1 = FileBackend(temp_dir, "original-password")
        key = generate_encryption_key()
        file_manager1.save_key(key, "current")

        # Create emergency backup
        backup_path = os.path.join(temp_dir, "emergency.enc")
        recovery_manager = KeyRecoveryManager(backup_path)
        recovery_manager.create_emergency_backup(key, "emergency-pwd", "current")

        # Change file backend password
        file_manager1.change_password("new-password")

        # Verify emergency backup still works
        result = recovery_manager.recover_key("emergency-pwd")
        assert result.success is True
        assert result.recovered_key == key

    def test_recovery_verification_before_disaster(self, temp_dir):
        """Test verifying recovery backup before actually needing it."""
        # Create key and backup
        key = generate_encryption_key()
        backup_path = os.path.join(temp_dir, "verified-backup.enc")
        recovery_manager = KeyRecoveryManager(backup_path)
        recovery_manager.create_emergency_backup(key, "verify-pwd", "current")

        # Verify backup immediately (best practice)
        assert recovery_manager.verify_backup("verify-pwd") is True

        # Verify wrong password fails
        assert recovery_manager.verify_backup("wrong-password") is False


class TestKeyRotationIntegration:
    """Test key rotation with different backends."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    def test_rotation_with_file_backend(self, temp_dir):
        """Test key rotation with file backend."""
        # Create initial key
        manager = FileBackend(temp_dir, "password")
        initial_key = generate_encryption_key()
        manager.save_key(initial_key, "current")

        # Rotate key
        new_key_id = rotate_encryption_key(manager)

        # Verify new key exists
        assert manager.key_exists(new_key_id)
        assert manager.key_exists("current")

        # Verify new key is different
        new_key = manager.load_key("current")
        assert new_key != initial_key

        # Verify old key is archived
        keys = manager.list_keys()
        archived_keys = [k for k in keys if k.key_id.startswith("old_current_")]
        assert len(archived_keys) == 1

    def test_rotation_preserves_old_keys(self, temp_dir):
        """Test that rotation preserves old keys for decryption."""
        manager = FileBackend(temp_dir, "password")

        # Create initial key
        key_v1 = generate_encryption_key()
        manager.save_key(key_v1, "current")

        # Rotate once
        key_id_v2 = rotate_encryption_key(manager)

        # Rotate again
        key_id_v3 = rotate_encryption_key(manager)

        # Should have current + 2 versions + 2 archived
        keys = manager.list_keys()
        assert len(keys) >= 3  # At least current, key_v2, key_v3

        # Old keys should still be loadable
        archived_keys = [k for k in keys if k.key_id.startswith("old_")]
        assert len(archived_keys) >= 1

    def test_rotation_with_emergency_backup_update(self, temp_dir):
        """Test updating emergency backup after key rotation."""
        # Setup
        manager = FileBackend(temp_dir, "main-password")
        backup_path = os.path.join(temp_dir, "emergency.enc")
        recovery = KeyRecoveryManager(backup_path)

        # Create initial key and backup
        initial_key = generate_encryption_key()
        manager.save_key(initial_key, "current")
        recovery.create_emergency_backup(initial_key, "emergency-pwd", "current")

        # Rotate key
        new_key_id = rotate_encryption_key(manager)
        new_key = manager.load_key("current")

        # Update emergency backup with new key
        recovery.update_backup("emergency-pwd", new_key)

        # Verify recovery gets new key
        result = recovery.recover_key("emergency-pwd")
        assert result.success is True
        assert result.recovered_key == new_key


class TestEndToEndScenarios:
    """Test complete end-to-end usage scenarios."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    def test_initial_setup_to_rotation(self, temp_dir):
        """Test complete workflow from initial setup to first rotation."""
        # Step 1: Initial setup with file backend
        manager = FileBackend(temp_dir, "secure-password")

        # Step 2: Create encryption key
        key = generate_encryption_key()
        manager.save_key(key, "current")

        # Step 3: Create emergency backup
        backup_path = os.path.join(temp_dir, "emergency.enc")
        recovery = KeyRecoveryManager(backup_path)
        backup_info = recovery.create_emergency_backup(
            key,
            "different-emergency-password",
            "current"
        )

        # Step 4: Verify backup
        assert recovery.verify_backup("different-emergency-password") is True

        # Step 5: Rotate key after 90 days (simulated)
        new_key_id = rotate_encryption_key(manager)

        # Step 6: Update emergency backup
        new_key = manager.load_key("current")
        recovery.update_backup("different-emergency-password", new_key)

        # Step 7: Verify everything still works
        assert manager.key_exists("current")
        assert manager.key_exists(new_key_id)
        assert recovery.verify_backup("different-emergency-password")

    def test_disaster_recovery_scenario(self, temp_dir):
        """Test complete disaster recovery scenario."""
        # Setup: Create key and emergency backup
        original_key = generate_encryption_key()
        backup_path = os.path.join(temp_dir, "disaster-recovery.enc")

        # Original system
        manager1 = FileBackend(temp_dir, "original-password")
        manager1.save_key(original_key, "production")

        # Emergency backup
        recovery = KeyRecoveryManager(backup_path)
        recovery.create_emergency_backup(original_key, "emergency-pwd", "production")

        # Disaster: Simulate complete loss of storage directory
        keyfile = Path(temp_dir) / "keyfile.enc"
        if keyfile.exists():
            os.remove(keyfile)

        # Recovery: Restore from emergency backup
        result = recovery.recover_key("emergency-pwd")
        assert result.success is True

        # Restore to new system with new password
        manager2 = FileBackend(temp_dir, "new-password-after-disaster")
        manager2.save_key(result.recovered_key, "production")

        # Verify: Check recovered key matches original
        recovered_key = manager2.load_key("production")
        assert recovered_key == original_key

    def test_password_migration_scenario(self, temp_dir):
        """Test migrating to new password while maintaining keys."""
        # Start with weak password
        manager = FileBackend(temp_dir, "weak123")
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()
        manager.save_key(key1, "key1")
        manager.save_key(key2, "key2")

        # Change to strong password
        manager.change_password("Str0ng!P@ssw0rd#2024")

        # Verify all keys still accessible
        loaded_key1 = manager.load_key("key1")
        loaded_key2 = manager.load_key("key2")

        assert loaded_key1 == key1
        assert loaded_key2 == key2

        # Verify persistence with new password
        manager2 = FileBackend(temp_dir, "Str0ng!P@ssw0rd#2024")
        assert manager2.load_key("key1") == key1
        assert manager2.load_key("key2") == key2

    def test_multi_environment_key_distribution(self, temp_dir):
        """Test distributing keys across development/staging/production."""
        # Production: File backend
        prod_manager = FileBackend(temp_dir, "prod-password")
        prod_key = generate_encryption_key()
        prod_manager.save_key(prod_key, "current")

        # CI/CD: Environment variables
        encoded = encode_key_for_storage(prod_key)
        os.environ["SECRET_GUARD_KEY_CURRENT"] = encoded

        try:
            # CI can read from environment
            ci_manager = EnvBackend()
            ci_key = ci_manager.load_key("current")

            # Same key in both environments
            assert ci_key == prod_key

        finally:
            if "SECRET_GUARD_KEY_CURRENT" in os.environ:
                del os.environ["SECRET_GUARD_KEY_CURRENT"]
