"""
Unit tests for file-based key storage.

Tests FileBackend with encrypted file storage.
"""

import os
import pytest
import tempfile
import shutil
from pathlib import Path

from secret_guard.storage.file_backend import FileBackend
from secret_guard.storage.keyring import KeyInfo, KeyNotFoundError, KeyStorageError
from secret_guard.utils.crypto import generate_encryption_key


class TestFileBackend:
    """Test encrypted file-based key storage."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        # Cleanup
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    @pytest.fixture
    def file_backend(self, temp_dir):
        """Create FileBackend instance."""
        return FileBackend(temp_dir, "test-password-123")

    def test_init_creates_directory(self, temp_dir):
        """Test that initialization creates storage directory."""
        storage_path = os.path.join(temp_dir, "new-dir")
        assert not os.path.exists(storage_path)

        manager = FileBackend(storage_path, "password")

        assert os.path.exists(storage_path)
        # Check permissions (0700)
        stat = os.stat(storage_path)
        assert oct(stat.st_mode)[-3:] == '700'

    def test_init_empty_password(self, temp_dir):
        """Test that empty password raises error."""
        with pytest.raises(ValueError, match="Password cannot be empty"):
            FileBackend(temp_dir, "")

    def test_init_creates_keyfile(self, temp_dir):
        """Test that initialization creates keyfile structure."""
        manager = FileBackend(temp_dir, "password")

        assert hasattr(manager, 'data')
        assert 'version' in manager.data
        assert 'salt' in manager.data
        assert 'keys' in manager.data
        assert manager.data['version'] == 1

    def test_save_key(self, file_backend, temp_dir):
        """Test saving key to file."""
        key = generate_encryption_key()

        file_backend.save_key(key, "test-key")

        # Check key was added to data
        assert "test-key" in file_backend.data['keys']

        # Check keyfile was created
        keyfile = Path(temp_dir) / "keyfile.enc"
        assert keyfile.exists()

        # Check file permissions (0600)
        stat = os.stat(keyfile)
        assert oct(stat.st_mode)[-3:] == '600'

    def test_save_key_wrong_length(self, file_backend):
        """Test that saving wrong-length key raises error."""
        with pytest.raises(ValueError, match="Key must be 32 bytes"):
            file_backend.save_key(b"short", "test")

    def test_load_key(self, file_backend):
        """Test loading key from file."""
        key = generate_encryption_key()

        file_backend.save_key(key, "test-key")
        loaded = file_backend.load_key("test-key")

        assert loaded == key

    def test_load_key_not_found(self, file_backend):
        """Test loading non-existent key raises error."""
        with pytest.raises(KeyNotFoundError, match="Key not found"):
            file_backend.load_key("nonexistent")

    def test_load_key_wrong_password(self, temp_dir):
        """Test loading key with wrong password fails."""
        # Create backend with correct password
        manager1 = FileBackend(temp_dir, "correct-password")
        key = generate_encryption_key()
        manager1.save_key(key, "test-key")

        # Try to load with wrong password
        manager2 = FileBackend(temp_dir, "wrong-password")

        with pytest.raises(KeyStorageError, match="wrong password"):
            manager2.load_key("test-key")

    def test_delete_key(self, file_backend):
        """Test deleting key from file."""
        key = generate_encryption_key()
        file_backend.save_key(key, "test-key")

        assert file_backend.key_exists("test-key")

        file_backend.delete_key("test-key")

        assert not file_backend.key_exists("test-key")

    def test_delete_key_idempotent(self, file_backend):
        """Test that deleting non-existent key doesn't raise error."""
        # Should not raise
        file_backend.delete_key("nonexistent")

    def test_key_exists(self, file_backend):
        """Test checking if key exists."""
        assert file_backend.key_exists("test-key") is False

        key = generate_encryption_key()
        file_backend.save_key(key, "test-key")

        assert file_backend.key_exists("test-key") is True

    def test_list_keys(self, file_backend):
        """Test listing all keys."""
        # Initially empty
        keys = file_backend.list_keys()
        assert len(keys) == 0

        # Add some keys
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()

        file_backend.save_key(key1, "current")
        file_backend.save_key(key2, "old-key")

        keys = file_backend.list_keys()

        assert len(keys) == 2
        assert all(isinstance(k, KeyInfo) for k in keys)
        assert all(k.backend == "file" for k in keys)

        # Check current key marked
        current_keys = [k for k in keys if k.is_current]
        assert len(current_keys) == 1
        assert current_keys[0].key_id == "current"

    def test_persistence_across_instances(self, temp_dir):
        """Test that keys persist across backend instances."""
        key = generate_encryption_key()

        # Save with first instance
        manager1 = FileBackend(temp_dir, "password")
        manager1.save_key(key, "test-key")

        # Load with second instance (same password)
        manager2 = FileBackend(temp_dir, "password")
        loaded = manager2.load_key("test-key")

        assert loaded == key

    def test_change_password(self, file_backend):
        """Test changing master password."""
        # Save some keys
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()

        file_backend.save_key(key1, "key1")
        file_backend.save_key(key2, "key2")

        # Change password
        file_backend.change_password("new-password-456")

        # Should still be able to load keys with new password
        loaded1 = file_backend.load_key("key1")
        loaded2 = file_backend.load_key("key2")

        assert loaded1 == key1
        assert loaded2 == key2

    def test_change_password_persistence(self, temp_dir):
        """Test password change persists across instances."""
        # Create backend and save key
        manager1 = FileBackend(temp_dir, "old-password")
        key = generate_encryption_key()
        manager1.save_key(key, "test-key")

        # Change password
        manager1.change_password("new-password")

        # New instance with new password should work
        manager2 = FileBackend(temp_dir, "new-password")
        loaded = manager2.load_key("test-key")

        assert loaded == key

        # Old password should not work
        manager3 = FileBackend(temp_dir, "old-password")
        with pytest.raises(KeyStorageError):
            manager3.load_key("test-key")

    def test_change_password_empty(self, file_backend):
        """Test that changing to empty password raises error."""
        with pytest.raises(ValueError, match="New password cannot be empty"):
            file_backend.change_password("")

    def test_verify_password_correct(self, file_backend):
        """Test verifying correct password."""
        key = generate_encryption_key()
        file_backend.save_key(key, "test-key")

        assert file_backend.verify_password() is True

    def test_verify_password_wrong(self, temp_dir):
        """Test verifying wrong password."""
        # Save key with correct password
        manager1 = FileBackend(temp_dir, "correct")
        key = generate_encryption_key()
        manager1.save_key(key, "test-key")

        # Load with wrong password
        manager2 = FileBackend(temp_dir, "wrong")

        assert manager2.verify_password() is False

    def test_verify_password_no_keys(self, file_backend):
        """Test verifying password when no keys exist."""
        # Should return True (cannot verify)
        assert file_backend.verify_password() is True

    def test_multiple_keys(self, file_backend):
        """Test storing and retrieving multiple keys."""
        keys = {}
        for i in range(10):
            key = generate_encryption_key()
            key_id = f"key-{i}"
            keys[key_id] = key
            file_backend.save_key(key, key_id)

        # Verify all keys can be loaded
        for key_id, original_key in keys.items():
            loaded = file_backend.load_key(key_id)
            assert loaded == original_key

    def test_unicode_key_id(self, file_backend):
        """Test using Unicode characters in key IDs."""
        key = generate_encryption_key()
        key_id = "клавиша-中文-🔐"

        file_backend.save_key(key, key_id)
        loaded = file_backend.load_key(key_id)

        assert loaded == key

    def test_keyfile_corruption_detection(self, temp_dir):
        """Test that corrupted keyfile is detected."""
        manager = FileBackend(temp_dir, "password")
        key = generate_encryption_key()
        manager.save_key(key, "test")

        # Corrupt the keyfile
        keyfile_path = Path(temp_dir) / "keyfile.enc"
        with open(keyfile_path, 'w') as f:
            f.write("corrupted data {invalid json")

        # Should raise error when loading
        with pytest.raises(KeyStorageError, match="Failed to parse"):
            FileBackend(temp_dir, "password")

    def test_keyfile_missing_fields(self, temp_dir):
        """Test that keyfile with missing fields is detected."""
        # Create invalid keyfile
        keyfile_path = Path(temp_dir) / "keyfile.enc"
        keyfile_path.parent.mkdir(parents=True, exist_ok=True)

        with open(keyfile_path, 'w') as f:
            f.write('{"version": 1}')  # Missing 'salt' and 'keys'

        with pytest.raises(KeyStorageError, match="missing required fields"):
            FileBackend(temp_dir, "password")

    def test_keyfile_unsupported_version(self, temp_dir):
        """Test that unsupported keyfile version is detected."""
        # Create keyfile with unsupported version
        keyfile_path = Path(temp_dir) / "keyfile.enc"
        keyfile_path.parent.mkdir(parents=True, exist_ok=True)

        with open(keyfile_path, 'w') as f:
            f.write('{"version": 99, "salt": "abc", "keys": {}}')

        with pytest.raises(KeyStorageError, match="Unsupported keyfile version"):
            FileBackend(temp_dir, "password")
