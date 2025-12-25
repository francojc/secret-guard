"""
Unit tests for key management backends.

Tests KeyManager interface, KeyringBackend, EnvBackend, and key rotation.
"""

import os
import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime

from secret_guard.storage.keyring import (
    KeyManager,
    KeyringBackend,
    EnvBackend,
    KeyInfo,
    KeyNotFoundError,
    KeyStorageError,
    KeyringNotAvailableError,
    get_key_manager,
    rotate_encryption_key,
)
from secret_guard.utils.crypto import (
    generate_encryption_key,
    encode_key_for_storage,
)


class TestKeyInfo:
    """Test KeyInfo dataclass."""

    def test_key_info_creation(self):
        """Test creating KeyInfo object."""
        now = datetime.utcnow()
        info = KeyInfo(
            key_id="test-key",
            created=now,
            backend="keyring",
            is_current=True
        )

        assert info.key_id == "test-key"
        assert info.created == now
        assert info.backend == "keyring"
        assert info.is_current is True

    def test_key_info_defaults(self):
        """Test KeyInfo with default values."""
        now = datetime.utcnow()
        info = KeyInfo(
            key_id="test",
            created=now,
            backend="file"
        )

        assert info.is_current is False  # Default


class TestKeyringBackend:
    """Test system keyring-based key storage."""

    @pytest.fixture
    def mock_keyring(self):
        """Mock keyring module."""
        with patch('secret_guard.storage.keyring.keyring') as mock:
            # Setup mock keyring backend
            mock_backend = MagicMock()
            mock_backend.__class__.__name__ = "KeyringBackend"
            mock.get_keyring.return_value = mock_backend

            # Mock keyring operations
            mock.get_password.return_value = None
            mock.set_password.return_value = None
            mock.delete_password.return_value = None

            yield mock

    def test_init_success(self, mock_keyring):
        """Test successful initialization."""
        manager = KeyringBackend()
        assert manager is not None
        assert isinstance(manager.metadata, dict)

    def test_init_no_keyring(self):
        """Test initialization fails when keyring unavailable."""
        with patch('secret_guard.storage.keyring.keyring') as mock:
            mock.get_keyring.return_value = None

            with pytest.raises(KeyringNotAvailableError):
                KeyringBackend()

    def test_init_fail_keyring(self):
        """Test initialization fails with fail keyring."""
        with patch('secret_guard.storage.keyring.keyring') as mock:
            mock_backend = MagicMock()
            mock_backend.__class__.__name__ = "FailKeyring"
            mock.get_keyring.return_value = mock_backend

            with pytest.raises(KeyringNotAvailableError, match="not functional"):
                KeyringBackend()

    def test_save_key(self, mock_keyring):
        """Test saving key to keyring."""
        manager = KeyringBackend()
        key = generate_encryption_key()

        manager.save_key(key, "test-key")

        # Verify keyring.set_password was called
        assert mock_keyring.set_password.call_count >= 1

        # Verify metadata updated
        assert "test-key" in manager.metadata

    def test_save_key_wrong_length(self, mock_keyring):
        """Test that saving wrong-length key raises error."""
        manager = KeyringBackend()

        with pytest.raises(ValueError, match="Key must be 32 bytes"):
            manager.save_key(b"short", "test")

    def test_load_key(self, mock_keyring):
        """Test loading key from keyring."""
        manager = KeyringBackend()
        key = generate_encryption_key()
        encoded = encode_key_for_storage(key)

        # Mock keyring to return our encoded key
        mock_keyring.get_password.return_value = encoded

        loaded = manager.load_key("test-key")

        assert loaded == key
        mock_keyring.get_password.assert_called_with("secret-guard", "test-key")

    def test_load_key_not_found(self, mock_keyring):
        """Test loading non-existent key raises error."""
        manager = KeyringBackend()
        mock_keyring.get_password.return_value = None

        with pytest.raises(KeyNotFoundError):
            manager.load_key("nonexistent")

    def test_delete_key(self, mock_keyring):
        """Test deleting key from keyring."""
        manager = KeyringBackend()

        # Add key to metadata
        manager.metadata["test-key"] = {
            "created": datetime.utcnow().isoformat(),
            "backend": "keyring"
        }

        manager.delete_key("test-key")

        mock_keyring.delete_password.assert_called_with("secret-guard", "test-key")
        assert "test-key" not in manager.metadata

    def test_key_exists(self, mock_keyring):
        """Test checking if key exists."""
        manager = KeyringBackend()

        # Key exists
        mock_keyring.get_password.return_value = "some-data"
        assert manager.key_exists("existing") is True

        # Key doesn't exist
        mock_keyring.get_password.return_value = None
        assert manager.key_exists("nonexistent") is False

    def test_list_keys(self, mock_keyring):
        """Test listing all keys."""
        manager = KeyringBackend()

        # Add some metadata
        manager.metadata = {
            "current": {
                "created": "2024-01-01T00:00:00",
                "backend": "keyring"
            },
            "old-key": {
                "created": "2023-12-01T00:00:00",
                "backend": "keyring"
            }
        }

        keys = manager.list_keys()

        assert len(keys) == 2
        assert all(isinstance(k, KeyInfo) for k in keys)

        # Check current key is marked
        current_keys = [k for k in keys if k.is_current]
        assert len(current_keys) == 1
        assert current_keys[0].key_id == "current"


class TestEnvBackend:
    """Test environment variable-based key storage."""

    def test_load_key_success(self):
        """Test loading key from environment."""
        key = generate_encryption_key()
        encoded = encode_key_for_storage(key)

        os.environ["SECRET_GUARD_KEY_TEST"] = encoded

        try:
            manager = EnvBackend()
            loaded = manager.load_key("test")

            assert loaded == key
        finally:
            del os.environ["SECRET_GUARD_KEY_TEST"]

    def test_load_key_not_found(self):
        """Test loading non-existent key raises error."""
        manager = EnvBackend()

        with pytest.raises(KeyNotFoundError, match="Environment variable not set"):
            manager.load_key("nonexistent")

    def test_load_key_invalid(self):
        """Test loading invalid key raises error."""
        os.environ["SECRET_GUARD_KEY_INVALID"] = "not-valid-base64!!!"

        try:
            manager = EnvBackend()

            with pytest.raises(KeyStorageError, match="Invalid key"):
                manager.load_key("invalid")
        finally:
            del os.environ["SECRET_GUARD_KEY_INVALID"]

    def test_save_key_not_supported(self):
        """Test that saving key raises NotImplementedError."""
        manager = EnvBackend()

        with pytest.raises(NotImplementedError, match="read-only"):
            manager.save_key(generate_encryption_key(), "test")

    def test_delete_key_not_supported(self):
        """Test that deleting key raises NotImplementedError."""
        manager = EnvBackend()

        with pytest.raises(NotImplementedError, match="read-only"):
            manager.delete_key("test")

    def test_key_exists(self):
        """Test checking if key exists in environment."""
        manager = EnvBackend()

        # Set test key
        os.environ["SECRET_GUARD_KEY_EXISTS"] = "data"

        try:
            assert manager.key_exists("exists") is True
            assert manager.key_exists("nonexistent") is False
        finally:
            del os.environ["SECRET_GUARD_KEY_EXISTS"]

    def test_list_keys(self):
        """Test listing keys from environment."""
        # Set multiple test keys
        os.environ["SECRET_GUARD_KEY_ONE"] = "data1"
        os.environ["SECRET_GUARD_KEY_TWO"] = "data2"
        os.environ["SECRET_GUARD_KEY_CURRENT"] = "data3"
        os.environ["OTHER_VAR"] = "ignored"

        try:
            manager = EnvBackend()
            keys = manager.list_keys()

            # Should find 3 SECRET_GUARD_KEY_* vars
            assert len(keys) == 3

            # All should be KeyInfo objects
            assert all(isinstance(k, KeyInfo) for k in keys)

            # Check backends
            assert all(k.backend == "env" for k in keys)

            # Check current key marked
            current_keys = [k for k in keys if k.is_current]
            assert len(current_keys) == 1
            assert current_keys[0].key_id == "current"

        finally:
            for var in ["SECRET_GUARD_KEY_ONE", "SECRET_GUARD_KEY_TWO",
                       "SECRET_GUARD_KEY_CURRENT", "OTHER_VAR"]:
                if var in os.environ:
                    del os.environ[var]


class TestBackendSelection:
    """Test get_key_manager backend selection."""

    @pytest.fixture
    def mock_config(self):
        """Mock configuration object."""
        config = Mock()
        config.key_management = {
            'backend': 'keyring',
            'fallback': 'file'
        }
        config.storage_path = '.secret-guard'
        return config

    @patch('secret_guard.storage.keyring.KeyringBackend')
    def test_get_keyring_backend(self, mock_keyring_class, mock_config):
        """Test selecting keyring backend."""
        mock_keyring_class.return_value = Mock()

        manager = get_key_manager(mock_config)

        assert mock_keyring_class.called
        assert manager is not None

    @patch('secret_guard.storage.keyring.KeyringBackend')
    @patch('secret_guard.storage.file_backend.FileBackend')
    @patch('getpass.getpass')
    def test_fallback_to_file(self, mock_getpass, mock_file_class,
                              mock_keyring_class, mock_config):
        """Test fallback to file backend when keyring unavailable."""
        # Make keyring raise error
        mock_keyring_class.side_effect = KeyringNotAvailableError("Test")

        # Mock file backend
        mock_file_class.return_value = Mock()

        # Mock password prompt
        mock_getpass.return_value = "test-password"

        manager = get_key_manager(mock_config)

        assert mock_file_class.called
        assert manager is not None

    def test_env_backend(self, mock_config):
        """Test selecting env backend."""
        mock_config.key_management = {'backend': 'env'}

        manager = get_key_manager(mock_config)

        assert isinstance(manager, EnvBackend)

    def test_unknown_backend(self, mock_config):
        """Test unknown backend raises error."""
        mock_config.key_management = {'backend': 'unknown'}

        with pytest.raises(KeyStorageError, match="Unknown backend"):
            get_key_manager(mock_config)


class TestKeyRotation:
    """Test key rotation functionality."""

    @pytest.fixture
    def mock_manager(self):
        """Mock key manager."""
        manager = Mock(spec=KeyManager)
        manager.key_exists.return_value = True
        manager.load_key.return_value = generate_encryption_key()
        return manager

    def test_rotate_key_success(self, mock_manager):
        """Test successful key rotation."""
        new_key_id = rotate_encryption_key(mock_manager, "current")

        # Should have generated new key ID
        assert new_key_id.startswith("key_")
        assert len(new_key_id) == 16  # "key_" + 12 hex chars

        # Should have called save_key multiple times
        # (new key, current pointer, archived old key)
        assert mock_manager.save_key.call_count == 3

    def test_rotate_key_old_not_found(self, mock_manager):
        """Test rotation fails if old key doesn't exist."""
        mock_manager.key_exists.return_value = False

        with pytest.raises(KeyNotFoundError):
            rotate_encryption_key(mock_manager, "nonexistent")

    def test_rotate_preserves_old_key(self, mock_manager):
        """Test that old key is archived."""
        old_key = generate_encryption_key()
        mock_manager.load_key.return_value = old_key

        rotate_encryption_key(mock_manager, "current")

        # Check that old key was saved with archived ID
        save_calls = mock_manager.save_key.call_args_list
        archived_calls = [c for c in save_calls if "old_" in c[0][1]]

        assert len(archived_calls) == 1
        archived_key, archived_id = archived_calls[0][0]
        assert archived_key == old_key
        assert archived_id.startswith("old_current_")

    def test_rotate_updates_current(self, mock_manager):
        """Test that 'current' pointer is updated."""
        rotate_encryption_key(mock_manager)

        # Find call that saved to "current"
        save_calls = mock_manager.save_key.call_args_list
        current_calls = [c for c in save_calls if c[0][1] == "current"]

        assert len(current_calls) == 1
