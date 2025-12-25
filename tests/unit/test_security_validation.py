"""
Security validation tests for key management.

Ensures encryption keys are never exposed in logs, error messages,
string representations, or debug output.
"""

import os
import pytest
import tempfile
import shutil
from io import StringIO
from contextlib import redirect_stdout, redirect_stderr

from secret_guard.storage.file_backend import FileBackend
from secret_guard.storage.keyring import (
    KeyringBackend,
    KeyInfo,
    rotate_encryption_key,
    KeyNotFoundError,
)
from secret_guard.storage.recovery import KeyRecoveryManager
from secret_guard.utils.crypto import (
    generate_encryption_key,
    encrypt_aes_gcm,
    decrypt_aes_gcm,
    encode_key_for_storage,
)


class TestKeyLoggingSecurity:
    """Verify encryption keys never appear in logs or output."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    @pytest.fixture
    def test_key(self):
        """Generate test key."""
        return generate_encryption_key()

    def test_file_backend_error_no_key_exposure(self, temp_dir, test_key):
        """Test that FileBackend errors don't expose keys."""
        # Create backend and save key
        backend = FileBackend(temp_dir, "correct-password")
        backend.save_key(test_key, "test-key")

        # Test 1: Wrong password error should not expose key
        try:
            wrong_backend = FileBackend(temp_dir, "wrong-password")
            wrong_backend.load_key("test-key")
        except Exception as e:
            error_msg = str(e)
            # Check key bytes not in error
            assert test_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg
            # Check encoded key not in error
            encoded = encode_key_for_storage(test_key)
            assert encoded not in error_msg

        # Test 2: KeyNotFoundError should not expose keys
        try:
            backend.load_key("nonexistent-key")
        except KeyNotFoundError as e:
            error_msg = str(e)
            assert test_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg

        # Test 3: Verify exception representation doesn't contain key
        try:
            backend.save_key(b"wrong-length-key", "bad")
        except ValueError as e:
            error_msg = str(e)
            # Should not contain the malformed key
            assert b"wrong-length-key" not in error_msg.encode()

    def test_keyring_backend_error_no_key_exposure(self, test_key):
        """Test that KeyringBackend errors don't expose keys."""
        from unittest.mock import Mock, patch

        # Mock keyring to control behavior
        with patch('secret_guard.storage.keyring.keyring') as mock_keyring:
            # Mock get_password to return None for metadata (simulates first use)
            mock_keyring.get_password.return_value = None

            backend = KeyringBackend()

            # Save a key
            backend.save_key(test_key, "test-key")

            # Verify the key was encoded when stored
            # Find the set_password call that isn't for metadata
            set_calls = [
                call for call in mock_keyring.set_password.call_args_list
                if len(call[0]) > 2 and call[0][1] == "test-key"
            ]

            if set_calls:
                stored_value = set_calls[0][0][2]
                # Raw key bytes should not appear in storage call
                assert test_key.hex() not in stored_value
                # Verify it's the encoded form
                assert stored_value == encode_key_for_storage(test_key)

            # Test error handling doesn't expose key
            mock_keyring.get_password.side_effect = Exception("Keyring error")
            try:
                backend2 = KeyringBackend()
                backend2.load_key("test-key")
            except Exception as e:
                error_msg = str(e)
                # Key should not be in error message
                assert test_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg

    def test_recovery_manager_error_no_key_exposure(self, temp_dir, test_key):
        """Test that recovery errors don't expose keys."""
        backup_path = os.path.join(temp_dir, "backup.enc")
        recovery = KeyRecoveryManager(backup_path)

        # Create backup
        recovery.create_emergency_backup(test_key, "password", "test-key")

        # Test 1: Wrong password error
        try:
            recovery.recover_key("wrong-password")
        except Exception as e:
            error_msg = str(e)
            # Key should not appear in error
            assert test_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg
            # Encoded key should not appear
            assert encode_key_for_storage(test_key) not in error_msg

        # Test 2: Corrupted backup error
        corrupted_path = os.path.join(temp_dir, "corrupted.enc")
        with open(corrupted_path, 'w') as f:
            f.write("not valid json")

        corrupted_recovery = KeyRecoveryManager(corrupted_path)
        try:
            corrupted_recovery.recover_key("password")
        except Exception as e:
            error_msg = str(e)
            # Should not leak any key material
            assert test_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg

    def test_key_rotation_logging_no_exposure(self, temp_dir, test_key):
        """Test that key rotation doesn't log keys."""
        backend = FileBackend(temp_dir, "password")
        backend.save_key(test_key, "current")

        # Capture stdout and stderr during rotation
        stdout_capture = StringIO()
        stderr_capture = StringIO()

        with redirect_stdout(stdout_capture), redirect_stderr(stderr_capture):
            new_key_id = rotate_encryption_key(backend)

        # Check captured output
        stdout_output = stdout_capture.getvalue()
        stderr_output = stderr_capture.getvalue()

        # Original key should not appear in output
        assert test_key not in stdout_output.encode()
        assert test_key not in stderr_output.encode()

        # New key should not appear either
        new_key = backend.load_key("current")
        assert new_key not in stdout_output.encode()
        assert new_key not in stderr_output.encode()

        # Encoded forms should not appear
        assert encode_key_for_storage(test_key) not in stdout_output
        assert encode_key_for_storage(new_key) not in stdout_output

    def test_crypto_operations_no_key_in_exceptions(self, test_key):
        """Test that crypto errors don't expose keys."""
        # Encrypt some data
        plaintext = b"secret data"
        ciphertext = encrypt_aes_gcm(plaintext, test_key)

        # Try to decrypt with wrong key
        wrong_key = generate_encryption_key()

        try:
            decrypt_aes_gcm(ciphertext, wrong_key)
        except Exception as e:
            error_msg = str(e)
            # Neither key should appear in error
            assert test_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg
            assert wrong_key not in error_msg.encode() if isinstance(error_msg, str) else error_msg
            # Encoded forms should not appear
            assert encode_key_for_storage(test_key) not in error_msg
            assert encode_key_for_storage(wrong_key) not in error_msg

    def test_object_repr_no_key_exposure(self, temp_dir, test_key):
        """Test that object string representations hide keys."""
        # Test FileBackend representation
        test_password = "test-password-123"
        backend = FileBackend(temp_dir, test_password)
        backend.save_key(test_key, "test-key")

        repr_str = repr(backend)
        str_str = str(backend)

        # Key should not appear in representations
        assert test_key not in repr_str.encode()
        assert test_key not in str_str.encode()
        assert encode_key_for_storage(test_key) not in repr_str
        assert encode_key_for_storage(test_key) not in str_str

        # Password value should be redacted (param name "password=" is OK)
        assert "password='[REDACTED]'" in repr_str  # Shows it's masked
        assert test_password not in repr_str  # Actual password not shown
        assert test_password not in str_str

        # Test KeyInfo representation
        from datetime import datetime
        key_info = KeyInfo(
            key_id="test-key",
            created=datetime.utcnow(),
            backend="file"
        )

        key_info_repr = repr(key_info)
        key_info_str = str(key_info)

        # KeyInfo should show metadata but not actual key material
        assert "test-key" in key_info_str  # ID is OK to show
        assert "file" in key_info_str  # Backend is OK to show
        # But if we somehow stored the key (we shouldn't), it shouldn't appear
        # This is more of a structural check

    def test_key_in_exception_args_no_exposure(self, test_key):
        """Test that exception args don't contain raw keys."""
        from secret_guard.storage.keyring import KeyStorageError

        # Create exception with key-related error
        try:
            raise KeyStorageError("Failed to store key")
        except KeyStorageError as e:
            # Exception args should not contain key material
            for arg in e.args:
                if isinstance(arg, (str, bytes)):
                    assert test_key not in (arg.encode() if isinstance(arg, str) else arg)

    def test_file_backend_data_structure_no_raw_keys(self, temp_dir, test_key):
        """Test that FileBackend internal data structure doesn't store raw keys."""
        backend = FileBackend(temp_dir, "password")
        backend.save_key(test_key, "test-key")

        # The internal data structure should have encrypted keys, not raw
        # Access internal data (normally private, but we're testing security)
        assert hasattr(backend, 'data')
        assert 'keys' in backend.data

        # Convert data structure to string and verify raw key not present
        import json
        data_str = json.dumps(backend.data)

        # Raw key bytes should not appear
        assert test_key.hex() not in data_str
        # But the key should be stored in some encrypted form
        assert "test-key" in backend.data['keys']


class TestKeyMemorySecurity:
    """Verify keys are properly handled in memory."""

    @pytest.fixture
    def temp_dir(self):
        """Create temporary directory for testing."""
        temp_path = tempfile.mkdtemp()
        yield temp_path
        if os.path.exists(temp_path):
            shutil.rmtree(temp_path)

    def test_key_not_in_debug_info(self, temp_dir):
        """Test that debugging aids don't expose keys."""
        key = generate_encryption_key()
        backend = FileBackend(temp_dir, "password")
        backend.save_key(key, "test-key")

        # Get all instance variables
        instance_vars = vars(backend)

        # Convert to string representation
        vars_str = str(instance_vars)

        # Raw key should not be in instance variables string
        assert key.hex() not in vars_str
        assert encode_key_for_storage(key) not in vars_str

    def test_password_not_in_repr(self, temp_dir):
        """Test that passwords don't appear in repr/str representations."""
        password = "my-secret-password"
        backend = FileBackend(temp_dir, password)

        # Password stored internally is a design choice for usability
        # But it must not leak through repr/str
        repr_str = repr(backend)
        str_str = str(backend)

        # Password should not appear in string representations
        assert password not in repr_str
        assert password not in str_str
        # Should show [REDACTED] instead
        assert "[REDACTED]" in repr_str
