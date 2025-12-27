"""
Unit tests for BackupManager.
"""

import pytest
import os
import json
import tempfile
import shutil
from pathlib import Path
from unittest.mock import Mock
from datetime import datetime, timedelta, timezone

from secret_guard.storage.backup import BackupManager
from secret_guard.storage.keyring import KeyManager
from secret_guard.utils.crypto import generate_encryption_key


@pytest.fixture
def temp_backup_dir():
    """Create a temporary backup directory."""
    temp_dir = tempfile.mkdtemp()
    yield temp_dir
    shutil.rmtree(temp_dir)


@pytest.fixture
def mock_key_manager():
    """Create a mock KeyManager with a test encryption key."""
    key = generate_encryption_key()
    key_manager = Mock(spec=KeyManager)
    key_manager.load_key.return_value = key
    return key_manager


@pytest.fixture
def backup_manager(temp_backup_dir, mock_key_manager):
    """Create a BackupManager instance for testing."""
    return BackupManager(
        backup_path=temp_backup_dir,
        key_manager=mock_key_manager
    )


@pytest.fixture
def test_file(tmp_path):
    """Create a test file."""
    test_file = tmp_path / "test.env"
    test_file.write_text("SECRET_KEY=test123\nAPI_KEY=abc456\n")
    return test_file


class TestBackupManager:
    """Test BackupManager class."""

    def test_initialization(self, temp_backup_dir, mock_key_manager):
        """Test BackupManager initialization."""
        bm = BackupManager(
            backup_path=temp_backup_dir,
            key_manager=mock_key_manager
        )

        assert bm.backup_path == temp_backup_dir
        assert bm.key_manager == mock_key_manager
        assert bm.key is not None

        # Backup directory should be created
        assert os.path.exists(temp_backup_dir)

    def test_default_backup_path(self, mock_key_manager):
        """Test default backup path selection."""
        bm = BackupManager(key_manager=mock_key_manager)

        # Should return a platform-specific path
        assert bm.backup_path is not None
        assert "secret-guard" in bm.backup_path
        assert "backups" in bm.backup_path

    def test_create_backup(self, backup_manager, test_file):
        """Test creating a backup."""
        session_id = "test-session-123"

        # Create backup
        backup_path = backup_manager.create_backup(str(test_file), session_id)

        # Verify backup file was created
        assert os.path.exists(backup_path)

        # Verify backup is in correct session directory
        assert session_id in backup_path

        # Verify metadata was created
        metadata_file = backup_manager._get_metadata_file(session_id)
        assert metadata_file.exists()

    def test_create_backup_encryption(self, backup_manager, test_file):
        """Test that backup content is encrypted."""
        session_id = "test-session-123"
        original_content = test_file.read_text()

        # Create backup
        backup_path = backup_manager.create_backup(str(test_file), session_id)

        # Read backup file
        with open(backup_path, 'r') as f:
            backup_content = f.read()

        # Backup should not contain original plaintext
        assert original_content not in backup_content
        assert "SECRET_KEY" not in backup_content
        assert "test123" not in backup_content

    def test_create_backup_nonexistent_file(self, backup_manager):
        """Test creating backup of nonexistent file raises error."""
        with pytest.raises(FileNotFoundError):
            backup_manager.create_backup("/nonexistent/file.txt", "session-id")

    def test_create_backup_no_key(self, temp_backup_dir, tmp_path):
        """Test creating backup without encryption key raises error."""
        bm = BackupManager(backup_path=temp_backup_dir, key_manager=None)

        # Create a real test file
        test_file = tmp_path / "test.txt"
        test_file.write_text("content\n")

        # Should fail without key
        with pytest.raises(ValueError):
            bm.create_backup(str(test_file), "session-id")

    def test_restore_backup(self, backup_manager, test_file, tmp_path):
        """Test restoring from backup."""
        session_id = "test-session-123"
        original_content = test_file.read_text()

        # Create backup
        backup_path = backup_manager.create_backup(str(test_file), session_id)

        # Restore to a different location
        restore_path = tmp_path / "restored.env"
        backup_manager.restore_backup(backup_path, str(restore_path))

        # Verify restored content matches original
        restored_content = restore_path.read_text()
        assert restored_content == original_content

    def test_restore_backup_roundtrip(self, backup_manager, test_file):
        """Test backup and restore roundtrip."""
        session_id = "test-session-123"
        original_content = test_file.read_text()

        # Create backup
        backup_path = backup_manager.create_backup(str(test_file), session_id)

        # Modify original file
        test_file.write_text("MODIFIED=content\n")

        # Restore from backup
        backup_manager.restore_from_session(session_id, str(test_file))

        # Verify original content restored
        restored_content = test_file.read_text()
        assert restored_content == original_content

    def test_restore_nonexistent_backup(self, backup_manager, tmp_path):
        """Test restoring from nonexistent backup raises error."""
        with pytest.raises(FileNotFoundError):
            backup_manager.restore_backup("/nonexistent/backup.enc", str(tmp_path / "file.txt"))

    def test_restore_no_key(self, temp_backup_dir, test_file):
        """Test restoring without encryption key raises error."""
        # Create backup with key
        key_manager = Mock(spec=KeyManager)
        key_manager.load_key.return_value = generate_encryption_key()
        bm = BackupManager(backup_path=temp_backup_dir, key_manager=key_manager)

        session_id = "test-session"
        backup_path = bm.create_backup(str(test_file), session_id)

        # Try to restore without key
        bm_no_key = BackupManager(backup_path=temp_backup_dir, key_manager=None)

        with pytest.raises(ValueError):
            bm_no_key.restore_backup(backup_path, str(test_file) + ".restored")

    def test_list_backups(self, backup_manager, test_file, tmp_path):
        """Test listing backups for a session."""
        session_id = "test-session-123"

        # Create multiple backups
        file1 = test_file
        file2 = tmp_path / "file2.env"
        file2.write_text("DATA=value\n")

        backup_manager.create_backup(str(file1), session_id)
        backup_manager.create_backup(str(file2), session_id)

        # List backups
        backups = backup_manager.list_backups(session_id)

        assert len(backups) == 2
        assert any(b["filepath"] == str(file1.absolute()) for b in backups)
        assert any(b["filepath"] == str(file2.absolute()) for b in backups)

    def test_list_backups_empty(self, backup_manager):
        """Test listing backups for session with no backups."""
        backups = backup_manager.list_backups("nonexistent-session")
        assert backups == []

    def test_backup_metadata(self, backup_manager, test_file):
        """Test backup metadata is correct."""
        session_id = "test-session-123"

        # Create backup
        backup_manager.create_backup(str(test_file), session_id)

        # Get metadata
        backups = backup_manager.list_backups(session_id)
        assert len(backups) == 1

        backup_info = backups[0]
        assert backup_info["filepath"] == str(test_file.absolute())
        assert backup_info["size"] > 0
        assert "mode" in backup_info
        assert "mtime" in backup_info
        assert "backup_time" in backup_info
        assert "content_hash" in backup_info

    def test_get_backup_info(self, backup_manager, test_file):
        """Test getting specific backup info."""
        session_id = "test-session-123"

        backup_manager.create_backup(str(test_file), session_id)

        # Get backup info
        info = backup_manager.get_backup_info(session_id, str(test_file))

        assert info is not None
        assert info["filepath"] == str(test_file.absolute())

    def test_get_backup_info_not_found(self, backup_manager):
        """Test getting backup info for nonexistent backup."""
        info = backup_manager.get_backup_info("session-id", "/nonexistent/file.txt")
        assert info is None

    def test_cleanup_old_backups(self, backup_manager, test_file, tmp_path):
        """Test cleaning up old backups."""
        session_id = "old-session"

        # Create backup
        backup_manager.create_backup(str(test_file), session_id)

        # Manually modify metadata to make backup appear old
        metadata_file = backup_manager._get_metadata_file(session_id)
        with open(metadata_file, 'r') as f:
            metadata = json.load(f)

        # Set backup time to 40 days ago
        old_time = (datetime.now(timezone.utc) - timedelta(days=40)).isoformat()
        for backup in metadata["backups"]:
            backup["backup_time"] = old_time

        with open(metadata_file, 'w') as f:
            json.dump(metadata, f)

        # Cleanup old backups (default 30 days)
        backup_manager.cleanup_old_backups(days=30)

        # Session directory should be removed
        session_dir = backup_manager._get_session_backup_dir(session_id)
        assert not session_dir.exists()

    def test_cleanup_keeps_recent_backups(self, backup_manager, test_file):
        """Test that recent backups are not cleaned up."""
        session_id = "recent-session"

        # Create backup
        backup_manager.create_backup(str(test_file), session_id)

        # Cleanup (backups are recent, should not be removed)
        backup_manager.cleanup_old_backups(days=30)

        # Session directory should still exist
        session_dir = backup_manager._get_session_backup_dir(session_id)
        assert session_dir.exists()

    def test_get_session_backup_size(self, backup_manager, test_file, tmp_path):
        """Test getting total backup size for a session."""
        session_id = "test-session"

        # Create multiple backups
        file1 = test_file
        file2 = tmp_path / "file2.env"
        file2.write_text("LARGE_DATA=" + "x" * 10000 + "\n")

        backup_manager.create_backup(str(file1), session_id)
        backup_manager.create_backup(str(file2), session_id)

        # Get total size
        total_size = backup_manager.get_session_backup_size(session_id)

        assert total_size > 0
        # Should be larger than original files due to encryption overhead
        assert total_size >= file1.stat().st_size + file2.stat().st_size

    def test_get_session_backup_size_nonexistent(self, backup_manager):
        """Test getting backup size for nonexistent session."""
        size = backup_manager.get_session_backup_size("nonexistent-session")
        assert size == 0

    def test_delete_session_backups(self, backup_manager, test_file):
        """Test deleting all backups for a session."""
        session_id = "test-session"

        # Create backup
        backup_manager.create_backup(str(test_file), session_id)

        # Verify it exists
        session_dir = backup_manager._get_session_backup_dir(session_id)
        assert session_dir.exists()

        # Delete session backups
        backup_manager.delete_session_backups(session_id)

        # Should no longer exist
        assert not session_dir.exists()

    def test_hash_filepath_consistent(self, backup_manager):
        """Test that filepath hashing is consistent."""
        filepath = "/test/path/file.env"

        hash1 = backup_manager._hash_filepath(filepath)
        hash2 = backup_manager._hash_filepath(filepath)

        assert hash1 == hash2

    def test_hash_filepath_unique(self, backup_manager):
        """Test that different filepaths get different hashes."""
        hash1 = backup_manager._hash_filepath("/path/file1.env")
        hash2 = backup_manager._hash_filepath("/path/file2.env")

        assert hash1 != hash2

    def test_backup_preserves_binary_content(self, backup_manager, tmp_path):
        """Test that binary content is preserved through backup/restore."""
        # Create a binary file
        binary_file = tmp_path / "test.bin"
        binary_content = bytes(range(256))  # All byte values 0-255
        binary_file.write_bytes(binary_content)

        session_id = "binary-session"

        # Create backup
        backup_manager.create_backup(str(binary_file), session_id)

        # Restore
        restore_path = tmp_path / "restored.bin"
        backup_manager.restore_from_session(session_id, str(binary_file), str(restore_path))

        # Verify binary content matches
        restored_content = restore_path.read_bytes()
        assert restored_content == binary_content

    def test_multiple_backups_same_session(self, backup_manager, test_file, tmp_path):
        """Test creating multiple backups in the same session."""
        session_id = "multi-backup-session"

        # Create multiple files
        files = []
        for i in range(5):
            file = tmp_path / f"file{i}.txt"
            file.write_text(f"Content {i}\n")
            files.append(file)

        # Backup all files in same session
        for file in files:
            backup_manager.create_backup(str(file), session_id)

        # Verify all backups exist
        backups = backup_manager.list_backups(session_id)
        assert len(backups) == 5

        # Verify all can be restored
        for file in files:
            original_content = file.read_text()
            file.write_text("MODIFIED\n")

            backup_manager.restore_from_session(session_id, str(file))

            restored_content = file.read_text()
            assert restored_content == original_content
