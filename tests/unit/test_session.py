"""
Unit tests for SessionManager.
"""

import pytest
import json
import os
import tempfile
import shutil
from pathlib import Path
from unittest.mock import Mock
from datetime import datetime

from secret_guard.core.session import (
    Session,
    SessionManager,
    ValidationResult,
)
from secret_guard.core.encryptor import Mapping, MappingEntry
from secret_guard.core.detector import Detection
from secret_guard.storage.keyring import KeyManager
from secret_guard.utils.crypto import generate_encryption_key


@pytest.fixture
def temp_storage():
    """Create a temporary storage directory."""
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
def session_manager(temp_storage, mock_key_manager):
    """Create a SessionManager instance for testing."""
    return SessionManager(
        storage_path=temp_storage,
        key_manager=mock_key_manager
    )


@pytest.fixture
def sample_mapping():
    """Create a sample Mapping object."""
    mapping = Mapping()
    detection = Detection(
        line_number=1,
        column_start=10,
        column_end=30,
        matched_text="AKIAIOSFODNN7EXAMPLE",
        pattern_name="AWS Access Key",
        confidence="high",
        context="AWS_KEY"
    )
    mapping.add("abc123", "encrypted_value", detection)
    return mapping


class TestSession:
    """Test Session data class."""

    def test_creation(self):
        """Test creating a Session."""
        session = Session(
            id="test-session-id",
            created="2024-01-01T00:00:00",
            files=["/path/to/file1.env"],
            status="active",
            metadata={"user": "testuser"}
        )

        assert session.id == "test-session-id"
        assert session.created == "2024-01-01T00:00:00"
        assert session.files == ["/path/to/file1.env"]
        assert session.status == "active"
        assert session.metadata["user"] == "testuser"


class TestValidationResult:
    """Test ValidationResult data class."""

    def test_valid_result(self):
        """Test creating a valid ValidationResult."""
        result = ValidationResult(valid=True, issues=[])
        assert result.valid is True
        assert len(result.issues) == 0

    def test_invalid_result(self):
        """Test creating an invalid ValidationResult."""
        result = ValidationResult(
            valid=False,
            issues=["File missing", "Mapping corrupted"]
        )
        assert result.valid is False
        assert len(result.issues) == 2


class TestSessionManager:
    """Test SessionManager class."""

    def test_initialization(self, temp_storage, mock_key_manager):
        """Test SessionManager initialization."""
        sm = SessionManager(
            storage_path=temp_storage,
            key_manager=mock_key_manager
        )

        assert sm.storage_path == temp_storage
        assert sm.key_manager == mock_key_manager
        assert sm.key is not None

        # Storage directories should be created
        sessions_dir = Path(temp_storage) / "sessions"
        assert sessions_dir.exists()

    def test_default_storage_path(self, mock_key_manager):
        """Test default storage path selection."""
        sm = SessionManager(key_manager=mock_key_manager)

        # Should return a platform-specific path
        assert sm.storage_path is not None
        assert "secret-guard" in sm.storage_path

    def test_create_session(self, session_manager):
        """Test creating a new session."""
        session = session_manager.create_session()

        assert session.id is not None
        assert len(session.id) > 0
        assert session.status == "active"
        assert session.files == []
        assert "user" in session.metadata
        assert "hostname" in session.metadata

        # Session directory should exist
        session_dir = session_manager._get_session_dir(session.id)
        assert session_dir.exists()

        # Session file should exist
        session_file = session_manager._get_session_file(session.id)
        assert session_file.exists()

    def test_create_multiple_sessions(self, session_manager):
        """Test creating multiple sessions with unique IDs."""
        session1 = session_manager.create_session()
        session2 = session_manager.create_session()

        assert session1.id != session2.id

    def test_save_and_load_mapping(self, session_manager, sample_mapping):
        """Test saving and loading a mapping."""
        session = session_manager.create_session()
        filepath = "/test/path/file.env"

        # Save mapping
        session_manager.save_mapping(session.id, filepath, sample_mapping)

        # Load mapping
        loaded = session_manager.load_mapping(session.id, filepath)

        assert len(loaded) == len(sample_mapping)
        entry = loaded.get("abc123")
        assert entry is not None
        assert entry.encrypted_value == "encrypted_value"

    def test_save_mapping_updates_session_files(self, session_manager, sample_mapping):
        """Test that saving a mapping updates session files list."""
        session = session_manager.create_session()
        filepath = "/test/path/file.env"

        # Save mapping
        session_manager.save_mapping(session.id, filepath, sample_mapping)

        # Reload session and check files list
        loaded_session = session_manager.load_session(session.id)
        assert filepath in loaded_session.files

    def test_load_nonexistent_mapping(self, session_manager):
        """Test loading a mapping that doesn't exist."""
        session = session_manager.create_session()
        filepath = "/test/path/nonexistent.env"

        with pytest.raises(FileNotFoundError):
            session_manager.load_mapping(session.id, filepath)

    def test_load_session(self, session_manager):
        """Test loading a session."""
        # Create session
        session = session_manager.create_session()

        # Load it back
        loaded = session_manager.load_session(session.id)

        assert loaded.id == session.id
        assert loaded.created == session.created
        assert loaded.status == session.status

    def test_load_nonexistent_session(self, session_manager):
        """Test loading a session that doesn't exist."""
        with pytest.raises(FileNotFoundError):
            session_manager.load_session("nonexistent-session-id")

    def test_list_sessions(self, session_manager):
        """Test listing all sessions."""
        # Create multiple sessions
        session1 = session_manager.create_session()
        session2 = session_manager.create_session()
        session3 = session_manager.create_session()

        # List all sessions
        sessions = session_manager.list_sessions()

        assert len(sessions) == 3
        session_ids = [s.id for s in sessions]
        assert session1.id in session_ids
        assert session2.id in session_ids
        assert session3.id in session_ids

    def test_list_sessions_sorted_by_date(self, session_manager):
        """Test that sessions are sorted by creation date (newest first)."""
        import time

        session1 = session_manager.create_session()
        time.sleep(0.01)  # Small delay to ensure different timestamps
        session2 = session_manager.create_session()
        time.sleep(0.01)
        session3 = session_manager.create_session()

        sessions = session_manager.list_sessions()

        # Newest should be first
        assert sessions[0].id == session3.id
        assert sessions[1].id == session2.id
        assert sessions[2].id == session1.id

    def test_list_sessions_filtered_by_status(self, session_manager):
        """Test listing sessions filtered by status."""
        # Create sessions with different statuses
        session1 = session_manager.create_session()  # active
        session2 = session_manager.create_session()  # active
        session3 = session_manager.create_session()  # will mark completed

        session_manager.complete_session(session3.id)

        # List only active
        active_sessions = session_manager.list_sessions(status="active")
        assert len(active_sessions) == 2

        # List only completed
        completed_sessions = session_manager.list_sessions(status="completed")
        assert len(completed_sessions) == 1
        assert completed_sessions[0].id == session3.id

    def test_validate_session_valid(self, session_manager, sample_mapping, tmp_path):
        """Test validating a valid session."""
        session = session_manager.create_session()

        # Create a real test file
        test_file = tmp_path / "test.env"
        test_file.write_text("TEST=value\n")

        # Save mapping for the file
        session_manager.save_mapping(session.id, str(test_file), sample_mapping)

        # Validate
        result = session_manager.validate_session(session.id)

        assert result.valid is True
        assert len(result.issues) == 0

    def test_validate_session_missing_file(self, session_manager, sample_mapping):
        """Test validating a session with missing protected file."""
        session = session_manager.create_session()
        filepath = "/nonexistent/path/file.env"

        # Save mapping for nonexistent file
        session_manager.save_mapping(session.id, filepath, sample_mapping)

        # Validate
        result = session_manager.validate_session(session.id)

        assert result.valid is False
        assert len(result.issues) > 0
        assert "missing" in result.issues[0].lower()

    def test_validate_session_missing_mapping(self, session_manager, tmp_path):
        """Test validating a session with missing mapping file."""
        session = session_manager.create_session()

        # Create a real test file
        test_file = tmp_path / "test.env"
        test_file.write_text("TEST=value\n")

        # Manually add file to session without creating mapping
        session.files.append(str(test_file))
        session_manager._save_session_metadata(session)

        # Validate
        result = session_manager.validate_session(session.id)

        assert result.valid is False
        assert "mapping file missing" in result.issues[0].lower()

    def test_validate_nonexistent_session(self, session_manager):
        """Test validating a nonexistent session."""
        result = session_manager.validate_session("nonexistent-id")

        assert result.valid is False
        assert "not found" in result.issues[0].lower()

    def test_complete_session(self, session_manager):
        """Test marking a session as completed."""
        session = session_manager.create_session()
        assert session.status == "active"

        # Complete it
        session_manager.complete_session(session.id)

        # Reload and verify
        loaded = session_manager.load_session(session.id)
        assert loaded.status == "completed"

    def test_mark_corrupted(self, session_manager):
        """Test marking a session as corrupted."""
        session = session_manager.create_session()

        # Mark corrupted
        session_manager.mark_corrupted(session.id)

        # Reload and verify
        loaded = session_manager.load_session(session.id)
        assert loaded.status == "corrupted"

    def test_get_active_session(self, session_manager):
        """Test getting the most recent active session."""
        import time

        session1 = session_manager.create_session()
        time.sleep(0.01)
        session2 = session_manager.create_session()
        time.sleep(0.01)
        session3 = session_manager.create_session()

        # Get most recent active
        active = session_manager.get_active_session()

        assert active is not None
        assert active.id == session3.id

    def test_get_active_session_none(self, session_manager):
        """Test getting active session when none exist."""
        active = session_manager.get_active_session()
        assert active is None

    def test_get_active_session_only_completed(self, session_manager):
        """Test getting active session when only completed sessions exist."""
        session = session_manager.create_session()
        session_manager.complete_session(session.id)

        active = session_manager.get_active_session()
        assert active is None

    def test_get_session_for_file(self, session_manager, sample_mapping, tmp_path):
        """Test finding session for a specific file."""
        test_file = tmp_path / "test.env"
        test_file.write_text("TEST=value\n")

        session = session_manager.create_session()
        session_manager.save_mapping(session.id, str(test_file), sample_mapping)

        # Find session for file
        found = session_manager.get_session_for_file(str(test_file))

        assert found is not None
        assert found.id == session.id

    def test_get_session_for_file_not_found(self, session_manager):
        """Test finding session for file that's not in any session."""
        found = session_manager.get_session_for_file("/nonexistent/file.env")
        assert found is None

    def test_delete_session(self, session_manager):
        """Test deleting a session."""
        session = session_manager.create_session()
        session_dir = session_manager._get_session_dir(session.id)

        assert session_dir.exists()

        # Delete session
        session_manager.delete_session(session.id)

        # Should no longer exist
        assert not session_dir.exists()

        # Should not be in session list
        sessions = session_manager.list_sessions()
        session_ids = [s.id for s in sessions]
        assert session.id not in session_ids

    def test_list_all_mappings(self, session_manager, sample_mapping, tmp_path):
        """Test listing all mappings for a session."""
        # Create test files
        file1 = tmp_path / "file1.env"
        file2 = tmp_path / "file2.env"
        file1.write_text("TEST1=value\n")
        file2.write_text("TEST2=value\n")

        session = session_manager.create_session()
        session_manager.save_mapping(session.id, str(file1), sample_mapping)
        session_manager.save_mapping(session.id, str(file2), sample_mapping)

        # List all mappings
        mappings = session_manager.list_all_mappings(session.id)

        assert len(mappings) == 2
        assert str(file1) in mappings
        assert str(file2) in mappings

    def test_hash_filepath_consistent(self, session_manager):
        """Test that filepath hashing is consistent."""
        filepath = "/test/path/file.env"

        hash1 = session_manager._hash_filepath(filepath)
        hash2 = session_manager._hash_filepath(filepath)

        assert hash1 == hash2

    def test_hash_filepath_unique(self, session_manager):
        """Test that different filepaths get different hashes."""
        hash1 = session_manager._hash_filepath("/path/file1.env")
        hash2 = session_manager._hash_filepath("/path/file2.env")

        assert hash1 != hash2
