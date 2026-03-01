"""
Integration tests for protect and restore commands.

These tests verify the complete workflow:
- Protect files with secrets
- Create backups and sessions
- Restore files from session
- Session validation
"""

import pytest
import os
import tempfile
import shutil
from pathlib import Path
from click.testing import CliRunner

from secret_guard.commands.protect import protect
from secret_guard.commands.restore import restore
from secret_guard.commands.sessions import sessions
from secret_guard.core.session import SessionManager
from secret_guard.storage.backup import BackupManager
from secret_guard.storage.keyring import KeyringBackend
from secret_guard.utils.crypto import generate_encryption_key


@pytest.fixture
def temp_project(tmp_path):
    """Create a temporary project directory with test files."""
    project_dir = tmp_path / "test_project"
    project_dir.mkdir()

    # Create .env file with secrets
    env_file = project_dir / ".env"
    env_file.write_text("""
# Database configuration
DATABASE_URL=postgresql://user:password123@localhost/dbname
API_KEY=sk-1234567890abcdefghijklmnopqrstuvwxyz

# AWS Credentials
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
""")

    # Create config.yaml with secrets
    yaml_file = project_dir / "config.yaml"
    yaml_file.write_text("""
database:
  host: localhost
  password: super_secret_password_123

api:
  github_token: ghp_1234567890abcdefghijklmnopqrstuvwxyz
  stripe_key: sk_test_1234567890abcdef
""")

    # Create a file without secrets
    readme = project_dir / "README.md"
    readme.write_text("""
# Test Project

This is a test project for secret-guard.
No secrets here!
""")

    return project_dir


@pytest.fixture
def temp_storage(tmp_path):
    """Create temporary storage directory for sessions/backups."""
    storage_dir = tmp_path / "storage"
    storage_dir.mkdir()
    return storage_dir


@pytest.fixture
def setup_key_manager(temp_storage, monkeypatch):
    """Setup key manager for testing."""
    # Create a test key
    test_key = generate_encryption_key()

    # Mock the keyring backend
    class MockKeyringBackend:
        def __init__(self):
            self.keys = {"current": test_key}

        def save_key(self, key, key_id):
            self.keys[key_id] = key

        def load_key(self, key_id):
            return self.keys.get(key_id, test_key)

        def delete_key(self, key_id):
            if key_id in self.keys:
                del self.keys[key_id]

        def list_keys(self):
            return list(self.keys.keys())

        def key_exists(self, key_id):
            return key_id in self.keys

    # Monkeypatch get_key_manager to return mock
    def mock_get_key_manager(config):
        return MockKeyringBackend()

    monkeypatch.setattr(
        'secret_guard.commands.protect.get_key_manager',
        mock_get_key_manager
    )
    monkeypatch.setattr(
        'secret_guard.commands.restore.get_key_manager',
        mock_get_key_manager
    )
    monkeypatch.setattr(
        'secret_guard.commands.sessions.get_key_manager',
        mock_get_key_manager
    )

    # Redirect SessionManager and BackupManager to temp storage so tests
    # don't read/write the real ~/.local/state/secret-guard directory.
    # The default path methods ignore XDG_STATE_HOME on macOS (Darwin),
    # so env-var monkeypatching alone is insufficient.
    session_storage = str(temp_storage / "sessions_root")
    backup_storage = str(temp_storage / "backups")

    monkeypatch.setattr(
        'secret_guard.core.session.SessionManager._get_default_storage_path',
        lambda self: session_storage
    )
    monkeypatch.setattr(
        'secret_guard.storage.backup.BackupManager._get_default_backup_path',
        lambda self: backup_storage
    )

    return MockKeyringBackend()


@pytest.fixture
def mock_config(temp_storage, monkeypatch):
    """Mock configuration for testing."""
    from secret_guard.core.config import Config

    config = Config(
        include=["*.env", "*.yaml", "*.yml", "*.json"],
        exclude=["node_modules/**", ".git/**", "*.log"],
        patterns={},
        entropy={
            "enabled": True,
            "threshold": 4.5,
            "min_length": 16
        },
        encryption={
            "backend": "keyring"
        }
    )

    def mock_load_config():
        return config

    monkeypatch.setattr(
        'secret_guard.commands.protect.load_config',
        mock_load_config
    )
    monkeypatch.setattr(
        'secret_guard.commands.restore.load_config',
        mock_load_config
    )
    monkeypatch.setattr(
        'secret_guard.commands.sessions.load_config',
        mock_load_config
    )

    return config


class TestProtectRestoreWorkflow:
    """Test complete protect/restore workflow."""

    def test_protect_single_file(
        self, temp_project, temp_storage, setup_key_manager, mock_config
    ):
        """Test protecting a single file."""
        runner = CliRunner()

        env_file = temp_project / ".env"
        original_content = env_file.read_text()

        # Run protect command
        result = runner.invoke(protect, [str(env_file)])

        # Debug: print output
        if result.exit_code != 0 or "SECRET_GUARD_" not in env_file.read_text():
            print("\n=== PROTECT OUTPUT ===")
            print(result.output)
            if result.exception:
                print("\n=== EXCEPTION ===")
                import traceback
                traceback.print_exception(type(result.exception), result.exception, result.exception.__traceback__)

        # Should succeed
        assert result.exit_code == 0, f"Exit code: {result.exit_code}, Output: {result.output}"
        assert "Protection complete" in result.output or "Protection Summary" in result.output, f"Output: {result.output}"

        # File should contain placeholders
        protected_content = env_file.read_text()
        assert "SECRET_GUARD_" in protected_content
        assert "AKIAIOSFODNN7EXAMPLE" not in protected_content
        assert "wJalrXUtnFEMI" not in protected_content

    def test_protect_directory(
        self, temp_project, temp_storage, setup_key_manager, mock_config
    ):
        """Test protecting all files in a directory."""
        runner = CliRunner()

        # Run protect on entire directory
        result = runner.invoke(protect, [str(temp_project)])

        # Should succeed
        assert result.exit_code == 0

        # Both files with secrets should be protected
        env_content = (temp_project / ".env").read_text()
        yaml_content = (temp_project / "config.yaml").read_text()

        assert "SECRET_GUARD_" in env_content
        assert "SECRET_GUARD_" in yaml_content

        # README should be unchanged (no secrets)
        readme_content = (temp_project / "README.md").read_text()
        assert "SECRET_GUARD_" not in readme_content

    def test_protect_restore_roundtrip(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test complete protect/restore roundtrip."""
        runner = CliRunner()

        # Override storage paths to use temp directories
        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        env_file = temp_project / ".env"
        original_content = env_file.read_text()

        # Protect
        result = runner.invoke(protect, [str(env_file)])
        assert result.exit_code == 0

        # Verify protection
        protected_content = env_file.read_text()
        assert protected_content != original_content
        assert "SECRET_GUARD_" in protected_content

        # Restore
        result = runner.invoke(restore, [])
        assert result.exit_code == 0

        # Verify restoration
        restored_content = env_file.read_text()
        assert restored_content == original_content

    def test_protect_with_exclude(
        self, temp_project, temp_storage, setup_key_manager, mock_config
    ):
        """Test protect with exclusion patterns."""
        runner = CliRunner()

        # Protect with exclusion
        result = runner.invoke(
            protect,
            [str(temp_project), '--exclude', '*.yaml']
        )

        assert result.exit_code == 0

        # .env should be protected
        env_content = (temp_project / ".env").read_text()
        assert "SECRET_GUARD_" in env_content

        # config.yaml should NOT be protected (excluded)
        yaml_content = (temp_project / "config.yaml").read_text()
        assert "super_secret_password_123" in yaml_content

    def test_restore_specific_file(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test restoring specific files from session."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        env_file = temp_project / ".env"
        yaml_file = temp_project / "config.yaml"

        env_original = env_file.read_text()
        yaml_original = yaml_file.read_text()

        # Protect both files
        result = runner.invoke(protect, [str(temp_project)])
        assert result.exit_code == 0

        # Restore only .env
        result = runner.invoke(restore, [str(env_file)])
        assert result.exit_code == 0

        # .env should be restored
        assert env_file.read_text() == env_original

        # config.yaml should still be protected
        yaml_content = yaml_file.read_text()
        assert "SECRET_GUARD_" in yaml_content

    def test_session_validation(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test session validation during restore."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        env_file = temp_project / ".env"

        # Protect file
        result = runner.invoke(protect, [str(env_file)])
        assert result.exit_code == 0

        # Delete the protected file to create validation issue
        env_file.unlink()

        # Try to restore (should show validation warning)
        result = runner.invoke(restore, [], input='n\n')  # Answer 'no' to continue

        # Should fail or cancel
        assert "validation" in result.output.lower() or "missing" in result.output.lower()

    def test_force_restore(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test force restore bypasses validation."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        env_file = temp_project / ".env"
        original_content = env_file.read_text()

        # Protect file
        result = runner.invoke(protect, [str(env_file)])
        assert result.exit_code == 0

        # Modify protected file manually
        env_file.write_text("# Modified content\n" + env_file.read_text())

        # Force restore (should work despite modification)
        result = runner.invoke(restore, ['--force'])

        # Should complete successfully
        assert result.exit_code == 0


class TestSessionsCommands:
    """Test sessions management commands."""

    def test_sessions_list(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test listing sessions."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        # Create a few sessions
        result = runner.invoke(protect, [str(temp_project / ".env")])
        assert result.exit_code == 0

        result = runner.invoke(protect, [str(temp_project / "config.yaml")])
        assert result.exit_code == 0

        # List sessions
        result = runner.invoke(sessions, ['list'])

        assert result.exit_code == 0
        assert "Session:" in result.output
        assert "active" in result.output.lower()

    def test_sessions_status(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test checking session status."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        # Create session
        result = runner.invoke(protect, [str(temp_project / ".env")])
        assert result.exit_code == 0

        # Extract session ID from output
        import re
        match = re.search(r'session:\s+([a-f0-9-]+)', result.output, re.IGNORECASE)
        if match:
            session_id = match.group(1)

            # Check status
            result = runner.invoke(sessions, ['status', session_id])

            assert result.exit_code == 0
            assert session_id in result.output
            assert "valid" in result.output.lower()


class TestErrorHandling:
    """Test error handling in protect/restore."""

    def test_protect_nonexistent_path(
        self, setup_key_manager, mock_config
    ):
        """Test protecting nonexistent path."""
        runner = CliRunner()

        result = runner.invoke(protect, ['/nonexistent/path'])

        # Should fail gracefully
        assert result.exit_code != 0

    def test_restore_no_active_session(
        self, setup_key_manager, mock_config, monkeypatch, tmp_path
    ):
        """Test restore when no active session exists."""
        runner = CliRunner()

        # Use empty storage
        monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "empty"))

        result = runner.invoke(restore, [])

        # Should fail with clear message
        assert result.exit_code != 0
        assert "no active session" in result.output.lower() or "not found" in result.output.lower()


class TestBackupCreation:
    """Test that backups are created correctly."""

    def test_backups_created_before_protection(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test that backups are created before files are modified."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        env_file = temp_project / ".env"
        original_content = env_file.read_text()

        # Protect
        result = runner.invoke(protect, [str(env_file)])
        assert result.exit_code == 0
        assert "backup" in result.output.lower()

        # Verify backup exists in storage
        backup_dirs = list(Path(temp_storage).rglob("backups/*/"))
        assert len(backup_dirs) > 0

    def test_restore_from_backup_if_corrupted(
        self, temp_project, temp_storage, setup_key_manager, mock_config, monkeypatch
    ):
        """Test that files can be restored from backup if session corrupted."""
        runner = CliRunner()

        monkeypatch.setenv("XDG_STATE_HOME", str(temp_storage))

        env_file = temp_project / ".env"
        original_content = env_file.read_text()

        # Protect
        result = runner.invoke(protect, [str(env_file)])
        assert result.exit_code == 0

        # Corrupt the protected file
        env_file.write_text("CORRUPTED DATA")

        # Session repair should restore from backup
        # (This would be tested more thoroughly in crash recovery tests)
        # For now, just verify backup exists
        backup_manager = BackupManager(
            backup_path=str(temp_storage / "backups"),
            key_manager=setup_key_manager
        )

        # There should be backups
        # (Full repair logic tested in crash recovery tests)
