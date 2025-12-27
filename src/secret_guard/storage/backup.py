"""
Backup management for file protection.

This module provides:
- BackupManager for creating encrypted backups before file modifications
- Backup restoration functionality
- Backup cleanup and retention policies
"""

import os
import json
import hashlib
import base64
import shutil
from pathlib import Path
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Optional

from secret_guard.storage.keyring import KeyManager
from secret_guard.utils.crypto import encrypt_aes_gcm, decrypt_aes_gcm
from secret_guard.utils.file_utils import atomic_write


class BackupManager:
    """
    Manages encrypted file backups.

    The BackupManager:
    - Creates encrypted backups before file modifications
    - Stores backups organized by session ID
    - Preserves file metadata (permissions, timestamps)
    - Supports backup restoration
    - Handles cleanup of old backups

    Storage structure:
        {backup_path}/
            {session-id}/
                {file-hash}.enc
                {file-hash}.enc
                metadata.json
    """

    def __init__(self, backup_path: Optional[str] = None, key_manager: Optional[KeyManager] = None):
        """
        Initialize backup manager.

        Args:
            backup_path: Base directory for backups (defaults to platform-specific path)
            key_manager: KeyManager for encrypting backups
        """
        self.backup_path = backup_path or self._get_default_backup_path()
        self.key_manager = key_manager

        # Load current key if key_manager provided
        self.key = key_manager.load_key("current") if key_manager else None

        # Ensure backup directory exists
        self._ensure_backup_dir_exists()

    def _get_default_backup_path(self) -> str:
        """
        Get platform-specific default backup path.

        Returns:
            Default backup path (sibling to sessions directory)
        """
        import platform

        system = platform.system()

        if system == "Darwin":  # macOS
            # Try ~/.local/state first (XDG), fall back to Application Support
            xdg_path = Path.home() / ".local" / "state" / "secret-guard" / "backups"
            if xdg_path.parent.parent.exists():
                return str(xdg_path)
            return str(Path.home() / "Library" / "Application Support" / "secret-guard" / "backups")

        elif system == "Windows":
            # Use LOCALAPPDATA on Windows
            appdata = os.getenv("LOCALAPPDATA")
            if appdata:
                return str(Path(appdata) / "secret-guard" / "backups")
            return str(Path.home() / "AppData" / "Local" / "secret-guard" / "backups")

        else:  # Linux and other Unix
            # Follow XDG Base Directory specification
            xdg_state = os.getenv("XDG_STATE_HOME")
            if xdg_state:
                return str(Path(xdg_state) / "secret-guard" / "backups")
            return str(Path.home() / ".local" / "state" / "secret-guard" / "backups")

    def _ensure_backup_dir_exists(self):
        """Create backup directory if it doesn't exist."""
        Path(self.backup_path).mkdir(parents=True, exist_ok=True)

    def _get_session_backup_dir(self, session_id: str) -> Path:
        """Get backup directory for a specific session."""
        return Path(self.backup_path) / session_id

    def _hash_filepath(self, filepath: str) -> str:
        """
        Create hash of filepath for backup filename.

        Args:
            filepath: File path to hash

        Returns:
            SHA256 hash (hex) of filepath
        """
        return hashlib.sha256(filepath.encode('utf-8')).hexdigest()[:16]

    def _get_backup_file(self, session_id: str, filepath: str) -> Path:
        """Get encrypted backup file path for a specific file."""
        file_hash = self._hash_filepath(filepath)
        return self._get_session_backup_dir(session_id) / f"{file_hash}.enc"

    def _get_metadata_file(self, session_id: str) -> Path:
        """Get metadata file path for a session."""
        return self._get_session_backup_dir(session_id) / "metadata.json"

    def create_backup(self, filepath: str, session_id: str) -> str:
        """
        Create encrypted backup of a file.

        Args:
            filepath: Absolute path to file to backup
            session_id: Session ID to organize backup under

        Returns:
            Path to created backup file

        Raises:
            FileNotFoundError: If source file doesn't exist
            ValueError: If encryption key not available
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Cannot backup non-existent file: {filepath}")

        if not self.key:
            raise ValueError("No encryption key available for backup")

        # Create session backup directory
        session_backup_dir = self._get_session_backup_dir(session_id)
        session_backup_dir.mkdir(parents=True, exist_ok=True)

        # Read file content
        with open(filepath, 'rb') as f:
            content = f.read()

        # Get file metadata
        stat = os.stat(filepath)
        metadata_entry = {
            "filepath": os.path.abspath(filepath),
            "size": stat.st_size,
            "mode": stat.st_mode,
            "mtime": stat.st_mtime,
            "backup_time": datetime.now(timezone.utc).isoformat(),
            "content_hash": hashlib.sha256(content).hexdigest()
        }

        # Encrypt content
        encrypted = encrypt_aes_gcm(content, self.key)

        # Base64 encode for text storage
        encoded = base64.b64encode(encrypted).decode('ascii')

        # Save encrypted backup
        backup_file = self._get_backup_file(session_id, filepath)
        atomic_write(str(backup_file), encoded)

        # Preserve file permissions on backup
        try:
            os.chmod(backup_file, 0o600)  # Restrict to owner only
        except Exception:
            pass  # Ignore permission errors on unsupported platforms

        # Update metadata
        self._update_metadata(session_id, metadata_entry)

        return str(backup_file)

    def _update_metadata(self, session_id: str, entry: Dict):
        """
        Update metadata file with new backup entry.

        Args:
            session_id: Session ID
            entry: Metadata entry to add
        """
        metadata_file = self._get_metadata_file(session_id)

        # Load existing metadata or create new
        if metadata_file.exists():
            with open(metadata_file, 'r') as f:
                metadata = json.load(f)
        else:
            metadata = {"backups": []}

        # Add new entry
        metadata["backups"].append(entry)

        # Save updated metadata
        content = json.dumps(metadata, indent=2)
        atomic_write(str(metadata_file), content)

    def restore_backup(self, backup_file: str, target_path: str):
        """
        Restore file from encrypted backup.

        Args:
            backup_file: Path to encrypted backup file
            target_path: Path to restore file to

        Raises:
            FileNotFoundError: If backup file doesn't exist
            ValueError: If decryption fails or key not available
        """
        if not os.path.exists(backup_file):
            raise FileNotFoundError(f"Backup file not found: {backup_file}")

        if not self.key:
            raise ValueError("No encryption key available for restore")

        # Read and decode backup
        with open(backup_file, 'r') as f:
            encoded = f.read()

        encrypted = base64.b64decode(encoded)

        # Decrypt content
        content = decrypt_aes_gcm(encrypted, self.key)

        # Write to target (atomic)
        target_dir = os.path.dirname(target_path)
        if target_dir and not os.path.exists(target_dir):
            os.makedirs(target_dir, exist_ok=True)

        # Write as binary to preserve exact content
        temp_path = f"{target_path}.tmp.restore"
        try:
            with open(temp_path, 'wb') as f:
                f.write(content)

            # Atomic rename
            os.replace(temp_path, target_path)
        except Exception:
            if os.path.exists(temp_path):
                os.remove(temp_path)
            raise

    def restore_from_session(self, session_id: str, filepath: str, target_path: Optional[str] = None):
        """
        Restore a specific file from a session backup.

        Args:
            session_id: Session ID
            filepath: Original file path (used to find backup)
            target_path: Path to restore to (defaults to original filepath)
        """
        backup_file = self._get_backup_file(session_id, filepath)
        target = target_path or filepath

        self.restore_backup(str(backup_file), target)

    def list_backups(self, session_id: str) -> List[Dict]:
        """
        List all backups for a session.

        Args:
            session_id: Session ID

        Returns:
            List of backup metadata entries
        """
        metadata_file = self._get_metadata_file(session_id)

        if not metadata_file.exists():
            return []

        with open(metadata_file, 'r') as f:
            metadata = json.load(f)

        return metadata.get("backups", [])

    def get_backup_info(self, session_id: str, filepath: str) -> Optional[Dict]:
        """
        Get metadata for a specific backup.

        Args:
            session_id: Session ID
            filepath: File path

        Returns:
            Backup metadata entry or None if not found
        """
        backups = self.list_backups(session_id)

        for backup in backups:
            if backup.get("filepath") == os.path.abspath(filepath):
                return backup

        return None

    def cleanup_old_backups(self, days: int = 30):
        """
        Remove backups older than specified days.

        Args:
            days: Number of days to retain backups (default 30)
        """
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=days)

        backup_root = Path(self.backup_path)
        if not backup_root.exists():
            return

        # Iterate through session directories
        for session_dir in backup_root.iterdir():
            if not session_dir.is_dir():
                continue

            # Check metadata file
            metadata_file = session_dir / "metadata.json"
            if not metadata_file.exists():
                continue

            try:
                with open(metadata_file, 'r') as f:
                    metadata = json.load(f)

                backups = metadata.get("backups", [])

                # Check if all backups are old
                all_old = True
                for backup in backups:
                    backup_time_str = backup.get("backup_time")
                    if backup_time_str:
                        backup_time = datetime.fromisoformat(backup_time_str)
                        if backup_time >= cutoff_date:
                            all_old = False
                            break

                # Remove entire session directory if all backups are old
                if all_old:
                    shutil.rmtree(session_dir)

            except Exception:
                # Skip sessions with corrupted metadata
                continue

    def get_session_backup_size(self, session_id: str) -> int:
        """
        Get total size of backups for a session.

        Args:
            session_id: Session ID

        Returns:
            Total size in bytes
        """
        session_backup_dir = self._get_session_backup_dir(session_id)

        if not session_backup_dir.exists():
            return 0

        total_size = 0
        for file in session_backup_dir.iterdir():
            if file.is_file():
                total_size += file.stat().st_size

        return total_size

    def delete_session_backups(self, session_id: str):
        """
        Delete all backups for a session.

        Args:
            session_id: Session ID
        """
        session_backup_dir = self._get_session_backup_dir(session_id)

        if session_backup_dir.exists():
            shutil.rmtree(session_backup_dir)
