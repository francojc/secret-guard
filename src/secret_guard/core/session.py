"""
Session management for protection operations.

This module provides:
- Session data class for tracking protected files
- SessionManager for creating, storing, and validating sessions
- Encrypted mapping storage per session
"""

import os
import json
import pickle
import hashlib
import base64
from dataclasses import dataclass, asdict
from datetime import datetime
from typing import List, Dict, Optional
from pathlib import Path
import platform

from secret_guard.core.encryptor import Mapping
from secret_guard.storage.keyring import KeyManager
from secret_guard.core.transaction_log import TransactionLog
from secret_guard.utils.crypto import encrypt_aes_gcm, decrypt_aes_gcm
from secret_guard.utils.file_utils import atomic_write


@dataclass
class Session:
    """
    Protection session metadata.

    Attributes:
        id: Unique session identifier (UUID)
        created: Session creation timestamp
        files: List of protected file paths (absolute paths)
        status: Session status (active, completed, corrupted)
        metadata: Additional metadata (user, hostname, etc.)
    """
    id: str
    created: str  # ISO format datetime
    files: List[str]
    status: str
    metadata: Dict


@dataclass
class ValidationResult:
    """
    Result of session validation.

    Attributes:
        valid: Whether session is valid (no issues found)
        issues: List of validation issues/warnings
    """
    valid: bool
    issues: List[str]


class SessionManager:
    """
    Manages protection sessions and encrypted mapping storage.

    The SessionManager:
    - Creates and tracks protection sessions
    - Stores encrypted mappings for each protected file
    - Validates session integrity
    - Supports session listing and cleanup

    Storage structure:
        {storage_path}/
            sessions/
                {session-id}/
                    session.json
                    mappings/
                        {file-hash}.enc
    """

    def __init__(
        self,
        storage_path: Optional[str] = None,
        key_manager: Optional[KeyManager] = None,
        transaction_log: Optional[TransactionLog] = None
    ):
        """
        Initialize session manager.

        Args:
            storage_path: Base storage directory (defaults to XDG-compliant path)
            key_manager: KeyManager for encrypting mappings
            transaction_log: TransactionLog for tracking operations
        """
        self.storage_path = storage_path or self._get_default_storage_path()
        self.key_manager = key_manager
        self.transaction_log = transaction_log

        # Load current key if key_manager provided
        self.key = key_manager.load_key("current") if key_manager else None

        # Ensure storage directories exist
        self._ensure_storage_exists()

    def _get_default_storage_path(self) -> str:
        """
        Get platform-specific default storage path.

        Returns:
            Default storage path following XDG Base Directory spec
        """
        system = platform.system()

        if system == "Darwin":  # macOS
            # Try ~/.local/state first (XDG), fall back to Application Support
            xdg_path = Path.home() / ".local" / "state" / "secret-guard"
            if xdg_path.parent.exists():
                return str(xdg_path)
            return str(Path.home() / "Library" / "Application Support" / "secret-guard")

        elif system == "Windows":
            # Use LOCALAPPDATA on Windows
            appdata = os.getenv("LOCALAPPDATA")
            if appdata:
                return str(Path(appdata) / "secret-guard")
            return str(Path.home() / "AppData" / "Local" / "secret-guard")

        else:  # Linux and other Unix
            # Follow XDG Base Directory specification
            xdg_state = os.getenv("XDG_STATE_HOME")
            if xdg_state:
                return str(Path(xdg_state) / "secret-guard")
            return str(Path.home() / ".local" / "state" / "secret-guard")

    def _ensure_storage_exists(self):
        """Create storage directories if they don't exist."""
        sessions_dir = self._get_sessions_dir()
        sessions_dir.mkdir(parents=True, exist_ok=True)

    def _get_sessions_dir(self) -> Path:
        """Get sessions directory path."""
        return Path(self.storage_path) / "sessions"

    def _get_session_dir(self, session_id: str) -> Path:
        """Get directory for specific session."""
        return self._get_sessions_dir() / session_id

    def _get_mappings_dir(self, session_id: str) -> Path:
        """Get mappings directory for specific session."""
        return self._get_session_dir(session_id) / "mappings"

    def _get_session_file(self, session_id: str) -> Path:
        """Get session metadata file path."""
        return self._get_session_dir(session_id) / "session.json"

    def _hash_filepath(self, filepath: str) -> str:
        """
        Create hash of filepath for mapping storage filename.

        Args:
            filepath: File path to hash

        Returns:
            SHA256 hash (hex) of filepath
        """
        return hashlib.sha256(filepath.encode('utf-8')).hexdigest()[:16]

    def _get_mapping_file(self, session_id: str, filepath: str) -> Path:
        """Get encrypted mapping file path for a specific file."""
        file_hash = self._hash_filepath(filepath)
        return self._get_mappings_dir(session_id) / f"{file_hash}.enc"

    def create_session(self) -> Session:
        """
        Create a new protection session.

        Returns:
            New Session object with unique ID
        """
        import uuid
        import socket
        from datetime import timezone

        session_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()

        session = Session(
            id=session_id,
            created=now,
            files=[],
            status="active",
            metadata={
                "user": os.getenv("USER", "unknown"),
                "hostname": socket.gethostname(),
                "created_at": now
            }
        )

        # Create session directory
        session_dir = self._get_session_dir(session_id)
        session_dir.mkdir(parents=True, exist_ok=True)

        # Create mappings directory
        mappings_dir = self._get_mappings_dir(session_id)
        mappings_dir.mkdir(parents=True, exist_ok=True)

        # Save session metadata
        self._save_session_metadata(session)

        return session

    def _save_session_metadata(self, session: Session):
        """Save session metadata to JSON file."""
        session_file = self._get_session_file(session.id)
        content = json.dumps(asdict(session), indent=2)
        atomic_write(str(session_file), content)

    def save_mapping(self, session_id: str, filepath: str, mapping: Mapping):
        """
        Save encrypted mapping for a file in the session.

        Args:
            session_id: Session identifier
            filepath: Absolute path of protected file
            mapping: Mapping object to save
        """
        # Serialize mapping to JSON (more readable than pickle)
        serialized = mapping.to_json().encode('utf-8')

        # Encrypt with current key
        if not self.key:
            raise ValueError("No encryption key available")

        encrypted = encrypt_aes_gcm(serialized, self.key)

        # Base64 encode for text storage
        encoded = base64.b64encode(encrypted).decode('ascii')

        # Save to mapping file
        mapping_file = self._get_mapping_file(session_id, filepath)
        atomic_write(str(mapping_file), encoded)

        # Update session files list
        session = self.load_session(session_id)
        if filepath not in session.files:
            session.files.append(filepath)
            self._save_session_metadata(session)

    def load_mapping(self, session_id: str, filepath: str) -> Mapping:
        """
        Load encrypted mapping for a file from the session.

        Args:
            session_id: Session identifier
            filepath: Absolute path of protected file

        Returns:
            Mapping object with decrypted data

        Raises:
            FileNotFoundError: If mapping file doesn't exist
            ValueError: If decryption fails
        """
        mapping_file = self._get_mapping_file(session_id, filepath)

        if not mapping_file.exists():
            raise FileNotFoundError(
                f"Mapping not found for {filepath} in session {session_id}"
            )

        # Read encoded mapping
        with open(mapping_file, 'r') as f:
            encoded = f.read()

        # Decode and decrypt
        if not self.key:
            raise ValueError("No encryption key available")

        encrypted = base64.b64decode(encoded)
        decrypted = decrypt_aes_gcm(encrypted, self.key)

        # Deserialize from JSON
        json_str = decrypted.decode('utf-8')
        mapping = Mapping.from_json(json_str)

        return mapping

    def load_session(self, session_id: str) -> Session:
        """
        Load session metadata from storage.

        Args:
            session_id: Session identifier

        Returns:
            Session object

        Raises:
            FileNotFoundError: If session doesn't exist
        """
        session_file = self._get_session_file(session_id)

        if not session_file.exists():
            raise FileNotFoundError(f"Session {session_id} not found")

        with open(session_file, 'r') as f:
            data = json.load(f)

        return Session(**data)

    def list_sessions(self, status: Optional[str] = None) -> List[Session]:
        """
        List all sessions, optionally filtered by status.

        Args:
            status: Optional status filter (active, completed, corrupted)

        Returns:
            List of Session objects sorted by creation date (newest first)
        """
        sessions = []
        sessions_dir = self._get_sessions_dir()

        if not sessions_dir.exists():
            return sessions

        # Load all session files
        for session_dir in sessions_dir.iterdir():
            if not session_dir.is_dir():
                continue

            session_file = session_dir / "session.json"
            if not session_file.exists():
                continue

            try:
                with open(session_file, 'r') as f:
                    data = json.load(f)
                session = Session(**data)

                # Filter by status if specified
                if status is None or session.status == status:
                    sessions.append(session)
            except Exception:
                # Skip corrupted session files
                continue

        # Sort by creation date (newest first)
        sessions.sort(key=lambda s: s.created, reverse=True)

        return sessions

    def validate_session(self, session_id: str) -> ValidationResult:
        """
        Validate session integrity.

        Checks:
        - All protected files exist
        - All mapping files exist
        - Files haven't been modified since protection (optional)

        Args:
            session_id: Session identifier

        Returns:
            ValidationResult with validation status and issues
        """
        issues = []

        try:
            session = self.load_session(session_id)
        except FileNotFoundError:
            return ValidationResult(
                valid=False,
                issues=[f"Session {session_id} not found"]
            )

        # Check if protected files exist
        for filepath in session.files:
            if not os.path.exists(filepath):
                issues.append(f"Protected file missing: {filepath}")
                continue

            # Check if mapping file exists
            mapping_file = self._get_mapping_file(session_id, filepath)
            if not mapping_file.exists():
                issues.append(f"Mapping file missing for: {filepath}")

        return ValidationResult(
            valid=len(issues) == 0,
            issues=issues
        )

    def complete_session(self, session_id: str):
        """
        Mark session as completed.

        Args:
            session_id: Session identifier
        """
        session = self.load_session(session_id)
        session.status = "completed"
        self._save_session_metadata(session)

    def mark_corrupted(self, session_id: str):
        """
        Mark session as corrupted.

        Args:
            session_id: Session identifier
        """
        session = self.load_session(session_id)
        session.status = "corrupted"
        self._save_session_metadata(session)

    def get_active_session(self) -> Optional[Session]:
        """
        Get the most recent active session.

        Returns:
            Most recent active Session, or None if no active sessions
        """
        active_sessions = self.list_sessions(status="active")
        return active_sessions[0] if active_sessions else None

    def get_session_for_file(self, filepath: str) -> Optional[Session]:
        """
        Find the most recent active session containing a specific file.

        Args:
            filepath: File path to search for

        Returns:
            Session containing the file, or None if not found
        """
        active_sessions = self.list_sessions(status="active")

        for session in active_sessions:
            if filepath in session.files:
                return session

        return None

    def delete_session(self, session_id: str):
        """
        Delete a session and all its data.

        Args:
            session_id: Session identifier
        """
        import shutil

        session_dir = self._get_session_dir(session_id)
        if session_dir.exists():
            shutil.rmtree(session_dir)

    def list_all_mappings(self, session_id: str) -> Dict[str, Mapping]:
        """
        Load all mappings for a session.

        Args:
            session_id: Session identifier

        Returns:
            Dictionary mapping file paths to Mapping objects
        """
        session = self.load_session(session_id)
        mappings = {}

        for filepath in session.files:
            try:
                mapping = self.load_mapping(session_id, filepath)
                mappings[filepath] = mapping
            except Exception:
                # Skip files with missing/corrupted mappings
                continue

        return mappings
