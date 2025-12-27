"""
Encryption module for protecting secrets with placeholders.

This module provides the Encryptor class that:
- Replaces detected secrets with unique placeholders
- Encrypts secrets using AES-256-GCM
- Creates mappings between placeholders and encrypted values
- Restores original secrets from placeholders
"""

import re
import uuid
from dataclasses import dataclass, field, asdict
from typing import List, Tuple, Dict, Optional
import json

from secret_guard.core.detector import Detection
from secret_guard.storage.keyring import KeyManager
from secret_guard.utils.crypto import encrypt_aes_gcm, decrypt_aes_gcm


@dataclass
class MappingEntry:
    """
    Single mapping entry linking a placeholder to an encrypted secret.

    Attributes:
        secret_id: Unique identifier for this secret (8-char UUID)
        encrypted_value: Base64-encoded encrypted secret
        pattern_name: Pattern that detected this secret
        line_number: Line number where secret was found
        column_start: Starting column of secret
        column_end: Ending column of secret
        context: Variable name or context (optional)
    """
    secret_id: str
    encrypted_value: str  # Base64-encoded
    pattern_name: str
    line_number: int
    column_start: int
    column_end: int
    context: str = ""


@dataclass
class Mapping:
    """
    Collection of mappings for a single file.

    Maps secret IDs to their encrypted values and metadata.
    Supports serialization for session storage.
    """
    entries: Dict[str, MappingEntry] = field(default_factory=dict)

    def add(self, secret_id: str, encrypted_value: str, detection: Detection):
        """Add a new mapping entry from a detection."""
        entry = MappingEntry(
            secret_id=secret_id,
            encrypted_value=encrypted_value,
            pattern_name=detection.pattern_name,
            line_number=detection.line_number,
            column_start=detection.column_start,
            column_end=detection.column_end,
            context=detection.context
        )
        self.entries[secret_id] = entry

    def get(self, secret_id: str) -> Optional[MappingEntry]:
        """Get a mapping entry by secret ID."""
        return self.entries.get(secret_id)

    def to_dict(self) -> Dict:
        """Serialize to dictionary."""
        return {
            "entries": {
                sid: asdict(entry) for sid, entry in self.entries.items()
            }
        }

    @classmethod
    def from_dict(cls, data: Dict) -> "Mapping":
        """Deserialize from dictionary."""
        mapping = cls()
        for secret_id, entry_data in data.get("entries", {}).items():
            mapping.entries[secret_id] = MappingEntry(**entry_data)
        return mapping

    def to_json(self) -> str:
        """Serialize to JSON string."""
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, json_str: str) -> "Mapping":
        """Deserialize from JSON string."""
        data = json.loads(json_str)
        return cls.from_dict(data)

    def __len__(self) -> int:
        """Return number of mappings."""
        return len(self.entries)

    def __iter__(self):
        """Iterate over (secret_id, entry) pairs."""
        return iter(self.entries.items())


class Encryptor:
    """
    Handles encryption and decryption of secrets with placeholder replacement.

    The Encryptor replaces detected secrets with unique placeholders in the format:
    SECRET_GUARD_{secret_id}_{hint}

    Where:
    - secret_id: First 8 characters of a UUID4
    - hint: Variable name from context or pattern name

    Example: SECRET_GUARD_a3f2d9c1_AWS_ACCESS_KEY
    """

    def __init__(self, key_manager: KeyManager):
        """
        Initialize encryptor with a key manager.

        Args:
            key_manager: KeyManager instance for loading encryption keys
        """
        self.key_manager = key_manager
        self.key = key_manager.load_key("current")

    def protect(self, detections: List[Detection], content: str) -> Tuple[str, Mapping]:
        """
        Protect secrets by replacing them with encrypted placeholders.

        This method:
        1. Sorts detections in reverse order (to preserve positions)
        2. For each detection:
           - Generates a unique placeholder
           - Encrypts the secret value
           - Replaces secret with placeholder in content
           - Stores mapping

        Args:
            detections: List of Detection objects
            content: Original file content

        Returns:
            Tuple of (protected_content, mapping)
            - protected_content: Content with placeholders
            - mapping: Mapping object with encrypted secrets
        """
        mapping = Mapping()
        protected_content = content

        # Sort detections in reverse order (line DESC, column DESC)
        # This ensures we replace from end to start, preserving positions
        sorted_detections = sorted(
            detections,
            key=lambda d: (d.line_number, d.column_start),
            reverse=True
        )

        for detection in sorted_detections:
            # Generate unique secret ID (first 8 chars of UUID)
            secret_id = str(uuid.uuid4())[:8]

            # Create hint from context or pattern name
            hint = self._create_hint(detection)

            # Generate placeholder
            placeholder = f"SECRET_GUARD_{secret_id}_{hint}"

            # Encrypt the secret value
            encrypted_value = self.encrypt_value(detection.matched_text)

            # Store in mapping
            mapping.add(secret_id, encrypted_value, detection)

            # Replace secret with placeholder
            protected_content = self._replace_at_position(
                protected_content,
                detection,
                placeholder
            )

        return protected_content, mapping

    def restore(self, content: str, mapping: Mapping) -> str:
        """
        Restore secrets from placeholders using mapping.

        Args:
            content: Protected content with placeholders
            mapping: Mapping with encrypted secrets

        Returns:
            Original content with secrets restored
        """
        restored = content

        # Find all placeholders in content
        placeholder_pattern = r'SECRET_GUARD_([a-f0-9]{8})_\w+'
        matches = list(re.finditer(placeholder_pattern, restored))

        # Replace in reverse order to preserve positions
        for match in reversed(matches):
            secret_id = match.group(1)
            placeholder = match.group(0)

            # Get mapping entry
            entry = mapping.get(secret_id)
            if not entry:
                # Placeholder found but no mapping - skip or warn
                continue

            # Decrypt the secret
            decrypted_value = self.decrypt_value(entry.encrypted_value)

            # Replace placeholder with decrypted value
            start = match.start()
            end = match.end()
            restored = restored[:start] + decrypted_value + restored[end:]

        return restored

    def encrypt_value(self, value: str) -> str:
        """
        Encrypt a single secret value.

        Args:
            value: Secret value to encrypt

        Returns:
            Base64-encoded encrypted value
        """
        import base64
        encrypted_bytes = encrypt_aes_gcm(value.encode('utf-8'), self.key)
        return base64.b64encode(encrypted_bytes).decode('ascii')

    def decrypt_value(self, encrypted_value: str) -> str:
        """
        Decrypt a single encrypted value.

        Args:
            encrypted_value: Base64-encoded encrypted value

        Returns:
            Decrypted secret value
        """
        import base64
        encrypted_bytes = base64.b64decode(encrypted_value)
        decrypted_bytes = decrypt_aes_gcm(encrypted_bytes, self.key)
        return decrypted_bytes.decode('utf-8')

    def _create_hint(self, detection: Detection) -> str:
        """
        Create placeholder hint from detection context or pattern name.

        Args:
            detection: Detection object

        Returns:
            Sanitized hint string (alphanumeric + underscore only)
        """
        # Prefer context (variable name) over pattern name
        hint_source = detection.context if detection.context else detection.pattern_name

        # Sanitize: keep only alphanumeric and underscores
        hint = re.sub(r'[^a-zA-Z0-9_]', '_', hint_source)

        # Remove consecutive underscores
        hint = re.sub(r'_+', '_', hint)

        # Trim underscores from ends
        hint = hint.strip('_')

        # Uppercase for consistency
        hint = hint.upper()

        # Limit length to 30 characters
        if len(hint) > 30:
            hint = hint[:30]

        return hint if hint else "SECRET"

    def _replace_at_position(
        self,
        content: str,
        detection: Detection,
        replacement: str
    ) -> str:
        """
        Replace secret at specific position with placeholder.

        Args:
            content: File content
            detection: Detection with position info
            replacement: Placeholder string

        Returns:
            Content with replacement at specified position
        """
        lines = content.split('\n')

        # Convert to 0-indexed
        line_idx = detection.line_number - 1
        col_start = detection.column_start
        col_end = detection.column_end

        if line_idx < 0 or line_idx >= len(lines):
            # Invalid line number - return unchanged
            return content

        line = lines[line_idx]

        # Handle multiline secrets (future enhancement)
        if detection.is_multiline:
            # For now, simple single-line replacement
            # Multiline support would require more complex logic
            pass

        # Replace on the line
        new_line = line[:col_start] + replacement + line[col_end:]
        lines[line_idx] = new_line

        return '\n'.join(lines)
