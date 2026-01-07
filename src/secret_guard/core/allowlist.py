"""
Allowlist management for suppressing false positive detections.

This module provides functionality to maintain a persistent allowlist of values
and patterns that should not be flagged as secrets. Values are stored as SHA256
hashes to avoid storing plaintext secrets in the allowlist.
"""

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import List, Optional, Set

from secret_guard.utils.file_utils import atomic_write


@dataclass
class AllowlistEntry:
    """Represents a single allowlist entry."""

    type: str  # 'hash' or 'pattern'
    value: str  # SHA256 hash for type='hash', regex pattern for type='pattern'
    description: str
    added: str  # ISO format timestamp
    pattern_name: Optional[str] = None  # Original pattern that detected this


class AllowlistManager:
    """
    Manages allowlist for false positive suppression.

    The allowlist supports two types of entries:
    1. Hash-based: SHA256 hash of exact value (never stores plaintext)
    2. Pattern-based: Regex patterns for more flexible matching

    Example:
        >>> manager = AllowlistManager("~/.local/state/secret-guard/allowlist.json")
        >>> manager.add_value("example_api_key_123", "Test API key")
        >>> manager.is_allowlisted("example_api_key_123")
        True
    """

    def __init__(self, storage_path: str):
        """
        Initialize allowlist manager.

        Args:
            storage_path: Path to allowlist storage file (JSON)
        """
        self.storage_path = Path(storage_path).expanduser()
        self.hashes: Set[str] = set()
        self.patterns: List[re.Pattern] = []
        self.entries: List[AllowlistEntry] = []
        self._ensure_storage_dir()
        self.load()

    def _ensure_storage_dir(self):
        """Create storage directory if it doesn't exist."""
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)

    def add_value(
        self, value: str, description: str = "", pattern_name: Optional[str] = None
    ):
        """
        Add a value to the allowlist (stored as SHA256 hash).

        Args:
            value: The value to allowlist (will be hashed)
            description: Human-readable description
            pattern_name: Name of pattern that detected this value

        Example:
            >>> manager.add_value("test_secret_123", "Test secret for development")
        """
        value_hash = self._hash_value(value)

        # Check if already exists
        if value_hash in self.hashes:
            return

        entry = AllowlistEntry(
            type="hash",
            value=value_hash,
            description=description,
            added=datetime.now(UTC).isoformat(),
            pattern_name=pattern_name,
        )

        self.hashes.add(value_hash)
        self.entries.append(entry)
        self.save()

    def add_pattern(self, pattern: str, description: str = ""):
        """
        Add a regex pattern to the allowlist.

        Args:
            pattern: Regex pattern string
            description: Human-readable description

        Raises:
            ValueError: If pattern is invalid regex

        Example:
            >>> manager.add_pattern(r"test_.*_key", "Test keys pattern")
        """
        # Validate pattern
        try:
            compiled = re.compile(pattern)
        except re.error as e:
            raise ValueError(f"Invalid regex pattern: {e}")

        # Check if already exists
        for existing_pattern in self.patterns:
            if existing_pattern.pattern == pattern:
                return

        entry = AllowlistEntry(
            type="pattern",
            value=pattern,
            description=description,
            added=datetime.now(UTC).isoformat(),
        )

        self.patterns.append(compiled)
        self.entries.append(entry)
        self.save()

    def remove_entry(self, identifier: str) -> bool:
        """
        Remove an entry from the allowlist.

        Args:
            identifier: Either a hash value or pattern string to remove

        Returns:
            True if entry was removed, False if not found

        Example:
            >>> manager.remove_entry("abc123...")  # Remove by hash
            True
        """
        for i, entry in enumerate(self.entries):
            if entry.value == identifier:
                self.entries.pop(i)

                # Remove from runtime structures
                if entry.type == "hash":
                    self.hashes.discard(identifier)
                elif entry.type == "pattern":
                    self.patterns = [
                        p for p in self.patterns if p.pattern != identifier
                    ]

                self.save()
                return True

        return False

    def is_allowlisted(self, value: str) -> bool:
        """
        Check if a value is allowlisted.

        Args:
            value: The value to check

        Returns:
            True if value is allowlisted, False otherwise

        Example:
            >>> manager.add_value("secret123", "Test")
            >>> manager.is_allowlisted("secret123")
            True
            >>> manager.is_allowlisted("other_secret")
            False
        """
        # Check hash-based allowlist
        value_hash = self._hash_value(value)
        if value_hash in self.hashes:
            return True

        # Check pattern-based allowlist
        for pattern in self.patterns:
            if pattern.search(value):
                return True

        return False

    def list_entries(
        self, entry_type: Optional[str] = None
    ) -> List[AllowlistEntry]:
        """
        List all allowlist entries.

        Args:
            entry_type: Filter by type ('hash' or 'pattern'), None for all

        Returns:
            List of allowlist entries

        Example:
            >>> entries = manager.list_entries(entry_type='pattern')
            >>> for entry in entries:
            ...     print(f"{entry.value}: {entry.description}")
        """
        if entry_type is None:
            return self.entries.copy()
        return [e for e in self.entries if e.type == entry_type]

    def clear(self):
        """
        Clear all allowlist entries.

        Warning: This removes all allowlist entries permanently.
        """
        self.hashes.clear()
        self.patterns.clear()
        self.entries.clear()
        self.save()

    def load(self):
        """Load allowlist from storage file."""
        if not self.storage_path.exists():
            return

        try:
            with open(self.storage_path, encoding="utf-8") as f:
                data = json.load(f)

            self.hashes.clear()
            self.patterns.clear()
            self.entries.clear()

            for entry_data in data.get("entries", []):
                entry = AllowlistEntry(**entry_data)
                self.entries.append(entry)

                if entry.type == "hash":
                    self.hashes.add(entry.value)
                elif entry.type == "pattern":
                    try:
                        self.patterns.append(re.compile(entry.value))
                    except re.error:
                        # Skip invalid patterns
                        continue

        except (json.JSONDecodeError, OSError) as e:
            # If file is corrupted, start fresh
            # TODO: Log warning about corrupted allowlist
            pass

    def save(self):
        """Save allowlist to storage file."""
        data = {
            "version": 1,
            "updated": datetime.now(UTC).isoformat(),
            "entries": [asdict(entry) for entry in self.entries],
        }

        atomic_write(
            str(self.storage_path), json.dumps(data, indent=2), encoding="utf-8"
        )

    def _hash_value(self, value: str) -> str:
        """
        Hash a value using SHA256.

        Args:
            value: Value to hash

        Returns:
            SHA256 hex digest
        """
        return hashlib.sha256(value.encode("utf-8")).hexdigest()

    def get_statistics(self) -> dict:
        """
        Get statistics about the allowlist.

        Returns:
            Dictionary with allowlist statistics

        Example:
            >>> stats = manager.get_statistics()
            >>> print(f"Total entries: {stats['total_entries']}")
        """
        return {
            "total_entries": len(self.entries),
            "hash_entries": len([e for e in self.entries if e.type == "hash"]),
            "pattern_entries": len([e for e in self.entries if e.type == "pattern"]),
            "last_updated": (
                self.entries[-1].added if self.entries else None
            ),
        }
