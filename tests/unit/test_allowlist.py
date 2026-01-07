"""
Unit tests for allowlist management.
"""

import json
import os
import re
import tempfile
from pathlib import Path

import pytest

from secret_guard.core.allowlist import AllowlistEntry, AllowlistManager


@pytest.fixture
def temp_allowlist():
    """Create a temporary allowlist file for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        allowlist_path = Path(tmpdir) / "allowlist.json"
        yield str(allowlist_path)


@pytest.fixture
def manager(temp_allowlist):
    """Create an AllowlistManager instance for testing."""
    return AllowlistManager(temp_allowlist)


class TestAllowlistEntry:
    """Tests for AllowlistEntry dataclass."""

    def test_hash_entry_creation(self):
        """Test creating a hash-based entry."""
        entry = AllowlistEntry(
            type="hash",
            value="abc123",
            description="Test entry",
            added="2025-01-01T00:00:00",
        )
        assert entry.type == "hash"
        assert entry.value == "abc123"
        assert entry.description == "Test entry"

    def test_pattern_entry_creation(self):
        """Test creating a pattern-based entry."""
        entry = AllowlistEntry(
            type="pattern",
            value=r"test_.*",
            description="Test pattern",
            added="2025-01-01T00:00:00",
        )
        assert entry.type == "pattern"
        assert entry.value == r"test_.*"


class TestAllowlistManager:
    """Tests for AllowlistManager."""

    def test_initialization(self, temp_allowlist):
        """Test manager initialization."""
        manager = AllowlistManager(temp_allowlist)
        assert manager.storage_path == Path(temp_allowlist)
        assert len(manager.hashes) == 0
        assert len(manager.patterns) == 0
        assert len(manager.entries) == 0

    def test_storage_dir_creation(self, temp_allowlist):
        """Test that storage directory is created if it doesn't exist."""
        nested_path = Path(temp_allowlist).parent / "nested" / "allowlist.json"
        manager = AllowlistManager(str(nested_path))
        assert nested_path.parent.exists()

    def test_add_value(self, manager):
        """Test adding a value to the allowlist."""
        manager.add_value("secret123", "Test secret")

        assert len(manager.entries) == 1
        assert len(manager.hashes) == 1

        entry = manager.entries[0]
        assert entry.type == "hash"
        assert entry.description == "Test secret"
        assert entry.value != "secret123"  # Should be hashed

    def test_add_value_with_pattern_name(self, manager):
        """Test adding a value with pattern name."""
        manager.add_value("AKIA1234567890ABCDEF", "AWS key", "AWS Access Key")

        entry = manager.entries[0]
        assert entry.pattern_name == "AWS Access Key"

    def test_add_duplicate_value(self, manager):
        """Test that adding duplicate value doesn't create duplicate entries."""
        manager.add_value("secret123", "First")
        manager.add_value("secret123", "Second")

        assert len(manager.entries) == 1
        assert len(manager.hashes) == 1

    def test_add_pattern(self, manager):
        """Test adding a regex pattern."""
        manager.add_pattern(r"test_.*_key", "Test keys")

        assert len(manager.entries) == 1
        assert len(manager.patterns) == 1

        entry = manager.entries[0]
        assert entry.type == "pattern"
        assert entry.value == r"test_.*_key"
        assert entry.description == "Test keys"

    def test_add_invalid_pattern(self, manager):
        """Test that invalid regex pattern raises ValueError."""
        with pytest.raises(ValueError, match="Invalid regex pattern"):
            manager.add_pattern(r"[invalid(", "Bad pattern")

    def test_add_duplicate_pattern(self, manager):
        """Test that adding duplicate pattern doesn't create duplicate entries."""
        manager.add_pattern(r"test_.*", "First")
        manager.add_pattern(r"test_.*", "Second")

        assert len(manager.entries) == 1
        assert len(manager.patterns) == 1

    def test_is_allowlisted_hash_match(self, manager):
        """Test allowlist check with hash match."""
        manager.add_value("secret123", "Test")

        assert manager.is_allowlisted("secret123") is True
        assert manager.is_allowlisted("other_secret") is False

    def test_is_allowlisted_pattern_match(self, manager):
        """Test allowlist check with pattern match."""
        manager.add_pattern(r"test_.*_key", "Test keys")

        assert manager.is_allowlisted("test_api_key") is True
        assert manager.is_allowlisted("test_secret_key") is True
        assert manager.is_allowlisted("prod_api_key") is False

    def test_is_allowlisted_combined(self, manager):
        """Test allowlist check with both hash and pattern entries."""
        manager.add_value("exact_secret", "Exact match")
        manager.add_pattern(r"dev_.*", "Dev secrets")

        assert manager.is_allowlisted("exact_secret") is True
        assert manager.is_allowlisted("dev_api_key") is True
        assert manager.is_allowlisted("prod_api_key") is False

    def test_remove_entry_hash(self, manager):
        """Test removing a hash entry."""
        manager.add_value("secret123", "Test")
        value_hash = manager.entries[0].value

        result = manager.remove_entry(value_hash)
        assert result is True
        assert len(manager.entries) == 0
        assert len(manager.hashes) == 0
        assert manager.is_allowlisted("secret123") is False

    def test_remove_entry_pattern(self, manager):
        """Test removing a pattern entry."""
        manager.add_pattern(r"test_.*", "Test")

        result = manager.remove_entry(r"test_.*")
        assert result is True
        assert len(manager.entries) == 0
        assert len(manager.patterns) == 0

    def test_remove_nonexistent_entry(self, manager):
        """Test removing an entry that doesn't exist."""
        result = manager.remove_entry("nonexistent")
        assert result is False

    def test_list_entries_all(self, manager):
        """Test listing all entries."""
        manager.add_value("secret1", "First")
        manager.add_pattern(r"test_.*", "Second")

        entries = manager.list_entries()
        assert len(entries) == 2

    def test_list_entries_by_type(self, manager):
        """Test listing entries filtered by type."""
        manager.add_value("secret1", "First")
        manager.add_value("secret2", "Second")
        manager.add_pattern(r"test_.*", "Third")

        hash_entries = manager.list_entries(entry_type="hash")
        assert len(hash_entries) == 2
        assert all(e.type == "hash" for e in hash_entries)

        pattern_entries = manager.list_entries(entry_type="pattern")
        assert len(pattern_entries) == 1
        assert all(e.type == "pattern" for e in pattern_entries)

    def test_clear(self, manager):
        """Test clearing all entries."""
        manager.add_value("secret1", "First")
        manager.add_pattern(r"test_.*", "Second")

        manager.clear()

        assert len(manager.entries) == 0
        assert len(manager.hashes) == 0
        assert len(manager.patterns) == 0

    def test_save_and_load(self, manager):
        """Test saving and loading allowlist."""
        manager.add_value("secret123", "Test secret")
        manager.add_pattern(r"dev_.*", "Dev pattern")

        # Create new manager with same storage path
        manager2 = AllowlistManager(manager.storage_path)

        assert len(manager2.entries) == 2
        assert len(manager2.hashes) == 1
        assert len(manager2.patterns) == 1
        assert manager2.is_allowlisted("secret123") is True
        assert manager2.is_allowlisted("dev_key") is True

    def test_load_empty_file(self, manager):
        """Test loading from non-existent file."""
        # Should not raise error, just start empty
        assert len(manager.entries) == 0

    def test_load_corrupted_file(self, temp_allowlist):
        """Test loading from corrupted file."""
        # Write invalid JSON
        with open(temp_allowlist, "w", encoding="utf-8") as f:
            f.write("invalid json {")

        # Should not raise error, just start fresh
        manager = AllowlistManager(temp_allowlist)
        assert len(manager.entries) == 0

    def test_load_invalid_pattern(self, temp_allowlist):
        """Test loading file with invalid regex pattern."""
        # Write file with invalid pattern
        data = {
            "version": 1,
            "entries": [
                {
                    "type": "pattern",
                    "value": "[invalid(",
                    "description": "Bad",
                    "added": "2025-01-01T00:00:00",
                    "pattern_name": None,
                }
            ],
        }
        with open(temp_allowlist, "w", encoding="utf-8") as f:
            json.dump(data, f)

        # Should skip invalid pattern
        manager = AllowlistManager(temp_allowlist)
        assert len(manager.entries) == 1
        assert len(manager.patterns) == 0  # Pattern not loaded

    def test_persistence(self, manager, temp_allowlist):
        """Test that changes are persisted to disk."""
        manager.add_value("secret123", "Test")

        # Verify file exists and contains data
        assert Path(temp_allowlist).exists()

        with open(temp_allowlist, encoding="utf-8") as f:
            data = json.load(f)

        assert "entries" in data
        assert len(data["entries"]) == 1
        assert data["entries"][0]["type"] == "hash"

    def test_get_statistics(self, manager):
        """Test getting allowlist statistics."""
        stats = manager.get_statistics()
        assert stats["total_entries"] == 0
        assert stats["hash_entries"] == 0
        assert stats["pattern_entries"] == 0
        assert stats["last_updated"] is None

        manager.add_value("secret1", "First")
        manager.add_value("secret2", "Second")
        manager.add_pattern(r"test_.*", "Pattern")

        stats = manager.get_statistics()
        assert stats["total_entries"] == 3
        assert stats["hash_entries"] == 2
        assert stats["pattern_entries"] == 1
        assert stats["last_updated"] is not None

    def test_hash_consistency(self, manager):
        """Test that same value produces same hash."""
        manager.add_value("secret123", "First")
        hash1 = manager.entries[0].value

        manager.clear()
        manager.add_value("secret123", "Second")
        hash2 = manager.entries[0].value

        assert hash1 == hash2

    def test_hash_uniqueness(self, manager):
        """Test that different values produce different hashes."""
        manager.add_value("secret1", "First")
        manager.add_value("secret2", "Second")

        hash1 = manager.entries[0].value
        hash2 = manager.entries[1].value

        assert hash1 != hash2

    def test_pattern_case_sensitivity(self, manager):
        """Test that patterns respect case sensitivity."""
        manager.add_pattern(r"TEST_.*", "Uppercase pattern")

        assert manager.is_allowlisted("TEST_key") is True
        assert manager.is_allowlisted("test_key") is False

    def test_pattern_anchors(self, manager):
        """Test patterns with anchors."""
        manager.add_pattern(r"^test_key$", "Exact match pattern")

        assert manager.is_allowlisted("test_key") is True
        assert manager.is_allowlisted("prefix_test_key") is False
        assert manager.is_allowlisted("test_key_suffix") is False
        assert manager.is_allowlisted("test_keys") is False

    def test_empty_value(self, manager):
        """Test adding empty value."""
        manager.add_value("", "Empty value")

        assert len(manager.entries) == 1
        assert manager.is_allowlisted("") is True

    def test_unicode_value(self, manager):
        """Test adding unicode value."""
        manager.add_value("秘密123", "Unicode secret")

        assert len(manager.entries) == 1
        assert manager.is_allowlisted("秘密123") is True
        assert manager.is_allowlisted("秘密456") is False

    def test_multiline_value(self, manager):
        """Test adding multiline value."""
        multiline = "line1\nline2\nline3"
        manager.add_value(multiline, "Multiline")

        assert manager.is_allowlisted(multiline) is True

    def test_special_characters_in_value(self, manager):
        """Test values with special characters."""
        special = "secret!@#$%^&*()_+-={}[]|:;<>?,./"
        manager.add_value(special, "Special chars")

        assert manager.is_allowlisted(special) is True

    def test_entry_order_preserved(self, manager):
        """Test that entry order is preserved."""
        manager.add_value("first", "First")
        manager.add_pattern(r"second", "Second")
        manager.add_value("third", "Third")

        entries = manager.list_entries()
        assert entries[0].description == "First"
        assert entries[1].description == "Second"
        assert entries[2].description == "Third"
