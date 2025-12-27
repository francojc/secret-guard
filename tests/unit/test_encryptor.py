"""
Unit tests for the Encryptor class.
"""

import pytest
import base64
import re
from unittest.mock import Mock, MagicMock

from secret_guard.core.encryptor import Encryptor, Mapping, MappingEntry
from secret_guard.core.detector import Detection
from secret_guard.storage.keyring import KeyManager
from secret_guard.utils.crypto import generate_encryption_key


@pytest.fixture
def mock_key_manager():
    """Create a mock KeyManager with a test encryption key."""
    key = generate_encryption_key()
    key_manager = Mock(spec=KeyManager)
    key_manager.load_key.return_value = key
    return key_manager


@pytest.fixture
def encryptor(mock_key_manager):
    """Create an Encryptor instance with mock key manager."""
    return Encryptor(mock_key_manager)


@pytest.fixture
def sample_detection():
    """Create a sample Detection object."""
    return Detection(
        line_number=1,
        column_start=10,
        column_end=30,
        matched_text="AKIAIOSFODNN7EXAMPLE",
        pattern_name="AWS Access Key",
        confidence="high",
        context="AWS_ACCESS_KEY_ID"
    )


class TestMappingEntry:
    """Test MappingEntry data class."""

    def test_creation(self):
        """Test creating a MappingEntry."""
        entry = MappingEntry(
            secret_id="abc123",
            encrypted_value="base64encodedvalue",
            pattern_name="AWS Access Key",
            line_number=1,
            column_start=10,
            column_end=30,
            context="AWS_KEY"
        )

        assert entry.secret_id == "abc123"
        assert entry.encrypted_value == "base64encodedvalue"
        assert entry.pattern_name == "AWS Access Key"
        assert entry.line_number == 1
        assert entry.column_start == 10
        assert entry.column_end == 30
        assert entry.context == "AWS_KEY"


class TestMapping:
    """Test Mapping class."""

    def test_empty_mapping(self):
        """Test creating empty mapping."""
        mapping = Mapping()
        assert len(mapping) == 0

    def test_add_mapping(self, sample_detection):
        """Test adding a mapping entry."""
        mapping = Mapping()
        mapping.add("abc123", "encrypted_value", sample_detection)

        assert len(mapping) == 1
        entry = mapping.get("abc123")
        assert entry is not None
        assert entry.secret_id == "abc123"
        assert entry.encrypted_value == "encrypted_value"
        assert entry.pattern_name == "AWS Access Key"

    def test_get_nonexistent(self):
        """Test getting a non-existent mapping."""
        mapping = Mapping()
        assert mapping.get("nonexistent") is None

    def test_serialization(self, sample_detection):
        """Test mapping serialization and deserialization."""
        mapping = Mapping()
        mapping.add("abc123", "encrypted_value", sample_detection)

        # Serialize to dict
        data = mapping.to_dict()
        assert "entries" in data
        assert "abc123" in data["entries"]

        # Deserialize from dict
        restored = Mapping.from_dict(data)
        assert len(restored) == 1
        entry = restored.get("abc123")
        assert entry.secret_id == "abc123"
        assert entry.pattern_name == "AWS Access Key"

    def test_json_serialization(self, sample_detection):
        """Test JSON serialization."""
        mapping = Mapping()
        mapping.add("abc123", "encrypted_value", sample_detection)

        # Serialize to JSON
        json_str = mapping.to_json()
        assert isinstance(json_str, str)
        assert "abc123" in json_str

        # Deserialize from JSON
        restored = Mapping.from_json(json_str)
        assert len(restored) == 1
        entry = restored.get("abc123")
        assert entry.secret_id == "abc123"

    def test_iteration(self, sample_detection):
        """Test iterating over mappings."""
        mapping = Mapping()
        mapping.add("abc", "value1", sample_detection)
        mapping.add("def", "value2", sample_detection)

        secret_ids = [sid for sid, _ in mapping]
        assert "abc" in secret_ids
        assert "def" in secret_ids


class TestEncryptor:
    """Test Encryptor class."""

    def test_initialization(self, mock_key_manager):
        """Test encryptor initialization."""
        encryptor = Encryptor(mock_key_manager)
        assert encryptor.key_manager == mock_key_manager
        mock_key_manager.load_key.assert_called_once_with("current")

    def test_encrypt_decrypt_roundtrip(self, encryptor):
        """Test encrypting and decrypting a value."""
        original = "AKIAIOSFODNN7EXAMPLE"

        # Encrypt
        encrypted = encryptor.encrypt_value(original)
        assert encrypted != original
        assert isinstance(encrypted, str)

        # Verify it's valid base64
        base64.b64decode(encrypted)

        # Decrypt
        decrypted = encryptor.decrypt_value(encrypted)
        assert decrypted == original

    def test_encrypt_unicode(self, encryptor):
        """Test encrypting Unicode text."""
        original = "Secret with émojis 🔐 and ñ"
        encrypted = encryptor.encrypt_value(original)
        decrypted = encryptor.decrypt_value(encrypted)
        assert decrypted == original

    def test_protect_single_secret(self, encryptor, sample_detection):
        """Test protecting a single secret."""
        content = "AWS_KEY = AKIAIOSFODNN7EXAMPLE\n"
        detections = [sample_detection]

        protected, mapping = encryptor.protect(detections, content)

        # Verify placeholder in content
        assert "SECRET_GUARD_" in protected
        assert "AKIAIOSFODNN7EXAMPLE" not in protected

        # Verify mapping created
        assert len(mapping) == 1

    def test_protect_multiple_secrets(self, encryptor):
        """Test protecting multiple secrets in one file."""
        content = """
AWS_ACCESS_KEY = AKIAIOSFODNN7EXAMPLE
AWS_SECRET_KEY = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
API_KEY = sk-1234567890abcdef
"""

        detections = [
            Detection(
                line_number=2,
                column_start=17,
                column_end=37,
                matched_text="AKIAIOSFODNN7EXAMPLE",
                pattern_name="AWS Access Key",
                confidence="high",
                context="AWS_ACCESS_KEY"
            ),
            Detection(
                line_number=3,
                column_start=17,
                column_end=57,
                matched_text="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                pattern_name="AWS Secret Key",
                confidence="high",
                context="AWS_SECRET_KEY"
            ),
            Detection(
                line_number=4,
                column_start=10,
                column_end=30,
                matched_text="sk-1234567890abcdef",
                pattern_name="API Key",
                confidence="high",
                context="API_KEY"
            ),
        ]

        protected, mapping = encryptor.protect(detections, content)

        # Verify all secrets replaced
        assert "AKIAIOSFODNN7EXAMPLE" not in protected
        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in protected
        assert "sk-1234567890abcdef" not in protected

        # Verify placeholders present
        placeholders = re.findall(r'SECRET_GUARD_[a-f0-9]{8}_\w+', protected)
        assert len(placeholders) == 3

        # Verify mapping has all entries
        assert len(mapping) == 3

    def test_restore_single_secret(self, encryptor, sample_detection):
        """Test restoring a single secret."""
        content = "AWS_KEY = AKIAIOSFODNN7EXAMPLE\n"
        detections = [sample_detection]

        # Protect
        protected, mapping = encryptor.protect(detections, content)

        # Restore
        restored = encryptor.restore(protected, mapping)

        # Should match original
        assert restored == content

    def test_restore_multiple_secrets(self, encryptor):
        """Test restoring multiple secrets."""
        content = """
AWS_ACCESS_KEY = AKIAIOSFODNN7EXAMPLE
AWS_SECRET_KEY = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
API_KEY = sk-1234567890abcdef
"""

        detections = [
            Detection(
                line_number=2,
                column_start=17,
                column_end=37,
                matched_text="AKIAIOSFODNN7EXAMPLE",
                pattern_name="AWS Access Key",
                confidence="high",
                context="AWS_ACCESS_KEY"
            ),
            Detection(
                line_number=3,
                column_start=17,
                column_end=57,
                matched_text="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                pattern_name="AWS Secret Key",
                confidence="high",
                context="AWS_SECRET_KEY"
            ),
            Detection(
                line_number=4,
                column_start=10,
                column_end=30,
                matched_text="sk-1234567890abcdef",
                pattern_name="API Key",
                confidence="high",
                context="API_KEY"
            ),
        ]

        # Protect
        protected, mapping = encryptor.protect(detections, content)

        # Restore
        restored = encryptor.restore(protected, mapping)

        # Should match original exactly
        assert restored == content

    def test_placeholder_format(self, encryptor, sample_detection):
        """Test placeholder format matches specification."""
        content = "AWS_KEY = AKIAIOSFODNN7EXAMPLE\n"
        detections = [sample_detection]

        protected, mapping = encryptor.protect(detections, content)

        # Find placeholder
        match = re.search(r'SECRET_GUARD_([a-f0-9]{8})_(\w+)', protected)
        assert match is not None

        secret_id = match.group(1)
        hint = match.group(2)

        # Verify format
        assert len(secret_id) == 8
        assert hint == "AWS_ACCESS_KEY_ID"  # From context

    def test_placeholder_uniqueness(self, encryptor):
        """Test that each secret gets a unique placeholder."""
        content = "KEY1 = secret1\nKEY2 = secret2\n"

        detections = [
            Detection(
                line_number=1,
                column_start=7,
                column_end=14,
                matched_text="secret1",
                pattern_name="Generic Secret",
                confidence="medium",
                context="KEY1"
            ),
            Detection(
                line_number=2,
                column_start=7,
                column_end=14,
                matched_text="secret2",
                pattern_name="Generic Secret",
                confidence="medium",
                context="KEY2"
            ),
        ]

        protected, mapping = encryptor.protect(detections, content)

        # Find all placeholders
        placeholders = re.findall(r'SECRET_GUARD_[a-f0-9]{8}_\w+', protected)
        assert len(placeholders) == 2
        assert placeholders[0] != placeholders[1]  # Should be unique

    def test_hint_sanitization(self, encryptor):
        """Test that hints are properly sanitized."""
        detection = Detection(
            line_number=1,
            column_start=0,
            column_end=10,
            matched_text="secret",
            pattern_name="Test Pattern!@#",
            confidence="high",
            context="var-name.with$special@chars"
        )

        hint = encryptor._create_hint(detection)

        # Should only contain alphanumeric and underscores
        assert re.match(r'^[A-Z0-9_]+$', hint)
        # Should not have consecutive underscores
        assert '__' not in hint
        # Should not start/end with underscore
        assert not hint.startswith('_')
        assert not hint.endswith('_')

    def test_hint_from_context_preferred(self, encryptor):
        """Test that context is preferred over pattern name for hint."""
        detection = Detection(
            line_number=1,
            column_start=0,
            column_end=10,
            matched_text="secret",
            pattern_name="Pattern Name",
            confidence="high",
            context="variable_name"
        )

        hint = encryptor._create_hint(detection)
        assert hint == "VARIABLE_NAME"

    def test_hint_from_pattern_when_no_context(self, encryptor):
        """Test that pattern name is used when context is empty."""
        detection = Detection(
            line_number=1,
            column_start=0,
            column_end=10,
            matched_text="secret",
            pattern_name="AWS Access Key",
            confidence="high",
            context=""
        )

        hint = encryptor._create_hint(detection)
        assert hint == "AWS_ACCESS_KEY"

    def test_restore_with_missing_mapping(self, encryptor):
        """Test restore when a placeholder has no mapping entry."""
        # Create protected content with placeholder
        protected = "KEY = SECRET_GUARD_abc12345_TEST\n"

        # Empty mapping
        mapping = Mapping()

        # Restore should not crash, but placeholder remains
        restored = encryptor.restore(protected, mapping)
        assert "SECRET_GUARD_abc12345_TEST" in restored

    def test_position_based_replacement(self, encryptor):
        """Test that replacement preserves positions correctly."""
        content = "line 1 secret1 here\nline 2 secret2 there\n"

        detections = [
            Detection(
                line_number=1,
                column_start=7,
                column_end=14,
                matched_text="secret1",
                pattern_name="Secret",
                confidence="high",
                context="S1"
            ),
            Detection(
                line_number=2,
                column_start=7,
                column_end=14,
                matched_text="secret2",
                pattern_name="Secret",
                confidence="high",
                context="S2"
            ),
        ]

        protected, mapping = encryptor.protect(detections, content)

        # Verify structure preserved
        lines = protected.split('\n')
        assert lines[0].startswith("line 1 SECRET_GUARD_")
        assert lines[0].endswith(" here")
        assert lines[1].startswith("line 2 SECRET_GUARD_")
        assert lines[1].endswith(" there")

    def test_empty_content(self, encryptor):
        """Test protecting empty content."""
        content = ""
        detections = []

        protected, mapping = encryptor.protect(detections, content)

        assert protected == ""
        assert len(mapping) == 0

    def test_no_detections(self, encryptor):
        """Test protecting content with no detections."""
        content = "No secrets here\n"
        detections = []

        protected, mapping = encryptor.protect(detections, content)

        assert protected == content
        assert len(mapping) == 0
