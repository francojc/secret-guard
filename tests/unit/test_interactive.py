"""
Unit tests for interactive review.
"""

from io import StringIO
from unittest.mock import Mock, patch

import pytest
from rich.console import Console

from secret_guard.core.detector import Detection
from secret_guard.interactive.review import InteractiveReviewer, InteractiveReviewAbort


@pytest.fixture
def sample_detection():
    """Create a sample detection for testing."""
    return Detection(
        line_number=10,
        column_start=15,
        column_end=35,
        matched_text="AKIA1234567890ABCDEF",
        pattern_name="AWS Access Key",
        confidence="high",
        context="AWS_ACCESS_KEY_ID",
    )


@pytest.fixture
def sample_content():
    """Create sample file content."""
    return """import os

# Configuration
AWS_ACCESS_KEY_ID = "AKIA1234567890ABCDEF"
AWS_SECRET_KEY = "secret123"

def main():
    print("Hello")
"""


@pytest.fixture
def reviewer():
    """Create an interactive reviewer with captured console output."""
    output = StringIO()
    console = Console(file=output, force_terminal=True, width=80)
    return InteractiveReviewer(console=console)


class TestInteractiveReviewer:
    """Tests for InteractiveReviewer."""

    def test_initialization(self):
        """Test reviewer initialization."""
        reviewer = InteractiveReviewer()
        assert reviewer.console is not None

    def test_initialization_with_console(self):
        """Test reviewer initialization with custom console."""
        console = Console()
        reviewer = InteractiveReviewer(console=console)
        assert reviewer.console is console

    @patch("secret_guard.interactive.review.questionary")
    def test_review_empty_detections(self, mock_questionary, reviewer):
        """Test reviewing empty detection list."""
        confirmed, allowlisted = reviewer.review_detections([], "test.py", "")

        assert confirmed == []
        assert allowlisted == []
        # Should not prompt if no detections
        mock_questionary.select.assert_not_called()

    @patch("secret_guard.interactive.review.questionary")
    def test_review_protect_action(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test protecting a detection."""
        # Mock user selecting "protect"
        mock_select = Mock()
        mock_select.ask.return_value = "protect"
        mock_questionary.select.return_value = mock_select

        confirmed, allowlisted = reviewer.review_detections(
            [sample_detection], "test.py", sample_content
        )

        assert len(confirmed) == 1
        assert confirmed[0] == sample_detection
        assert len(allowlisted) == 0

    @patch("secret_guard.interactive.review.questionary")
    def test_review_ignore_action(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test ignoring a detection."""
        # Mock user selecting "ignore"
        mock_select = Mock()
        mock_select.ask.return_value = "ignore"
        mock_questionary.select.return_value = mock_select

        confirmed, allowlisted = reviewer.review_detections(
            [sample_detection], "test.py", sample_content
        )

        assert len(confirmed) == 0
        assert len(allowlisted) == 0

    @patch("secret_guard.interactive.review.questionary")
    def test_review_allowlist_action(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test allowlisting a detection."""
        # Mock user selecting "allowlist"
        mock_select = Mock()
        mock_select.ask.return_value = "allowlist"
        mock_questionary.select.return_value = mock_select

        confirmed, allowlisted = reviewer.review_detections(
            [sample_detection], "test.py", sample_content
        )

        assert len(confirmed) == 0
        assert len(allowlisted) == 1
        assert allowlisted[0] == sample_detection

    @patch("secret_guard.interactive.review.questionary")
    def test_review_skip_file_action(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test skipping file."""
        # Mock user selecting "skip_file"
        mock_select = Mock()
        mock_select.ask.return_value = "skip_file"
        mock_questionary.select.return_value = mock_select

        # Create multiple detections
        detections = [sample_detection, sample_detection]

        confirmed, allowlisted = reviewer.review_detections(
            detections, "test.py", sample_content
        )

        assert len(confirmed) == 0
        assert len(allowlisted) == 0
        # Should only prompt once (for first detection)
        mock_questionary.select.assert_called_once()

    @patch("secret_guard.interactive.review.questionary")
    def test_review_cancel_action(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test cancelling review."""
        # Mock user selecting "cancel"
        mock_select = Mock()
        mock_select.ask.return_value = "cancel"
        mock_questionary.select.return_value = mock_select

        with pytest.raises(InteractiveReviewAbort, match="cancelled by user"):
            reviewer.review_detections(
                [sample_detection], "test.py", sample_content
            )

    @patch("secret_guard.interactive.review.questionary")
    def test_review_keyboard_interrupt(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test handling keyboard interrupt."""
        # Mock user hitting Ctrl+C (None return)
        mock_select = Mock()
        mock_select.ask.return_value = None
        mock_questionary.select.return_value = mock_select

        with pytest.raises(InteractiveReviewAbort):
            reviewer.review_detections(
                [sample_detection], "test.py", sample_content
            )

    @patch("secret_guard.interactive.review.questionary")
    def test_review_multiple_detections(
        self, mock_questionary, reviewer, sample_content
    ):
        """Test reviewing multiple detections with different actions."""
        detections = [
            Detection(
                line_number=4,
                column_start=0,
                column_end=20,
                matched_text="AKIA1111111111111111",
                pattern_name="AWS Key",
                confidence="high",
            ),
            Detection(
                line_number=5,
                column_start=0,
                column_end=20,
                matched_text="test_secret_key",
                pattern_name="Generic Secret",
                confidence="medium",
            ),
            Detection(
                line_number=6,
                column_start=0,
                column_end=20,
                matched_text="maybe_secret",
                pattern_name="Generic",
                confidence="low",
            ),
        ]

        # Mock user actions: protect, allowlist, ignore
        mock_select = Mock()
        mock_select.ask.side_effect = ["protect", "allowlist", "ignore"]
        mock_questionary.select.return_value = mock_select

        confirmed, allowlisted = reviewer.review_detections(
            detections, "test.py", sample_content
        )

        assert len(confirmed) == 1
        assert confirmed[0] == detections[0]
        assert len(allowlisted) == 1
        assert allowlisted[0] == detections[1]

    def test_infer_lexer_python(self, reviewer):
        """Test lexer inference for Python files."""
        assert reviewer._infer_lexer("test.py") == "python"
        assert reviewer._infer_lexer("/path/to/script.py") == "python"

    def test_infer_lexer_yaml(self, reviewer):
        """Test lexer inference for YAML files."""
        assert reviewer._infer_lexer("config.yaml") == "yaml"
        assert reviewer._infer_lexer("config.yml") == "yaml"

    def test_infer_lexer_json(self, reviewer):
        """Test lexer inference for JSON files."""
        assert reviewer._infer_lexer("data.json") == "json"

    def test_infer_lexer_env(self, reviewer):
        """Test lexer inference for .env files."""
        assert reviewer._infer_lexer(".env") == "bash"
        assert reviewer._infer_lexer(".env.local") == "bash"

    def test_infer_lexer_dockerfile(self, reviewer):
        """Test lexer inference for Dockerfile."""
        assert reviewer._infer_lexer("Dockerfile") == "dockerfile"
        assert reviewer._infer_lexer("dockerfile") == "dockerfile"

    def test_infer_lexer_unknown(self, reviewer):
        """Test lexer inference for unknown file types."""
        assert reviewer._infer_lexer("unknown.xyz") == "text"
        assert reviewer._infer_lexer("no_extension") == "text"

    def test_format_confidence_high(self, reviewer):
        """Test confidence formatting for high confidence."""
        formatted = reviewer._format_confidence("high")
        assert "red" in formatted
        assert "high" in formatted

    def test_format_confidence_medium(self, reviewer):
        """Test confidence formatting for medium confidence."""
        formatted = reviewer._format_confidence("medium")
        assert "yellow" in formatted
        assert "medium" in formatted

    def test_format_confidence_low(self, reviewer):
        """Test confidence formatting for low confidence."""
        formatted = reviewer._format_confidence("low")
        assert "dim" in formatted
        assert "low" in formatted

    def test_display_detected_value_long(self, reviewer, sample_detection):
        """Test displaying long detected values (masked)."""
        reviewer._display_detected_value(sample_detection)
        # Value should be masked for security

    def test_display_detected_value_short(self, reviewer):
        """Test displaying short detected values."""
        detection = Detection(
            line_number=1,
            column_start=0,
            column_end=5,
            matched_text="short",
            pattern_name="Test",
            confidence="low",
        )
        reviewer._display_detected_value(detection)

    @patch("secret_guard.interactive.review.questionary")
    def test_display_detection_with_context(
        self, mock_questionary, reviewer, sample_content
    ):
        """Test displaying detection with context."""
        detection = Detection(
            line_number=4,
            column_start=20,
            column_end=40,
            matched_text="AKIA1234567890ABCDEF",
            pattern_name="AWS Access Key",
            confidence="high",
            context="AWS_ACCESS_KEY_ID",
        )

        mock_select = Mock()
        mock_select.ask.return_value = "ignore"
        mock_questionary.select.return_value = mock_select

        reviewer.review_detections([detection], "test.py", sample_content)

        # Verify console output contains context
        output = reviewer.console.file.getvalue()
        assert "AWS_ACCESS_KEY_ID" in output

    @patch("secret_guard.interactive.review.questionary")
    def test_display_detection_without_context(
        self, mock_questionary, reviewer, sample_content
    ):
        """Test displaying detection without context."""
        detection = Detection(
            line_number=4,
            column_start=20,
            column_end=40,
            matched_text="AKIA1234567890ABCDEF",
            pattern_name="AWS Access Key",
            confidence="high",
            context="",  # No context
        )

        mock_select = Mock()
        mock_select.ask.return_value = "ignore"
        mock_questionary.select.return_value = mock_select

        reviewer.review_detections([detection], "test.py", sample_content)

    @patch("secret_guard.interactive.review.questionary")
    def test_code_context_display(
        self, mock_questionary, reviewer, sample_content
    ):
        """Test that code context is displayed with syntax highlighting."""
        detection = Detection(
            line_number=4,
            column_start=0,
            column_end=20,
            matched_text="AKIA1234567890ABCDEF",
            pattern_name="AWS Key",
            confidence="high",
        )

        mock_select = Mock()
        mock_select.ask.return_value = "ignore"
        mock_questionary.select.return_value = mock_select

        reviewer.review_detections([detection], "test.py", sample_content)

        # Check that output contains code from context
        output = reviewer.console.file.getvalue()
        assert "AWS_ACCESS_KEY_ID" in output

    @patch("secret_guard.interactive.review.questionary")
    def test_summary_display(
        self, mock_questionary, reviewer, sample_content
    ):
        """Test that summary is displayed after review."""
        detections = [
            Detection(1, 0, 10, "secret1", "Pattern1", "high"),
            Detection(2, 0, 10, "secret2", "Pattern2", "medium"),
            Detection(3, 0, 10, "secret3", "Pattern3", "low"),
        ]

        mock_select = Mock()
        mock_select.ask.side_effect = ["protect", "allowlist", "ignore"]
        mock_questionary.select.return_value = mock_select

        reviewer.review_detections(detections, "test.py", sample_content)

        output = reviewer.console.file.getvalue()
        assert "Review Complete" in output
        assert "Total detections" in output

    @patch("secret_guard.interactive.review.questionary")
    def test_file_header_display(
        self, mock_questionary, reviewer, sample_detection, sample_content
    ):
        """Test that file header is displayed."""
        mock_select = Mock()
        mock_select.ask.return_value = "ignore"
        mock_questionary.select.return_value = mock_select

        reviewer.review_detections(
            [sample_detection], "/path/to/test.py", sample_content
        )

        output = reviewer.console.file.getvalue()
        assert "/path/to/test.py" in output
        assert "Secret Detection Review" in output

    @patch("secret_guard.interactive.review.questionary")
    def test_detection_count_display(
        self, mock_questionary, reviewer, sample_content
    ):
        """Test that detection count is displayed."""
        detections = [
            Detection(i, 0, 10, f"secret{i}", "Pattern", "high")
            for i in range(1, 6)
        ]

        mock_select = Mock()
        mock_select.ask.side_effect = ["ignore"] * 5
        mock_questionary.select.return_value = mock_select

        reviewer.review_detections(detections, "test.py", sample_content)

        output = reviewer.console.file.getvalue()
        # Should show progress like "Detection 1 of 5", "Detection 2 of 5", etc.
        assert "1 of 5" in output
        assert "5 of 5" in output
