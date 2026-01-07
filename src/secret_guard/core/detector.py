"""Secret detection engine using patterns and entropy analysis."""

from dataclasses import dataclass
from typing import List, Optional, TYPE_CHECKING

from secret_guard.patterns.registry import PatternRegistry, Match
from secret_guard.patterns import entropy

if TYPE_CHECKING:
    from secret_guard.parsers.base import Parser
    from secret_guard.core.allowlist import AllowlistManager
    from secret_guard.interactive.review import InteractiveReviewer


@dataclass
class Detection:
    """A detected secret."""

    line_number: int
    column_start: int
    column_end: int
    matched_text: str
    pattern_name: str
    confidence: str
    context: str = ""  # Variable name if available
    is_multiline: bool = False


class SecretDetector:
    """
    Detects secrets in content using pattern matching and entropy analysis.

    Combines regex patterns for known secret formats with Shannon entropy
    analysis to catch high-entropy strings that may be secrets.
    """

    def __init__(
        self,
        pattern_registry: PatternRegistry,
        entropy_threshold: float = 4.5,
        min_entropy_length: int = 16,
        allowlist: Optional['AllowlistManager'] = None
    ):
        """
        Initialize secret detector.

        Args:
            pattern_registry: Registry of patterns to match
            entropy_threshold: Minimum entropy for high-entropy detection
            min_entropy_length: Minimum length for entropy-based detection
            allowlist: Optional allowlist manager for filtering false positives
        """
        self.registry = pattern_registry
        self.entropy_threshold = entropy_threshold
        self.min_entropy_length = min_entropy_length
        self.allowlist = allowlist

    def detect(
        self,
        content: str,
        parser: 'Parser | None' = None,
        filepath: str = "",
        interactive: bool = False,
        reviewer: Optional['InteractiveReviewer'] = None
    ) -> List[Detection]:
        """
        Detect secrets using patterns and entropy.

        Args:
            content: Text content to scan
            parser: Optional parser for extracting context
            filepath: Path to file being scanned (for interactive mode)
            interactive: Whether to use interactive review
            reviewer: Optional interactive reviewer (created if None and interactive=True)

        Returns:
            List of Detection objects (confirmed if interactive)
        """
        detections = []

        # 1. Pattern-based detection
        for match in self.registry.match(content):
            detection = self._create_detection_from_match(match, content, parser)
            detections.append(detection)

        # 2. Entropy-based detection (for unmatched strings)
        entropy_detections = self._entropy_detection(content, parser)

        # Filter out entropy detections that overlap with pattern detections
        filtered_entropy = self._filter_overlapping_detections(
            entropy_detections,
            detections
        )

        detections.extend(filtered_entropy)

        # 3. Filter allowlisted values
        if self.allowlist:
            detections = self._filter_allowlisted(detections)

        # 4. Interactive review
        if interactive and detections:
            if reviewer is None:
                from secret_guard.interactive.review import InteractiveReviewer
                reviewer = InteractiveReviewer()

            confirmed, to_allowlist = reviewer.review_detections(
                detections, filepath, content
            )

            # Add user-selected values to allowlist
            if self.allowlist:
                for detection in to_allowlist:
                    self.allowlist.add_value(
                        detection.matched_text,
                        description=f"Added from {filepath}",
                        pattern_name=detection.pattern_name
                    )

            detections = confirmed

        return detections

    def _filter_allowlisted(self, detections: List[Detection]) -> List[Detection]:
        """
        Filter out detections that are in the allowlist.

        Args:
            detections: List of detections to filter

        Returns:
            Filtered list excluding allowlisted values
        """
        if not self.allowlist:
            return detections

        return [
            det for det in detections
            if not self.allowlist.is_allowlisted(det.matched_text)
        ]

    def _create_detection_from_match(
        self,
        match: Match,
        content: str,
        parser: 'Parser | None'
    ) -> Detection:
        """
        Create Detection from pattern match.

        Args:
            match: Pattern match object
            content: Full content text
            parser: Optional parser for context extraction

        Returns:
            Detection object
        """
        # Try to extract context (e.g., variable name)
        context = ""
        if parser:
            try:
                line = content.split('\n')[match.line_number - 1]
                context = parser.extract_context(line, match)
            except Exception:
                pass

        return Detection(
            line_number=match.line_number,
            column_start=match.column_start,
            column_end=match.column_end,
            matched_text=match.matched_text,
            pattern_name=match.pattern.name,
            confidence=match.pattern.confidence,
            context=context,
            is_multiline='\n' in match.matched_text,
        )

    def _entropy_detection(
        self,
        content: str,
        parser: 'Parser | None'
    ) -> List[Detection]:
        """
        Find high-entropy strings not caught by patterns.

        Args:
            content: Text content to scan
            parser: Optional parser for context extraction

        Returns:
            List of Detection objects for high-entropy strings
        """
        detections = []

        high_entropy_strings = entropy.find_high_entropy_strings(
            content,
            threshold=self.entropy_threshold,
            min_length=self.min_entropy_length
        )

        for matched_text, start_pos, end_pos in high_entropy_strings:
            # Get line number and column
            line_num, col_start, col_end = self._get_position(
                content, start_pos, end_pos
            )

            # Try to extract context
            context = ""
            if parser:
                try:
                    line = content.split('\n')[line_num - 1]
                    # Create a fake match object for context extraction
                    from secret_guard.patterns.registry import Match as MatchType
                    from secret_guard.patterns.builtin import Pattern
                    fake_pattern = Pattern("Entropy", "", "medium")
                    fake_match = MatchType(
                        pattern=fake_pattern,
                        matched_text=matched_text,
                        start=start_pos,
                        end=end_pos,
                        line_number=line_num,
                        column_start=col_start,
                        column_end=col_end
                    )
                    context = parser.extract_context(line, fake_match)
                except Exception:
                    pass

            detection = Detection(
                line_number=line_num,
                column_start=col_start,
                column_end=col_end,
                matched_text=matched_text,
                pattern_name="High Entropy String",
                confidence="medium",
                context=context,
                is_multiline=False,
            )
            detections.append(detection)

        return detections

    def _get_position(
        self,
        text: str,
        start: int,
        end: int
    ) -> tuple[int, int, int]:
        """
        Get line number and column for a position.

        Args:
            text: Full text content
            start: Start position
            end: End position

        Returns:
            Tuple of (line_number, column_start, column_end)
        """
        line_num = text[:start].count('\n') + 1
        line_start = text.rfind('\n', 0, start) + 1
        col_start = start - line_start
        col_end = end - line_start
        return line_num, col_start, col_end

    def _filter_overlapping_detections(
        self,
        new_detections: List[Detection],
        existing_detections: List[Detection]
    ) -> List[Detection]:
        """
        Filter out detections that overlap with existing ones.

        Args:
            new_detections: New detections to filter
            existing_detections: Existing detections

        Returns:
            Filtered list of new detections
        """
        filtered = []

        for new_det in new_detections:
            overlaps = False

            for existing_det in existing_detections:
                # Check if they're on the same line
                if new_det.line_number != existing_det.line_number:
                    continue

                # Check if columns overlap
                if (new_det.column_start <= existing_det.column_end and
                    new_det.column_end >= existing_det.column_start):
                    overlaps = True
                    break

            if not overlaps:
                filtered.append(new_det)

        return filtered
