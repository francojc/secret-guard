"""Pattern registry for managing secret detection patterns."""

import re
from dataclasses import dataclass
from typing import List

from secret_guard.patterns.builtin import Pattern, get_builtin_patterns


@dataclass
class Match:
    """A pattern match result."""

    pattern: Pattern
    matched_text: str
    start: int
    end: int
    line_number: int
    column_start: int
    column_end: int


class PatternRegistry:
    """
    Registry for managing and matching secret detection patterns.

    Maintains a collection of patterns and provides methods to match
    them against text content.
    """

    def __init__(self):
        """Initialize pattern registry with built-in patterns."""
        self.patterns: List[Pattern] = []
        self._compiled_patterns: List[tuple[Pattern, re.Pattern]] = []
        self._load_builtin_patterns()

    def register(self, pattern: Pattern) -> None:
        """
        Add pattern to registry.

        Args:
            pattern: Pattern object to register
        """
        self.patterns.append(pattern)
        compiled = re.compile(pattern.regex)
        self._compiled_patterns.append((pattern, compiled))

    def match(self, text: str) -> List[Match]:
        """
        Find all pattern matches in text.

        Args:
            text: Text content to search

        Returns:
            List of Match objects for all detected patterns
        """
        matches = []

        # Split text into lines for line number tracking
        lines = text.split('\n')

        for pattern, compiled_regex in self._compiled_patterns:
            # Search entire text
            for regex_match in compiled_regex.finditer(text):
                # Find line number and column
                line_num, col_start, col_end = self._get_position(
                    text, regex_match.start(), regex_match.end()
                )

                # Extract matched text (use group 1 if available, else group 0)
                matched_text = regex_match.group(1) if regex_match.lastindex else regex_match.group(0)

                match = Match(
                    pattern=pattern,
                    matched_text=matched_text,
                    start=regex_match.start(),
                    end=regex_match.end(),
                    line_number=line_num,
                    column_start=col_start,
                    column_end=col_end,
                )
                matches.append(match)

        return matches

    def _load_builtin_patterns(self) -> None:
        """Load built-in patterns into registry."""
        for pattern in get_builtin_patterns():
            self.register(pattern)

    def _get_position(self, text: str, start: int, end: int) -> tuple[int, int, int]:
        """
        Get line number and column for a match position.

        Args:
            text: Full text content
            start: Start position of match
            end: End position of match

        Returns:
            Tuple of (line_number, column_start, column_end)
            Line numbers are 1-indexed, columns are 0-indexed
        """
        # Count newlines before start position
        line_num = text[:start].count('\n') + 1

        # Find start of current line
        line_start = text.rfind('\n', 0, start) + 1

        # Calculate column positions
        col_start = start - line_start
        col_end = end - line_start

        return line_num, col_start, col_end

    def get_pattern_by_name(self, name: str) -> Pattern | None:
        """
        Get pattern by name.

        Args:
            name: Pattern name to search for

        Returns:
            Pattern object if found, None otherwise
        """
        for pattern in self.patterns:
            if pattern.name == name:
                return pattern
        return None

    def list_patterns(self) -> List[Pattern]:
        """
        Get list of all registered patterns.

        Returns:
            List of Pattern objects
        """
        return self.patterns.copy()
