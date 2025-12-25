"""Generic fallback parser for unknown file types."""

from typing import List, Dict

from secret_guard.parsers.base import Parser, ParsedContent, Replacement
from secret_guard.patterns.registry import Match


class GenericParser(Parser):
    """
    Generic fallback parser for files with unknown format.

    Performs simple line-by-line text replacement without
    format-specific parsing.
    """

    def parse(self, content: str) -> ParsedContent:
        """
        Parse content as plain text.

        Args:
            content: Raw file content

        Returns:
            ParsedContent with no specific structure
        """
        return ParsedContent(
            content=content,
            structure=None,  # No specific structure
            metadata={'format': 'generic'}
        )

    def replace_secrets(
        self,
        parsed: ParsedContent,
        replacements: List[Replacement]
    ) -> str:
        """
        Replace secrets with line-by-line text replacement.

        Args:
            parsed: Parsed content
            replacements: List of replacements to apply

        Returns:
            Modified content
        """
        lines = parsed.content.split('\n')

        # Group replacements by line
        replacements_by_line: Dict[int, List[Replacement]] = {}
        for rep in replacements:
            if rep.line_number not in replacements_by_line:
                replacements_by_line[rep.line_number] = []
            replacements_by_line[rep.line_number].append(rep)

        # Apply replacements line by line
        for line_num, line_replacements in replacements_by_line.items():
            if line_num < 1 or line_num > len(lines):
                continue

            line = lines[line_num - 1]

            # Sort by position (reverse) to avoid offset issues
            sorted_reps = sorted(
                line_replacements,
                key=lambda r: r.column_start,
                reverse=True
            )

            for rep in sorted_reps:
                # Replace in line
                line = (
                    line[:rep.column_start] +
                    rep.replacement +
                    line[rep.column_end:]
                )

            lines[line_num - 1] = line

        return '\n'.join(lines)

    def extract_context(self, line: str, match: Match) -> str:
        """
        Extract context from line (generic implementation).

        Since we don't know the file format, we can't extract
        meaningful context. Returns empty string.

        Args:
            line: Line containing the match
            match: Pattern match object

        Returns:
            Empty string (no context available)
        """
        # For generic files, we don't try to extract context
        return ""

    def get_supported_extensions(self) -> List[str]:
        """Get supported file extensions (all)."""
        return ['*']  # Supports all files as fallback

    def supports_file(self, filepath: str) -> bool:
        """
        Check if parser supports a file.

        Generic parser supports all files as fallback.

        Args:
            filepath: Path to file

        Returns:
            Always True
        """
        return True
