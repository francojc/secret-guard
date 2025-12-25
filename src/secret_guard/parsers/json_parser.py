"""Parser for JSON files."""

import json
import re
from typing import List, Dict, Any

from secret_guard.parsers.base import Parser, ParsedContent, Replacement
from secret_guard.patterns.registry import Match


class JsonParser(Parser):
    """
    Parser for JSON files.

    Handles JSON parsing with structure preservation and
    path-based secret replacement.
    """

    def parse(self, content: str) -> ParsedContent:
        """
        Parse JSON content.

        Args:
            content: Raw JSON content

        Returns:
            ParsedContent with parsed JSON structure
        """
        try:
            structure = json.loads(content)
        except json.JSONDecodeError as e:
            # If parsing fails, return None structure
            structure = None

        return ParsedContent(
            content=content,
            structure=structure,
            metadata={'format': 'json'}
        )

    def replace_secrets(
        self,
        parsed: ParsedContent,
        replacements: List[Replacement]
    ) -> str:
        """
        Replace secrets in JSON while preserving formatting.

        Args:
            parsed: Parsed content
            replacements: List of replacements to apply

        Returns:
            Modified JSON content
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
        Extract JSON key name from line.

        Args:
            line: Line containing the match
            match: Pattern match object

        Returns:
            JSON key name if found
        """
        # Try to extract key from "key": "value" format
        key_match = re.search(r'"([^"]+)"\s*:\s*', line)
        if key_match:
            return key_match.group(1)

        return ""

    def get_supported_extensions(self) -> List[str]:
        """Get supported file extensions."""
        return ['.json', '.jsonc']
