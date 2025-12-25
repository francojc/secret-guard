"""Parser for .env files."""

import re
from typing import List, Dict, Tuple

from secret_guard.parsers.base import Parser, ParsedContent, Replacement
from secret_guard.patterns.registry import Match


class EnvParser(Parser):
    """
    Parser for .env files.

    Handles dotenv file format with key=value pairs, comments,
    multiline values, and quoted strings.
    """

    def parse(self, content: str) -> ParsedContent:
        """
        Parse .env file into structured format.

        Args:
            content: Raw .env file content

        Returns:
            ParsedContent with parsed key-value pairs
        """
        lines = content.split('\n')
        structure = []

        for i, line in enumerate(lines):
            line_num = i + 1

            # Skip empty lines and comments
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                structure.append({
                    'type': 'comment' if stripped.startswith('#') else 'empty',
                    'line': line_num,
                    'content': line
                })
                continue

            # Parse key=value
            match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$', line)
            if match:
                key = match.group(1)
                value = match.group(2)

                # Handle quoted values
                value = self._unquote(value)

                structure.append({
                    'type': 'assignment',
                    'line': line_num,
                    'key': key,
                    'value': value,
                    'raw': line
                })
            else:
                # Unknown format, treat as raw
                structure.append({
                    'type': 'raw',
                    'line': line_num,
                    'content': line
                })

        return ParsedContent(
            content=content,
            structure=structure,
            metadata={'format': 'env'}
        )

    def replace_secrets(
        self,
        parsed: ParsedContent,
        replacements: List[Replacement]
    ) -> str:
        """
        Replace secrets while preserving .env format.

        Args:
            parsed: Parsed content
            replacements: List of replacements to apply

        Returns:
            Modified .env content
        """
        lines = parsed.content.split('\n')

        # Group replacements by line number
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

            # Sort replacements by position (reverse) to avoid offset issues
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
        Extract variable name from .env line.

        Args:
            line: Line containing the match
            match: Pattern match object

        Returns:
            Variable name (key) if found
        """
        # Try to extract key from key=value format
        key_match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)\s*=', line)
        if key_match:
            return key_match.group(1)

        return ""

    def get_supported_extensions(self) -> List[str]:
        """Get supported file extensions."""
        return ['.env', '.env.local', '.env.development', '.env.production', '.env.test']

    def _unquote(self, value: str) -> str:
        """
        Remove quotes from value if present.

        Args:
            value: Value string (possibly quoted)

        Returns:
            Unquoted value
        """
        value = value.strip()

        # Handle single or double quotes
        if (value.startswith('"') and value.endswith('"')) or \
           (value.startswith("'") and value.endswith("'")):
            return value[1:-1]

        return value
