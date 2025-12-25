"""Parser for YAML files."""

import re
from typing import List, Dict, Any

import yaml

from secret_guard.parsers.base import Parser, ParsedContent, Replacement
from secret_guard.patterns.registry import Match


class YamlParser(Parser):
    """
    Parser for YAML files.

    Handles YAML parsing with structure preservation and
    path-based secret replacement.
    """

    def parse(self, content: str) -> ParsedContent:
        """
        Parse YAML content.

        Args:
            content: Raw YAML content

        Returns:
            ParsedContent with parsed YAML structure
        """
        try:
            structure = yaml.safe_load(content)
        except yaml.YAMLError as e:
            # If parsing fails, return raw content
            structure = None

        return ParsedContent(
            content=content,
            structure=structure,
            metadata={'format': 'yaml'}
        )

    def replace_secrets(
        self,
        parsed: ParsedContent,
        replacements: List[Replacement]
    ) -> str:
        """
        Replace secrets in YAML while preserving structure.

        Args:
            parsed: Parsed content
            replacements: List of replacements to apply

        Returns:
            Modified YAML content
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
        Extract YAML key name from line.

        Args:
            line: Line containing the match
            match: Pattern match object

        Returns:
            YAML key name if found
        """
        # Try to extract key from "key: value" format
        key_match = re.match(r'^\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:', line)
        if key_match:
            return key_match.group(1)

        return ""

    def get_supported_extensions(self) -> List[str]:
        """Get supported file extensions."""
        return ['.yml', '.yaml']
