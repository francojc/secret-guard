"""Base parser class for file format-specific parsing."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List, Any, Dict

from secret_guard.patterns.registry import Match


@dataclass
class ParsedContent:
    """Parsed file content with structure information."""

    content: str
    structure: Any  # Format-specific parsed structure
    metadata: Dict[str, Any]


@dataclass
class Replacement:
    """A secret replacement operation."""

    line_number: int
    column_start: int
    column_end: int
    original: str
    replacement: str
    context: str = ""


class Parser(ABC):
    """
    Abstract base class for file parsers.

    Parsers handle format-specific parsing, secret replacement,
    and context extraction for different file types.
    """

    @abstractmethod
    def parse(self, content: str) -> ParsedContent:
        """
        Parse file content.

        Args:
            content: Raw file content

        Returns:
            ParsedContent with parsed structure
        """
        pass

    @abstractmethod
    def replace_secrets(
        self,
        parsed: ParsedContent,
        replacements: List[Replacement]
    ) -> str:
        """
        Replace secrets while preserving file structure.

        Args:
            parsed: Parsed content
            replacements: List of replacements to apply

        Returns:
            Modified content with secrets replaced
        """
        pass

    @abstractmethod
    def extract_context(self, line: str, match: Match) -> str:
        """
        Extract context information (e.g., variable name) for a match.

        Args:
            line: Line containing the match
            match: Pattern match object

        Returns:
            Context string (e.g., variable name, key name)
        """
        pass

    def detect_encoding(self, filepath: str) -> str:
        """
        Detect file encoding.

        Args:
            filepath: Path to file

        Returns:
            Detected encoding string
        """
        from secret_guard.utils.encoding import detect_encoding
        return detect_encoding(filepath)

    def supports_file(self, filepath: str) -> bool:
        """
        Check if parser supports a file.

        Args:
            filepath: Path to file

        Returns:
            True if parser can handle this file type
        """
        # Default: check file extension
        return any(
            filepath.endswith(ext)
            for ext in self.get_supported_extensions()
        )

    @abstractmethod
    def get_supported_extensions(self) -> List[str]:
        """
        Get list of supported file extensions.

        Returns:
            List of file extensions (e.g., ['.env', '.env.local'])
        """
        pass


def get_parser_for_file(filepath: str) -> Parser:
    """
    Get appropriate parser for a file based on its extension.

    Args:
        filepath: Path to file

    Returns:
        Parser instance appropriate for the file type

    Note:
        Returns GenericParser as fallback if no specific parser matches.
    """
    from secret_guard.parsers.env_parser import EnvParser
    from secret_guard.parsers.yaml_parser import YamlParser
    from secret_guard.parsers.json_parser import JsonParser
    from secret_guard.parsers.generic_parser import GenericParser

    # Try each parser in order
    parsers = [
        EnvParser(),
        YamlParser(),
        JsonParser(),
    ]

    for parser in parsers:
        if parser.supports_file(filepath):
            return parser

    # Fallback to generic parser
    return GenericParser()
