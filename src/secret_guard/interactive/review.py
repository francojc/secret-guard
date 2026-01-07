"""
Interactive review UI for secret detections.

Provides a rich terminal interface for reviewing detected secrets,
allowing users to confirm, ignore, or allowlist each detection.
"""

from pathlib import Path
from typing import List, Tuple

import questionary
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from secret_guard.core.detector import Detection


class InteractiveReviewAbort(Exception):
    """Raised when user cancels interactive review."""

    pass


class InteractiveReviewer:
    """
    Interactive reviewer for secret detections.

    Displays each detection with syntax-highlighted context and prompts
    the user to decide whether to protect, ignore, or allowlist it.

    Example:
        >>> reviewer = InteractiveReviewer()
        >>> confirmed, allowlisted = reviewer.review_detections(
        ...     detections, "config.yaml", file_content
        ... )
    """

    def __init__(self, console: Console = None):
        """
        Initialize interactive reviewer.

        Args:
            console: Rich console for output (creates new if None)
        """
        self.console = console or Console()

    def review_detections(
        self, detections: List[Detection], filepath: str, content: str
    ) -> Tuple[List[Detection], List[Detection]]:
        """
        Interactively review detections.

        Args:
            detections: List of detections to review
            filepath: Path to file being reviewed
            content: Full file content for context

        Returns:
            Tuple of (confirmed_detections, allowlisted_detections)

        Raises:
            InteractiveReviewAbort: If user cancels the review
        """
        confirmed: List[Detection] = []
        allowlisted: List[Detection] = []

        if not detections:
            return confirmed, allowlisted

        # Show file header
        self._display_file_header(filepath, len(detections))

        for i, detection in enumerate(detections, 1):
            # Display detection with context
            self._display_detection(i, len(detections), detection, filepath, content)

            # Prompt for action
            try:
                choice = self._prompt_action()
            except KeyboardInterrupt:
                raise InteractiveReviewAbort("Review cancelled by user")

            if choice == "protect":
                confirmed.append(detection)
                self.console.print("[green]✓[/green] Will protect this secret\n")

            elif choice == "ignore":
                self.console.print("[yellow]○[/yellow] Ignoring this detection\n")

            elif choice == "allowlist":
                allowlisted.append(detection)
                self.console.print(
                    "[blue]✓[/blue] Will add to allowlist (ignore in future)\n"
                )

            elif choice == "skip_file":
                self.console.print(
                    f"[yellow]Skipping remaining detections in {filepath}[/yellow]\n"
                )
                return [], []

            elif choice == "cancel":
                raise InteractiveReviewAbort("Review cancelled by user")

        # Show summary
        self._display_summary(len(confirmed), len(allowlisted), len(detections))

        return confirmed, allowlisted

    def _display_file_header(self, filepath: str, detection_count: int):
        """Display header for file being reviewed."""
        self.console.print()
        self.console.print(
            Panel(
                f"[bold]Reviewing:[/bold] {filepath}\n"
                f"[bold]Detections:[/bold] {detection_count}",
                title="[bold cyan]Secret Detection Review[/bold cyan]",
                border_style="cyan",
            )
        )
        self.console.print()

    def _display_detection(
        self,
        num: int,
        total: int,
        detection: Detection,
        filepath: str,
        content: str,
    ):
        """
        Display a single detection with context.

        Args:
            num: Detection number (1-indexed)
            total: Total number of detections
            detection: Detection to display
            filepath: Path to file
            content: Full file content
        """
        # Create header with detection info
        header = Table.grid(padding=(0, 2))
        header.add_column(style="bold")
        header.add_column()

        header.add_row(
            "Detection:", f"{num} of {total}"
        )
        header.add_row(
            "Location:", f"{filepath}:{detection.line_number}"
        )
        header.add_row(
            "Pattern:", detection.pattern_name
        )
        header.add_row(
            "Confidence:", self._format_confidence(detection.confidence)
        )
        if detection.context:
            header.add_row(
                "Context:", detection.context
            )

        self.console.print(
            Panel(
                header,
                title=f"[bold yellow]Detection {num}[/bold yellow]",
                border_style="yellow",
            )
        )

        # Show code context with syntax highlighting
        self._display_code_context(detection, filepath, content)

        # Show detected value (partially masked)
        self._display_detected_value(detection)

    def _display_code_context(
        self, detection: Detection, filepath: str, content: str
    ):
        """Display code context with syntax highlighting."""
        lines = content.splitlines()
        total_lines = len(lines)

        # Calculate context window (3 lines before/after)
        start_line = max(0, detection.line_number - 4)  # -4 because line_number is 1-indexed
        end_line = min(total_lines, detection.line_number + 2)

        # Get context lines
        context_lines = lines[start_line:end_line]
        context_text = "\n".join(context_lines)

        # Infer lexer from file extension
        lexer = self._infer_lexer(filepath)

        # Create syntax-highlighted display
        syntax = Syntax(
            context_text,
            lexer,
            line_numbers=True,
            start_line=start_line + 1,
            highlight_lines={detection.line_number},
            theme="monokai",
        )

        self.console.print(syntax)
        self.console.print()

    def _display_detected_value(self, detection: Detection):
        """Display the detected value (partially masked)."""
        value = detection.matched_text

        # Mask the middle portion for security
        if len(value) > 12:
            masked = f"{value[:6]}...{value[-6:]}"
        elif len(value) > 6:
            masked = f"{value[:3]}...{value[-3:]}"
        else:
            masked = value

        self.console.print(f"[dim]Detected value:[/dim] [red]{masked}[/red]")
        self.console.print()

    def _prompt_action(self) -> str:
        """
        Prompt user for action on detection.

        Returns:
            Action choice: 'protect', 'ignore', 'allowlist', 'skip_file', 'cancel'
        """
        choice = questionary.select(
            "What should we do with this detection?",
            choices=[
                questionary.Choice(
                    "✓ Protect this secret (encrypt and replace)",
                    value="protect",
                ),
                questionary.Choice(
                    "○ Ignore this detection (false positive)",
                    value="ignore",
                ),
                questionary.Choice(
                    "⊕ Add to allowlist (ignore this value in future scans)",
                    value="allowlist",
                ),
                questionary.Choice(
                    "⏭  Skip remaining detections in this file",
                    value="skip_file",
                ),
                questionary.Choice(
                    "✗ Cancel entire operation",
                    value="cancel",
                ),
            ],
            default="protect",
        ).ask()

        if choice is None:  # User hit Ctrl+C
            return "cancel"

        return choice

    def _display_summary(self, confirmed: int, allowlisted: int, total: int):
        """Display summary after review."""
        ignored = total - confirmed - allowlisted

        summary = Table.grid(padding=(0, 2))
        summary.add_column(style="bold")
        summary.add_column()

        summary.add_row("Total detections:", str(total))
        summary.add_row("To protect:", f"[green]{confirmed}[/green]")
        summary.add_row("To allowlist:", f"[blue]{allowlisted}[/blue]")
        summary.add_row("Ignored:", f"[yellow]{ignored}[/yellow]")

        self.console.print()
        self.console.print(
            Panel(
                summary,
                title="[bold green]Review Complete[/bold green]",
                border_style="green",
            )
        )
        self.console.print()

    def _format_confidence(self, confidence: str) -> str:
        """Format confidence level with color."""
        color_map = {
            "high": "red",
            "medium": "yellow",
            "low": "dim",
        }
        color = color_map.get(confidence.lower(), "white")
        return f"[{color}]{confidence}[/{color}]"

    def _infer_lexer(self, filepath: str) -> str:
        """
        Infer syntax lexer from file path.

        Args:
            filepath: Path to file

        Returns:
            Lexer name for syntax highlighting
        """
        path = Path(filepath)
        suffix = path.suffix.lower()
        name = path.name.lower()

        lexer_map = {
            ".py": "python",
            ".js": "javascript",
            ".ts": "typescript",
            ".jsx": "jsx",
            ".tsx": "tsx",
            ".java": "java",
            ".go": "go",
            ".rs": "rust",
            ".c": "c",
            ".cpp": "cpp",
            ".h": "c",
            ".hpp": "cpp",
            ".rb": "ruby",
            ".php": "php",
            ".sh": "bash",
            ".bash": "bash",
            ".zsh": "bash",
            ".yaml": "yaml",
            ".yml": "yaml",
            ".json": "json",
            ".xml": "xml",
            ".html": "html",
            ".css": "css",
            ".md": "markdown",
            ".sql": "sql",
            ".env": "bash",
            ".toml": "toml",
            ".ini": "ini",
            ".conf": "nginx",
            ".dockerfile": "docker",
        }

        # Check for .env files (including .env.local, .env.production, etc.)
        if name.startswith(".env"):
            return "bash"

        # Check filename patterns
        if name in {"dockerfile", "makefile"}:
            return name

        return lexer_map.get(suffix, "text")
