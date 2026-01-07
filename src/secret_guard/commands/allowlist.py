"""
CLI commands for allowlist management.
"""

import os
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from secret_guard.core.allowlist import AllowlistManager


def get_default_allowlist_path() -> str:
    """Get the default allowlist storage path."""
    xdg_state_home = os.environ.get(
        "XDG_STATE_HOME", str(Path.home() / ".local" / "state")
    )
    return str(Path(xdg_state_home) / "secret-guard" / "allowlist.json")


@click.group()
def allowlist():
    """Manage false positive allowlist."""
    pass


@allowlist.command()
@click.argument("value")
@click.option(
    "--description",
    "-d",
    help="Description of why this value is allowlisted",
    default="",
)
@click.option(
    "--pattern-name",
    "-p",
    help="Name of pattern that detected this value",
    default=None,
)
@click.option(
    "--path",
    help="Path to allowlist file",
    default=None,
)
def add(value: str, description: str, pattern_name: str | None, path: str | None):
    """
    Add a value to the allowlist.

    The value will be stored as a SHA256 hash (never plaintext).

    Example:
        secret-guard allowlist add "test_api_key_123" -d "Test API key"
    """
    allowlist_path = path or get_default_allowlist_path()
    manager = AllowlistManager(allowlist_path)

    manager.add_value(value, description, pattern_name)

    console = Console()
    console.print(
        f"[green]✓[/green] Added value to allowlist "
        f"(hash: {value[:8]}...)"
    )
    console.print(f"[dim]Storage:[/dim] {allowlist_path}")


@allowlist.command()
@click.argument("pattern")
@click.option(
    "--description",
    "-d",
    help="Description of what this pattern matches",
    default="",
)
@click.option(
    "--path",
    help="Path to allowlist file",
    default=None,
)
def add_pattern(pattern: str, description: str, path: str | None):
    """
    Add a regex pattern to the allowlist.

    Example:
        secret-guard allowlist add-pattern "test_.*_key" -d "Test keys"
    """
    allowlist_path = path or get_default_allowlist_path()
    manager = AllowlistManager(allowlist_path)

    try:
        manager.add_pattern(pattern, description)
        console = Console()
        console.print(f"[green]✓[/green] Added pattern to allowlist: {pattern}")
        console.print(f"[dim]Storage:[/dim] {allowlist_path}")
    except ValueError as e:
        console = Console()
        console.print(f"[red]✗[/red] Error: {e}", err=True)
        raise click.Abort()


@allowlist.command()
@click.option(
    "--type",
    "-t",
    "entry_type",
    type=click.Choice(["hash", "pattern", "all"]),
    default="all",
    help="Filter by entry type",
)
@click.option(
    "--path",
    help="Path to allowlist file",
    default=None,
)
def list(entry_type: str, path: str | None):
    """
    List all allowlist entries.

    Example:
        secret-guard allowlist list
        secret-guard allowlist list --type pattern
    """
    allowlist_path = path or get_default_allowlist_path()
    manager = AllowlistManager(allowlist_path)

    filter_type = None if entry_type == "all" else entry_type
    entries = manager.list_entries(entry_type=filter_type)

    console = Console()

    if not entries:
        console.print("[yellow]No allowlist entries found[/yellow]")
        return

    # Create table
    table = Table(title="Allowlist Entries")
    table.add_column("Type", style="cyan")
    table.add_column("Value/Pattern", style="green")
    table.add_column("Description", style="dim")
    table.add_column("Pattern Name", style="magenta")
    table.add_column("Added", style="dim")

    for entry in entries:
        # For hash entries, show truncated hash
        if entry.type == "hash":
            value_display = f"{entry.value[:16]}..."
        else:
            value_display = entry.value

        pattern_display = entry.pattern_name or "-"
        added_display = entry.added[:10]  # Just the date part

        table.add_row(
            entry.type,
            value_display,
            entry.description or "-",
            pattern_display,
            added_display,
        )

    console.print(table)

    # Show statistics
    stats = manager.get_statistics()
    console.print()
    console.print(f"[bold]Total entries:[/bold] {stats['total_entries']}")
    console.print(f"  • Hash entries: {stats['hash_entries']}")
    console.print(f"  • Pattern entries: {stats['pattern_entries']}")


@allowlist.command()
@click.argument("identifier")
@click.option(
    "--path",
    help="Path to allowlist file",
    default=None,
)
def remove(identifier: str, path: str | None):
    """
    Remove an entry from the allowlist.

    IDENTIFIER can be either a hash value or pattern string.

    Example:
        secret-guard allowlist remove "abc123..."
        secret-guard allowlist remove "test_.*_key"
    """
    allowlist_path = path or get_default_allowlist_path()
    manager = AllowlistManager(allowlist_path)

    if manager.remove_entry(identifier):
        console = Console()
        console.print(f"[green]✓[/green] Removed entry: {identifier}")
    else:
        console = Console()
        console.print(f"[yellow]Entry not found:[/yellow] {identifier}")


@allowlist.command()
@click.option(
    "--path",
    help="Path to allowlist file",
    default=None,
)
@click.confirmation_option(
    prompt="Are you sure you want to clear all allowlist entries?"
)
def clear(path: str | None):
    """
    Clear all allowlist entries.

    This will remove ALL entries from the allowlist permanently.
    Use with caution!

    Example:
        secret-guard allowlist clear
    """
    allowlist_path = path or get_default_allowlist_path()
    manager = AllowlistManager(allowlist_path)

    manager.clear()

    console = Console()
    console.print("[green]✓[/green] Cleared all allowlist entries")


@allowlist.command()
@click.option(
    "--path",
    help="Path to allowlist file",
    default=None,
)
def stats(path: str | None):
    """
    Show allowlist statistics.

    Example:
        secret-guard allowlist stats
    """
    allowlist_path = path or get_default_allowlist_path()
    manager = AllowlistManager(allowlist_path)

    statistics = manager.get_statistics()

    console = Console()

    # Create statistics table
    table = Table(title="Allowlist Statistics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")

    table.add_row("Total Entries", str(statistics["total_entries"]))
    table.add_row("Hash Entries", str(statistics["hash_entries"]))
    table.add_row("Pattern Entries", str(statistics["pattern_entries"]))

    if statistics["last_updated"]:
        table.add_row("Last Updated", statistics["last_updated"][:19])
    else:
        table.add_row("Last Updated", "-")

    console.print(table)
    console.print()
    console.print(f"[dim]Storage:[/dim] {allowlist_path}")
