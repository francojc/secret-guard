"""
Secret-Guard CLI entry point.

This module provides the main CLI interface for secret-guard,
combining all commands into a unified command-line tool.
"""

import click

from secret_guard.commands.protect import protect
from secret_guard.commands.restore import restore
from secret_guard.commands.sessions import sessions
from secret_guard.commands.allowlist import allowlist


@click.group()
@click.version_option(version='0.1.0', prog_name='secret-guard')
def cli():
    """
    Secret-Guard: Protect secrets in your codebase.

    Secret-Guard helps you temporarily remove secrets from files during
    AI-assisted development, then restore them when you're done.

    Common workflows:

        1. Protect secrets before sharing code:
           $ secret-guard protect .

        2. Work on your code (secrets are now placeholders)

        3. Restore secrets when done:
           $ secret-guard restore

        4. Manage sessions:
           $ secret-guard sessions list
           $ secret-guard sessions status <session-id>

    For more help on specific commands:
        secret-guard protect --help
        secret-guard restore --help
        secret-guard sessions --help
    """
    pass


# Register commands
cli.add_command(protect)
cli.add_command(restore)
cli.add_command(sessions)
cli.add_command(allowlist)


def main():
    """Entry point for the CLI."""
    cli()


if __name__ == '__main__':
    main()
