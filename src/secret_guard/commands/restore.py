"""
Restore command for decrypting secrets from protection session.

This command:
- Loads session and mappings
- Decrypts secrets
- Replaces placeholders with original values
- Writes restored files
- Marks session as completed
"""

import os
import sys
import click
from typing import List, Optional

from secret_guard.core.config import load_config
from secret_guard.core.encryptor import Encryptor
from secret_guard.core.session import SessionManager
from secret_guard.core.file_locker import FileLocker
from secret_guard.storage.keyring import get_key_manager
from secret_guard.utils.file_utils import atomic_write


@click.command()
@click.argument('paths', nargs=-1, type=click.Path())
@click.option(
    '--session',
    help='Session ID to restore from (default: most recent active session)'
)
@click.option(
    '--force',
    is_flag=True,
    help='Skip validation checks and force restore'
)
def restore(paths, session, force):
    """
    Restore secrets from a protection session.

    This command decrypts secrets from a protection session and restores
    them to the original files, replacing placeholders with actual values.

    Examples:

        # Restore most recent active session
        secret-guard restore

        # Restore specific session
        secret-guard restore --session abc123

        # Restore specific files from session
        secret-guard restore .env config.yaml --session abc123

        # Force restore despite validation warnings
        secret-guard restore --force
    """
    # Load configuration
    try:
        config = load_config()
    except Exception as e:
        click.echo(f"Error loading configuration: {e}", err=True)
        sys.exit(1)

    # Initialize components
    try:
        key_manager = get_key_manager(config)
        encryptor = Encryptor(key_manager)
        session_manager = SessionManager(key_manager=key_manager)
        file_locker = FileLocker()
    except Exception as e:
        click.echo(f"Error initializing components: {e}", err=True)
        sys.exit(1)

    # Determine which session to restore
    try:
        if session:
            # Use specified session
            session_obj = session_manager.load_session(session)
            click.echo(f"Loading session: {session}")
        elif paths:
            # Find session containing specified files
            # Use first file to find session
            first_file = os.path.abspath(paths[0])
            session_obj = session_manager.get_session_for_file(first_file)
            if not session_obj:
                click.echo(
                    f"Error: No active session found for {paths[0]}",
                    err=True
                )
                sys.exit(1)
            click.echo(f"Found session: {session_obj.id}")
        else:
            # Use most recent active session
            session_obj = session_manager.get_active_session()
            if not session_obj:
                click.echo(
                    "Error: No active sessions found.\n"
                    "Run 'secret-guard sessions list' to see all sessions.",
                    err=True
                )
                sys.exit(1)
            click.echo(f"Using most recent session: {session_obj.id}")

    except Exception as e:
        click.echo(f"Error loading session: {e}", err=True)
        sys.exit(1)

    # Validate session integrity
    if not force:
        click.echo("\nValidating session...")
        validation = session_manager.validate_session(session_obj.id)

        if not validation.valid:
            click.echo("\n⚠  Session validation warnings:", err=True)
            for issue in validation.issues:
                click.echo(f"  - {issue}", err=True)

            if not click.confirm("\nContinue anyway?"):
                click.echo("Restore cancelled.")
                sys.exit(0)
        else:
            click.echo("✓ Session valid")

    # Determine which files to restore
    if paths:
        # Restore only specified paths
        files_to_restore = [os.path.abspath(p) for p in paths]
        # Verify all files are in session
        for filepath in files_to_restore:
            if filepath not in session_obj.files:
                click.echo(
                    f"Warning: {filepath} not in session {session_obj.id}",
                    err=True
                )
    else:
        # Restore all files in session
        files_to_restore = session_obj.files

    if not files_to_restore:
        click.echo("No files to restore.")
        sys.exit(0)

    # Restore files
    click.echo("\nRestoring secrets...")

    files_restored = 0
    total_secrets_restored = 0

    try:
        for filepath in files_to_restore:
            try:
                # Load mapping
                mapping = session_manager.load_mapping(session_obj.id, filepath)

                # Read protected file
                if not os.path.exists(filepath):
                    click.echo(f"Warning: File not found: {filepath}", err=True)
                    continue

                with open(filepath, 'r') as f:
                    protected_content = f.read()

                # Restore secrets (decrypt + replace placeholders)
                restored_content = encryptor.restore(protected_content, mapping)

                # Write restored file (atomic + locked)
                with file_locker.locked(filepath):
                    atomic_write(filepath, restored_content)

                secrets_count = len(mapping)
                total_secrets_restored += secrets_count
                files_restored += 1

                click.echo(f"  ✓ {filepath} ({secrets_count} secret(s))")

            except FileNotFoundError as e:
                click.echo(f"Warning: {e}", err=True)
                continue
            except PermissionError:
                click.echo(f"Warning: Permission denied: {filepath}", err=True)
                continue
            except Exception as e:
                click.echo(f"Warning: Error restoring {filepath}: {e}", err=True)
                continue

        # Mark session as completed
        session_manager.complete_session(session_obj.id)

        # Display summary
        click.echo("\n" + "=" * 60)
        click.echo("Restore Summary")
        click.echo("=" * 60)
        click.echo(f"Session ID:           {session_obj.id}")
        click.echo(f"Files restored:       {files_restored}")
        click.echo(f"Secrets restored:     {total_secrets_restored}")
        click.echo("=" * 60)
        click.echo("\n✓ Restore complete!")
        click.echo("\nSession marked as completed.")

    except KeyboardInterrupt:
        click.echo("\n\nOperation cancelled by user.", err=True)
        sys.exit(1)

    except Exception as e:
        click.echo(f"\nError during restore: {e}", err=True)
        sys.exit(1)
