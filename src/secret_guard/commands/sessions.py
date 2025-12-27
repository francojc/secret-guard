"""
Sessions management commands.

This module provides commands for:
- Listing sessions
- Checking session status
- Repairing corrupted sessions
- Cleaning up old sessions
"""

import sys
import click
from datetime import datetime

from secret_guard.core.config import load_config
from secret_guard.core.session import SessionManager
from secret_guard.core.transaction_log import TransactionLog
from secret_guard.storage.backup import BackupManager
from secret_guard.storage.keyring import get_key_manager


@click.group()
def sessions():
    """Manage protection sessions."""
    pass


@sessions.command()
@click.option(
    '--status',
    type=click.Choice(['active', 'completed', 'corrupted']),
    help='Filter by session status'
)
def list(status):
    """
    List all protection sessions.

    Examples:

        # List all sessions
        secret-guard sessions list

        # List only active sessions
        secret-guard sessions list --status active

        # List completed sessions
        secret-guard sessions list --status completed
    """
    try:
        config = load_config()
        key_manager = get_key_manager(config)
        session_manager = SessionManager(key_manager=key_manager)
    except Exception as e:
        click.echo(f"Error initializing: {e}", err=True)
        sys.exit(1)

    # List sessions
    try:
        sessions_list = session_manager.list_sessions(status=status)

        if not sessions_list:
            if status:
                click.echo(f"No {status} sessions found.")
            else:
                click.echo("No sessions found.")
            return

        # Display header
        click.echo("\n" + "=" * 80)
        click.echo("Protection Sessions")
        click.echo("=" * 80)

        for session in sessions_list:
            # Parse creation time
            try:
                created = datetime.fromisoformat(session.created)
                created_str = created.strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                created_str = session.created

            # Status indicator
            status_icon = {
                'active': '●',
                'completed': '✓',
                'corrupted': '✗'
            }.get(session.status, '?')

            click.echo(f"\n{status_icon} Session: {session.id}")
            click.echo(f"  Created:  {created_str}")
            click.echo(f"  Status:   {session.status}")
            click.echo(f"  Files:    {len(session.files)}")

            if session.files:
                click.echo("  Protected files:")
                for filepath in session.files[:3]:  # Show first 3 files
                    click.echo(f"    - {filepath}")
                if len(session.files) > 3:
                    click.echo(f"    ... and {len(session.files) - 3} more")

        click.echo("\n" + "=" * 80)
        click.echo(f"Total sessions: {len(sessions_list)}")
        click.echo("=" * 80 + "\n")

    except Exception as e:
        click.echo(f"Error listing sessions: {e}", err=True)
        sys.exit(1)


@sessions.command()
@click.argument('session_id')
def status(session_id):
    """
    Show detailed status and validation for a session.

    Examples:

        # Check session status
        secret-guard sessions status abc123
    """
    try:
        config = load_config()
        key_manager = get_key_manager(config)
        session_manager = SessionManager(key_manager=key_manager)
    except Exception as e:
        click.echo(f"Error initializing: {e}", err=True)
        sys.exit(1)

    try:
        # Load session
        session = session_manager.load_session(session_id)

        # Display session info
        click.echo("\n" + "=" * 60)
        click.echo(f"Session: {session.id}")
        click.echo("=" * 60)
        click.echo(f"Status:   {session.status}")
        click.echo(f"Created:  {session.created}")
        click.echo(f"Files:    {len(session.files)}")

        if session.metadata:
            click.echo("\nMetadata:")
            for key, value in session.metadata.items():
                click.echo(f"  {key}: {value}")

        # Validate session
        click.echo("\nRunning validation...")
        validation = session_manager.validate_session(session_id)

        if validation.valid:
            click.echo("✓ Session is valid")
        else:
            click.echo("\n⚠  Validation issues found:", err=True)
            for issue in validation.issues:
                click.echo(f"  - {issue}", err=True)

            click.echo("\nTo repair this session, run:")
            click.echo(f"  secret-guard sessions repair {session_id}")

        click.echo("\nProtected files:")
        for filepath in session.files:
            click.echo(f"  - {filepath}")

        click.echo("=" * 60 + "\n")

    except FileNotFoundError:
        click.echo(f"Error: Session {session_id} not found", err=True)
        sys.exit(1)
    except Exception as e:
        click.echo(f"Error checking status: {e}", err=True)
        sys.exit(1)


@sessions.command()
@click.argument('session_id', required=False)
@click.option(
    '--auto',
    is_flag=True,
    help='Automatically repair all issues without prompting'
)
def repair(session_id, auto):
    """
    Repair a corrupted session using transaction logs and backups.

    If no session ID is provided, repairs all corrupted sessions.

    Examples:

        # Repair specific session
        secret-guard sessions repair abc123

        # Auto-repair without prompts
        secret-guard sessions repair abc123 --auto

        # Repair all corrupted sessions
        secret-guard sessions repair --auto
    """
    try:
        config = load_config()
        key_manager = get_key_manager(config)
        session_manager = SessionManager(key_manager=key_manager)
        backup_manager = BackupManager(key_manager=key_manager)

        # Get transaction log path
        import os
        log_path = os.path.join(session_manager.storage_path, "transaction.log")
        transaction_log = TransactionLog(log_path)

    except Exception as e:
        click.echo(f"Error initializing: {e}", err=True)
        sys.exit(1)

    try:
        # Determine which sessions to repair
        if session_id:
            sessions_to_repair = [session_id]
        else:
            # Find all corrupted sessions
            all_sessions = session_manager.list_sessions()
            sessions_to_repair = [
                s.id for s in all_sessions if s.status == 'corrupted'
            ]

            if not sessions_to_repair:
                click.echo("No corrupted sessions found.")
                return

            click.echo(f"Found {len(sessions_to_repair)} corrupted session(s)")

        # Repair each session
        for sid in sessions_to_repair:
            click.echo(f"\nRepairing session: {sid}")

            # Find incomplete transactions
            incomplete_txns = transaction_log.get_incomplete_transactions()

            if not incomplete_txns:
                click.echo("  No incomplete transactions found")

                # Just validate the session
                validation = session_manager.validate_session(sid)
                if validation.valid:
                    click.echo("  ✓ Session is now valid")
                    # Update status if it was corrupted
                    try:
                        session = session_manager.load_session(sid)
                        if session.status == 'corrupted':
                            session.status = 'active'
                            session_manager._save_session_metadata(session)
                    except Exception:
                        pass
                else:
                    click.echo("  ⚠ Issues remain:")
                    for issue in validation.issues:
                        click.echo(f"    - {issue}")
                continue

            # Process each incomplete transaction
            for txn in incomplete_txns:
                if txn.get('type') != 'PROTECT':
                    continue

                # Get all operations in the transaction
                operations = transaction_log._get_transaction_operations(txn['txn_id'])

                # Find backed up files
                backed_up_files = [
                    op for op in operations
                    if op.get('operation') == 'BACKUP'
                ]

                # Find protected files
                protected_files = [
                    op for op in operations
                    if op.get('operation') == 'PROTECT'
                ]

                # Files that were backed up but not protected need restoration
                for backup_op in backed_up_files:
                    filepath = backup_op.get('file')
                    backup_file = backup_op.get('metadata', {}).get('backup_file')

                    # Check if this file was protected
                    was_protected = any(
                        op.get('file') == filepath
                        for op in protected_files
                    )

                    if not was_protected and backup_file:
                        # Restore from backup
                        if auto or click.confirm(
                            f"  Restore {filepath} from backup?"
                        ):
                            try:
                                backup_manager.restore_backup(
                                    backup_file,
                                    filepath
                                )
                                click.echo(f"  ✓ Restored {filepath}")
                            except Exception as e:
                                click.echo(f"  ✗ Failed to restore: {e}", err=True)

            # Validate after repair
            validation = session_manager.validate_session(sid)

            if validation.valid:
                click.echo("  ✓ Session repaired successfully")
                # Mark as active
                try:
                    session = session_manager.load_session(sid)
                    session.status = 'active'
                    session_manager._save_session_metadata(session)
                except Exception:
                    pass
            else:
                click.echo("  ⚠ Some issues remain:")
                for issue in validation.issues:
                    click.echo(f"    - {issue}")

    except Exception as e:
        click.echo(f"Error during repair: {e}", err=True)
        sys.exit(1)


@sessions.command()
@click.option(
    '--older-than',
    type=int,
    default=30,
    help='Remove sessions older than N days (default: 30)'
)
@click.option(
    '--force',
    is_flag=True,
    help='Skip confirmation prompt'
)
def clean(older_than, force):
    """
    Clean up old completed sessions and backups.

    Examples:

        # Clean sessions older than 30 days
        secret-guard sessions clean

        # Clean sessions older than 60 days
        secret-guard sessions clean --older-than 60

        # Clean without confirmation
        secret-guard sessions clean --force
    """
    try:
        config = load_config()
        key_manager = get_key_manager(config)
        session_manager = SessionManager(key_manager=key_manager)
        backup_manager = BackupManager(key_manager=key_manager)
    except Exception as e:
        click.echo(f"Error initializing: {e}", err=True)
        sys.exit(1)

    try:
        from datetime import timedelta, timezone

        # Find old completed sessions
        all_sessions = session_manager.list_sessions(status='completed')
        cutoff_date = datetime.now(timezone.utc) - timedelta(days=older_than)

        old_sessions = []
        for session in all_sessions:
            try:
                created = datetime.fromisoformat(session.created)
                if created < cutoff_date:
                    old_sessions.append(session)
            except Exception:
                continue

        if not old_sessions:
            click.echo(f"No completed sessions older than {older_than} days found.")
            return

        click.echo(f"\nFound {len(old_sessions)} old session(s) to clean:")
        for session in old_sessions:
            click.echo(f"  - {session.id} (created {session.created})")

        if not force and not click.confirm("\nProceed with cleanup?"):
            click.echo("Cleanup cancelled.")
            return

        # Delete old sessions
        for session in old_sessions:
            try:
                # Delete backups
                backup_manager.delete_session_backups(session.id)

                # Delete session
                session_manager.delete_session(session.id)

                click.echo(f"  ✓ Removed {session.id}")
            except Exception as e:
                click.echo(f"  ✗ Failed to remove {session.id}: {e}", err=True)

        # Also cleanup old backups
        click.echo("\nCleaning up old backups...")
        backup_manager.cleanup_old_backups(days=older_than)

        click.echo(f"\n✓ Cleanup complete!")

    except Exception as e:
        click.echo(f"Error during cleanup: {e}", err=True)
        sys.exit(1)
